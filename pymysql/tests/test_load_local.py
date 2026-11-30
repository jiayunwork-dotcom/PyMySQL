import os
from unittest import mock

import pytest

import pymysql
from pymysql import LocalInfilePolicy, OperationalError, cursors
from pymysql.constants import CLIENT, CR
from pymysql.protocol import MysqlPacket
from pymysql.tests import base

__all__ = ["TestLoadLocal"]

DATA_DIR = os.path.join(os.path.dirname(os.path.realpath(__file__)), "data")
LOAD_LOCAL_DATA = os.path.join(DATA_DIR, "load_local_data.txt")
LOAD_LOCAL_WARN_DATA = os.path.join(DATA_DIR, "load_local_warn_data.txt")

# A minimal OK packet payload (header byte 0 plus the required fixed fields).
_OK_PAYLOAD = b"\0\0\0\2\0\0\0"
# Error packet: 0xff, uint16 error code, '#' + 5-byte SQLSTATE, message.
_ERROR_PAYLOAD = (
    b"\xff" + (1105).to_bytes(2, "little") + b"#HY000simulated server error"
)


def _load_local_packet(filename):
    if isinstance(filename, str):
        filename = filename.encode()
    return MysqlPacket(b"\xfb" + filename, "utf8")


def _ok_packet():
    return MysqlPacket(_OK_PAYLOAD, "utf8")


def _error_packet():
    return MysqlPacket(_ERROR_PAYLOAD, "utf8")


class FakeLoadLocalServer:
    """Drive Connection.query() with scripted server packets.

    The network layer is mocked, so no MySQL server or socket is needed.
    ``packets`` lists every packet the fake "server" sends in order; data
    packets written back by the client are collected in ``written``.
    """

    def __init__(self, conn, packets):
        self.conn = conn
        self._reads = iter(packets)
        self.written = []

    def __enter__(self):
        self._patches = [
            mock.patch.object(self.conn, "_execute_command"),
            mock.patch.object(
                self.conn, "write_packet", side_effect=self.written.append
            ),
            mock.patch.object(
                self.conn,
                "_read_packet",
                side_effect=lambda *args, **kwargs: next(self._reads),
            ),
        ]
        for patch in self._patches:
            patch.start()
        return self

    def __exit__(self, *exc_info):
        for patch in self._patches:
            patch.stop()


def _policy_connection(tmp_path, root=None, max_bytes=1 << 20, **kwargs):
    conn = pymysql.connect(
        user="fakeuser",
        password="",
        ssl_disabled=True,
        defer_connect=True,
        local_infile=True,
        local_infile_policy=LocalInfilePolicy(
            root or tmp_path, max_bytes=max_bytes, **kwargs
        ),
    )
    conn.server_status = 0
    conn.server_capabilities = 0
    # A truthy socket makes Connection._execute_command's guard pass; the
    # actual IO is replaced by FakeLoadLocalServer.
    conn._sock = mock.Mock()
    conn._current_timeout = None
    return conn


class TestLoadLocal(base.PyMySQLTestCase):
    def test_no_file(self):
        """Test load local infile when the file does not exist"""
        conn = self.connect()
        c = conn.cursor()
        c.execute("CREATE TABLE test_load_local (a INTEGER, b INTEGER)")
        try:
            self.assertRaises(
                OperationalError,
                c.execute,
                (
                    "LOAD DATA LOCAL INFILE 'no_data.txt' INTO TABLE "
                    "test_load_local fields terminated by ','"
                ),
            )
        finally:
            c.execute("DROP TABLE test_load_local")
            c.close()

    def test_load_file(self):
        """Test load local infile with a valid file"""
        conn = self.connect()
        c = conn.cursor()
        c.execute("CREATE TABLE test_load_local (a INTEGER, b INTEGER)")
        filename = LOAD_LOCAL_DATA
        try:
            c.execute(
                f"LOAD DATA LOCAL INFILE '{filename}' INTO TABLE test_load_local"
                + " FIELDS TERMINATED BY ','"
            )
            c.execute("SELECT COUNT(*) FROM test_load_local")
            self.assertEqual(22749, c.fetchone()[0])
        finally:
            c.execute("DROP TABLE test_load_local")

    def test_unbuffered_load_file(self):
        """Test unbuffered load local infile with a valid file"""
        conn = self.connect()
        c = conn.cursor(cursors.SSCursor)
        c.execute("CREATE TABLE test_load_local (a INTEGER, b INTEGER)")
        filename = LOAD_LOCAL_DATA
        try:
            c.execute(
                f"LOAD DATA LOCAL INFILE '{filename}' INTO TABLE test_load_local"
                + " FIELDS TERMINATED BY ','"
            )
            c.execute("SELECT COUNT(*) FROM test_load_local")
            self.assertEqual(22749, c.fetchone()[0])
        finally:
            c.close()
            conn.close()
            conn.connect()
            c = conn.cursor()
            c.execute("DROP TABLE test_load_local")

    def test_load_warnings(self):
        """Test load local infile produces the appropriate warnings"""
        conn = self.connect()
        c = conn.cursor()
        c.execute("CREATE TABLE test_load_local (a INTEGER, b INTEGER)")
        filename = LOAD_LOCAL_WARN_DATA
        try:
            c.execute(
                (
                    "LOAD DATA LOCAL INFILE '{0}' INTO TABLE "
                    + "test_load_local FIELDS TERMINATED BY ','"
                ).format(filename)
            )
            self.assertEqual(1, c.warning_count)

            c.execute("SHOW WARNINGS")
            w = c.fetchone()

            from pymysql.constants import ER

            self.assertEqual(ER.TRUNCATED_WRONG_VALUE_FOR_FIELD, w[1])
            self.assertIn(
                "incorrect integer value",
                w[2].lower(),
            )
        finally:
            c.execute("DROP TABLE test_load_local")
            c.close()


class TestLocalInfilePolicyConstruction:
    def test_properties(self, tmp_path):
        policy = LocalInfilePolicy(tmp_path, max_bytes=1234)
        assert policy.root == os.path.realpath(tmp_path)
        assert policy.max_bytes == 1234
        assert policy.allow_symlinks is False

        policy = LocalInfilePolicy(tmp_path, max_bytes=0, allow_symlinks=True)
        assert policy.max_bytes == 0
        assert policy.allow_symlinks is True

    def test_invalid_arguments(self, tmp_path):
        with pytest.raises(TypeError):
            LocalInfilePolicy(tmp_path, max_bytes="10")
        with pytest.raises(TypeError):
            LocalInfilePolicy(tmp_path, max_bytes=True)
        with pytest.raises(ValueError):
            LocalInfilePolicy(tmp_path, max_bytes=-1)
        with pytest.raises(ValueError):
            LocalInfilePolicy(tmp_path / "missing", max_bytes=10)

    def test_exported_from_pymysql(self):
        assert pymysql.LocalInfilePolicy is LocalInfilePolicy

    def test_connection_requires_local_infile(self, tmp_path):
        policy = LocalInfilePolicy(tmp_path, max_bytes=10)
        with pytest.raises(ValueError, match="local_infile=True"):
            pymysql.connect(
                user="u",
                defer_connect=True,
                local_infile=False,
                local_infile_policy=policy,
            )

    def test_connection_rejects_wrong_type(self, tmp_path):
        with pytest.raises(TypeError):
            pymysql.connect(
                user="u",
                defer_connect=True,
                local_infile=True,
                local_infile_policy=object(),
            )

    def test_local_infile_capability_flag(self, tmp_path):
        policy = LocalInfilePolicy(tmp_path, max_bytes=10)
        conn = pymysql.connect(
            user="u",
            defer_connect=True,
            local_infile=True,
            local_infile_policy=policy,
        )
        assert conn.client_flag & CLIENT.LOCAL_FILES
        conn_without = pymysql.connect(user="u", defer_connect=True)
        assert not (conn_without.client_flag & CLIENT.LOCAL_FILES)


class TestLocalInfilePolicyFiles:
    def test_open_and_read(self, tmp_path):
        (tmp_path / "data.csv").write_bytes(b"hello\n")
        sub = tmp_path / "sub"
        sub.mkdir()
        (sub / "inner.txt").write_bytes(b"inner")
        policy = LocalInfilePolicy(tmp_path, max_bytes=100)
        with policy.open_file("data.csv") as fh:
            assert fh.read() == b"hello\n"
        with policy.open_file("sub/inner.txt") as fh:
            assert fh.read() == b"inner"
        with policy.open_file(str(tmp_path / "data.csv")) as fh:
            assert fh.read() == b"hello\n"
        with policy.open_file(b"data.csv") as fh:
            assert fh.read() == b"hello\n"

    def test_size_boundary(self, tmp_path):
        (tmp_path / "f").write_bytes(b"x" * 10)
        policy = LocalInfilePolicy(tmp_path, max_bytes=10)
        with policy.open_file("f") as fh:
            assert fh.read() == b"x" * 10

        too_small = LocalInfilePolicy(tmp_path, max_bytes=9)
        with pytest.raises(OperationalError, match="larger than the limit"):
            too_small.open_file("f")

        (tmp_path / "empty").write_bytes(b"")
        zero = LocalInfilePolicy(tmp_path, max_bytes=0)
        with zero.open_file("empty") as fh:
            assert fh.read() == b""
        with pytest.raises(OperationalError):
            zero.open_file("f")

    def test_read_never_exceeds_limit_when_growing(self, tmp_path):
        f = tmp_path / "grow.bin"
        f.write_bytes(b"x" * 5)
        policy = LocalInfilePolicy(tmp_path, max_bytes=10)
        with policy.open_file("grow.bin") as fh:
            f.write_bytes(b"x" * 11)
            with pytest.raises(OperationalError, match="grew"):
                fh.read(16 * 1024)

    def test_replacement_aborts_transfer(self, tmp_path):
        f = tmp_path / "swap.bin"
        f.write_bytes(b"aaaa")
        other = tmp_path / "other.bin"
        other.write_bytes(b"bbbb")
        policy = LocalInfilePolicy(tmp_path, max_bytes=100)
        with policy.open_file("swap.bin") as fh:
            assert fh.read(2) == b"aa"
            os.replace(other, f)
            with pytest.raises(OperationalError, match="replaced"):
                fh.read(16 * 1024)

    def test_deletion_aborts_transfer(self, tmp_path):
        f = tmp_path / "gone.bin"
        f.write_bytes(b"aaaa")
        policy = LocalInfilePolicy(tmp_path, max_bytes=100)
        with policy.open_file("gone.bin") as fh:
            assert fh.read(2) == b"aa"
            os.unlink(f)
            with pytest.raises(OperationalError, match="disappeared"):
                fh.read(16 * 1024)

    def test_relative_escape_rejected(self, tmp_path):
        root = tmp_path / "root"
        root.mkdir()
        secret = tmp_path / "secret.txt"
        secret.write_bytes(b"secret")
        policy = LocalInfilePolicy(root, max_bytes=100)
        with pytest.raises(OperationalError, match="outside of the policy root"):
            policy.open_file("../secret.txt")
        with pytest.raises(OperationalError, match="outside of the policy root"):
            policy.open_file(str(secret))

    def test_symlink_rejected_by_default(self, tmp_path):
        root = tmp_path / "root"
        root.mkdir()
        target = root / "data.csv"
        target.write_bytes(b"hello")
        link = root / "link.csv"
        link.symlink_to(target)
        policy = LocalInfilePolicy(root, max_bytes=100)
        with pytest.raises(OperationalError, match="symbolic link"):
            policy.open_file("link.csv")

        # A symlink in a middle component is rejected too.
        sub = root / "sub"
        sub.mkdir()
        (sub / "inner.txt").write_bytes(b"inner")
        sublink = tmp_path / "sublink"
        sublink.symlink_to(sub)
        outer = LocalInfilePolicy(tmp_path, max_bytes=100)
        with pytest.raises(OperationalError, match="symbolic link"):
            outer.open_file("sublink/inner.txt")

    def test_symlink_allowed_when_enabled_but_escape_still_blocked(self, tmp_path):
        root = tmp_path / "root"
        root.mkdir()
        target = root / "data.csv"
        target.write_bytes(b"hello")
        link = root / "link.csv"
        link.symlink_to(target)
        policy = LocalInfilePolicy(root, max_bytes=100, allow_symlinks=True)
        with policy.open_file("link.csv") as fh:
            assert fh.read() == b"hello"

        outside = tmp_path / "secret.txt"
        outside.write_bytes(b"secret")
        escape = root / "escape.csv"
        escape.symlink_to(outside)
        with pytest.raises(OperationalError, match="outside of the policy root"):
            policy.open_file("escape.csv")

    def test_only_regular_files(self, tmp_path):
        root = tmp_path / "root"
        root.mkdir()
        policy = LocalInfilePolicy(root, max_bytes=100)
        with pytest.raises(OperationalError, match="not a regular file"):
            policy.open_file(".")
        fifo = root / "fifo"
        os.mkfifo(fifo)
        with pytest.raises(OperationalError, match="not a regular file"):
            policy.open_file("fifo")

    def test_missing_file_and_nul_byte(self, tmp_path):
        root = tmp_path / "root"
        root.mkdir()
        policy = LocalInfilePolicy(root, max_bytes=100)
        with pytest.raises(OperationalError, match="can't stat"):
            policy.open_file("nope.csv")
        with pytest.raises(OperationalError, match="NUL byte"):
            policy.open_file("a\0b")

    def test_policy_is_safe_to_share_between_threads(self, tmp_path):
        import threading

        (tmp_path / "a").write_bytes(b"1")
        (tmp_path / "b").write_bytes(b"22")
        policy = LocalInfilePolicy(tmp_path, max_bytes=100)
        results = []
        errors = []

        def worker(name):
            try:
                with policy.open_file(name) as fh:
                    results.append(fh.read())
            except BaseException as exc:
                errors.append(exc)

        threads = [
            threading.Thread(target=worker, args=("a",)),
            threading.Thread(target=worker, args=("b",)),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert not errors
        assert sorted(results) == [b"1", b"22"]


class TestLoadLocalPacketEnforcement:
    """Fake-server packet tests; no running MySQL is required."""

    def test_authorized_request_sends_file(self, tmp_path):
        (tmp_path / "data.csv").write_bytes(b"a,b\n1,2\n")
        conn = _policy_connection(tmp_path)
        sql = "LOAD DATA LOCAL INFILE 'data.csv' INTO TABLE t"
        with FakeLoadLocalServer(
            conn, [_load_local_packet("data.csv"), _ok_packet()]
        ) as server:
            conn.query(sql)
        assert server.written == [b"a,b\n1,2\n", b""]
        # The authorization is cleared as soon as execute() finishes.
        assert conn._local_infile_statement is None

    def test_parameter_bound_statement(self, tmp_path):
        (tmp_path / "data.csv").write_bytes(b"xyz")
        conn = _policy_connection(tmp_path)
        cur = conn.cursor()
        with FakeLoadLocalServer(
            conn, [_load_local_packet("data.csv"), _ok_packet()]
        ) as server:
            cur.execute("LOAD DATA LOCAL INFILE %s INTO TABLE t", ("data.csv",))
        assert server.written == [b"xyz", b""]

    def test_server_requesting_other_file_is_rejected(self, tmp_path):
        (tmp_path / "good.csv").write_bytes(b"good")
        (tmp_path / "evil.csv").write_bytes(b"evil")
        conn = _policy_connection(tmp_path)
        with (
            FakeLoadLocalServer(
                conn, [_load_local_packet("evil.csv"), _ok_packet()]
            ) as server,
            pytest.raises(OperationalError, match="rejected"),
        ):
            conn.query("LOAD DATA LOCAL INFILE 'good.csv' INTO TABLE t")
        # Only the protocol terminator is sent; no file bytes leak.
        assert server.written == [b""]

        # The connection stays usable: the next, matching request succeeds.
        with FakeLoadLocalServer(
            conn, [_load_local_packet("good.csv"), _ok_packet()]
        ) as server:
            conn.query("LOAD DATA LOCAL INFILE 'good.csv' INTO TABLE t")
        assert server.written == [b"good", b""]

    def test_load_local_packet_on_select_rejected(self, tmp_path):
        conn = _policy_connection(tmp_path)
        with (
            FakeLoadLocalServer(
                conn, [_load_local_packet("/etc/passwd"), _ok_packet()]
            ) as server,
            pytest.raises(
                OperationalError,
                match="not a single LOAD DATA LOCAL INFILE statement",
            ),
        ):
            conn.query("SELECT 1")
        assert server.written == [b""]

    def test_multi_statement_rejected(self, tmp_path):
        (tmp_path / "a.csv").write_bytes(b"a")
        conn = _policy_connection(tmp_path)
        with (
            FakeLoadLocalServer(
                conn, [_load_local_packet("a.csv"), _ok_packet()]
            ) as server,
            pytest.raises(OperationalError),
        ):
            conn.query("LOAD DATA LOCAL INFILE 'a.csv' INTO TABLE t; SELECT 1")
        assert server.written == [b""]

    def test_second_file_request_for_same_statement_rejected(self, tmp_path):
        (tmp_path / "a.csv").write_bytes(b"a")
        conn = _policy_connection(tmp_path)
        conn._bind_local_infile_statement(
            b"LOAD DATA LOCAL INFILE 'a.csv' INTO TABLE t"
        )
        from pymysql.connections import MySQLResult

        with FakeLoadLocalServer(conn, [_ok_packet()]) as server:
            result = MySQLResult(conn)
            result._read_load_local_packet(_load_local_packet("a.csv"))
        assert server.written == [b"a", b""]

        with FakeLoadLocalServer(conn, [_ok_packet()]) as server:
            result2 = MySQLResult(conn)
            with pytest.raises(OperationalError, match="already sent"):
                result2._read_load_local_packet(_load_local_packet("a.csv"))
        assert server.written == [b""]

    def test_next_execute_gets_fresh_authorization(self, tmp_path):
        (tmp_path / "a.csv").write_bytes(b"a")
        conn = _policy_connection(tmp_path)
        with FakeLoadLocalServer(conn, [_load_local_packet("a.csv"), _ok_packet()]):
            conn.query("LOAD DATA LOCAL INFILE 'a.csv' INTO TABLE t")
        with FakeLoadLocalServer(conn, [_ok_packet()]):
            conn.query("SELECT 1")
        assert conn._local_infile_statement is None

        # The statement can be executed again successfully; the consumed flag
        # did not carry over.
        with FakeLoadLocalServer(
            conn, [_load_local_packet("a.csv"), _ok_packet()]
        ) as server:
            conn.query("LOAD DATA LOCAL INFILE 'a.csv' INTO TABLE t")
        assert server.written == [b"a", b""]

    def test_rejection_drains_error_packet_and_connection_survives(self, tmp_path):
        (tmp_path / "good.csv").write_bytes(b"good")
        conn = _policy_connection(tmp_path)
        with (
            FakeLoadLocalServer(
                conn, [_load_local_packet("/etc/passwd"), _error_packet()]
            ) as server,
            pytest.raises(OperationalError, match="rejected"),
        ):
            conn.query("LOAD DATA LOCAL INFILE 'good.csv' INTO TABLE t")
        assert server.written == [b""]

        with FakeLoadLocalServer(
            conn, [_load_local_packet("good.csv"), _ok_packet()]
        ) as server:
            conn.query("LOAD DATA LOCAL INFILE 'good.csv' INTO TABLE t")
        assert server.written == [b"good", b""]

    def test_policy_violation_uses_rejection_error_code(self, tmp_path):
        root = tmp_path / "root"
        root.mkdir()
        conn = _policy_connection(tmp_path, root=root)
        with (
            FakeLoadLocalServer(
                conn, [_load_local_packet("../escape.csv"), _ok_packet()]
            ) as server,
            pytest.raises(OperationalError) as exc_info,
        ):
            conn.query("LOAD DATA LOCAL INFILE '../escape.csv' INTO TABLE t")
        assert exc_info.value.args[0] == CR.CR_LOAD_DATA_LOCAL_INFILE_REJECTED
        assert server.written == [b""]

    def test_legacy_behavior_without_policy(self, tmp_path):
        (tmp_path / "legacy.csv").write_bytes(b"legacy")
        conn = pymysql.connect(
            user="u",
            ssl_disabled=True,
            defer_connect=True,
            local_infile=True,
        )
        conn.server_status = 0
        conn._sock = mock.Mock()
        conn._current_timeout = None
        path = str(tmp_path / "legacy.csv")
        with FakeLoadLocalServer(
            conn, [_load_local_packet(path), _ok_packet()]
        ) as server:
            conn.query(f"LOAD DATA LOCAL INFILE '{path}' INTO TABLE t")
        assert server.written == [b"legacy", b""]

    def test_shared_policy_across_connections(self, tmp_path):
        (tmp_path / "a.csv").write_bytes(b"a")
        policy = LocalInfilePolicy(tmp_path, max_bytes=100)
        connections = []
        for _ in range(2):
            conn = pymysql.connect(
                user="u",
                ssl_disabled=True,
                defer_connect=True,
                local_infile=True,
                local_infile_policy=policy,
            )
            conn.server_status = 0
            conn._sock = mock.Mock()
            conn._current_timeout = None
            assert conn._local_infile_policy is policy
            connections.append(conn)

        for conn in connections:
            with FakeLoadLocalServer(
                conn, [_load_local_packet("a.csv"), _ok_packet()]
            ) as server:
                conn.query("LOAD DATA LOCAL INFILE 'a.csv' INTO TABLE t")
            assert server.written == [b"a", b""]


class TestStatementFilenameParser:
    def test_extract_filenames(self):
        from pymysql.local_infile import (
            extract_load_data_local_infile_filename as extract,
        )

        assert extract(b"LOAD DATA LOCAL INFILE 'a.csv' INTO TABLE t") == b"a.csv"
        assert (
            extract(b'load data local infile "a b.csv" ignore rows into table t')
            == b"a b.csv"
        )
        assert extract(b"LOAD DATA LOCAL INFILE a.csv INTO TABLE t") == b"a.csv"
        assert extract(b"LOAD DATA LOCAL INFILE 'a;b' INTO TABLE t") == b"a;b"
        assert (
            extract(b"  /* c */ LOAD DATA LOCAL -- note\n INFILE 'a' INTO TABLE t;")
            == b"a"
        )
        assert extract(b"LOAD DATA LOCAL INFILE 'a' INTO TABLE `t;x`") == b"a"
        # Backslash and doubled-quote escapes follow MySQL string rules.
        assert extract(b"LOAD DATA LOCAL INFILE 'a''b' INTO TABLE t") == b"a'b"
        assert extract(b"LOAD DATA LOCAL INFILE 'a\\nb' INTO TABLE t") == b"a\nb"
        # str input yields the same bytes the protocol carries.
        assert extract("LOAD DATA LOCAL INFILE 'x' INTO TABLE t") == b"x"

    def test_reject_non_load_statements(self):
        from pymysql.local_infile import (
            extract_load_data_local_infile_filename as extract,
        )

        for sql in (
            b"SELECT 1",
            b"LOAD XML LOCAL INFILE 'a' INTO TABLE t",
            b"LOAD DATA INFILE 'a' INTO TABLE t",
            b"LOAD DATA LOCAL INFILE 'a' INTO TABLE t; SELECT 1",
            b"LOAD DATA LOCAL INFILE 'a' INTO TABLE t; /* c */ SELECT 1",
            b"LOAD DATA LOCAL INFILE",
            b"LOAD DATA LOCAL INFILE 'unterminated INTO TABLE t",
            b"",
            b"   ",
        ):
            assert extract(sql) is None, sql

    def test_no_backslash_escapes_mode(self):
        from pymysql.local_infile import (
            extract_load_data_local_infile_filename as extract,
        )

        assert (
            extract(
                b"LOAD DATA LOCAL INFILE 'a\\\\b' INTO TABLE t",
                no_backslash_escapes=True,
            )
            == b"a\\\\b"
        )
        assert (
            extract(
                b"LOAD DATA LOCAL INFILE 'a''b' INTO TABLE t",
                no_backslash_escapes=True,
            )
            == b"a'b"
        )


if __name__ == "__main__":
    import unittest

    unittest.main()
