"""Tests for the result_max_bytes / result_drain_bytes response limits.

No running MySQL server is needed: like test_auth_state_machine.py these
tests drive a deferred connection whose network layer is replaced by a
scripted fake.  Here the fake works at the byte-stream level
(``_read_bytes``/``_write_bytes``) so the real packet reader, the byte
accounting and the drain logic all run.  The multi-result-set scenarios
mirror pymysql/tests/test_nextset.py, and pymysql/tests/data/
load_local_data.txt provides the bulk row data.
"""

import os
import struct
from unittest import mock

import pytest

import pymysql
from pymysql import cursors, err
from pymysql.connections import MAX_PACKET_LEN
from pymysql.constants import CLIENT, CR, FIELD_TYPE, SERVER_STATUS
from pymysql.protocol import MysqlPacket

DATA_DIR = os.path.join(os.path.dirname(os.path.realpath(__file__)), "data")
LOAD_LOCAL_DATA = os.path.join(DATA_DIR, "load_local_data.txt")

_STATUS = SERVER_STATUS.SERVER_STATUS_AUTOCOMMIT
_MORE = _STATUS | SERVER_STATUS.SERVER_MORE_RESULTS_EXISTS


def _lenenc(n):
    if n < 0xFB:
        return bytes([n])
    if n < 1 << 16:
        return b"\xfc" + struct.pack("<H", n)
    if n < 1 << 24:
        return b"\xfd" + struct.pack("<I", n)[:3]
    return b"\xfe" + struct.pack("<Q", n)


def _lenenc_str(data):
    return _lenenc(len(data)) + data


def ok_payload(affected=0, status=_STATUS, message=b""):
    return (
        b"\x00"
        + _lenenc(affected)
        + _lenenc(0)
        + struct.pack("<HH", status, 0)
        + message
    )


def eof_payload(status=_STATUS):
    return b"\xfe" + struct.pack("<HH", 0, status)


def error_payload(errno=1105, message=b"simulated server error"):
    return b"\xff" + struct.pack("<H", errno) + b"#HY000" + message


def column_payload(name, type_code=FIELD_TYPE.VAR_STRING, charsetnr=45, length=255):
    if isinstance(name, str):
        name = name.encode()
    return (
        _lenenc_str(b"def")
        + _lenenc_str(b"")
        + _lenenc_str(b"")
        + _lenenc_str(b"")
        + _lenenc_str(name)
        + _lenenc_str(name)
        + b"\x0c"
        + struct.pack("<HIBHBxx", charsetnr, length, type_code, 0, 0)
    )


def row_payload(*values):
    out = b""
    for value in values:
        if value is None:
            out += b"\xfb"
        else:
            if isinstance(value, str):
                value = value.encode()
            out += _lenenc_str(value)
    return out


class Response:
    """The packets a fake server sends for one query, in order."""

    def __init__(self):
        self.payloads = []

    def add(self, payload):
        self.payloads.append(payload)
        return self

    def resultset(self, columns, rows, more=False):
        self.add(_lenenc(len(columns)))
        for name in columns:
            self.add(column_payload(name))
        self.add(eof_payload())
        for row in rows:
            self.add(row_payload(*row))
        self.add(eof_payload(_MORE if more else _STATUS))
        return self

    def ok(self, more=False, affected=0):
        self.add(ok_payload(affected=affected, status=_MORE if more else _STATUS))
        return self

    def error(self, errno=1105, message=b"simulated server error"):
        self.add(error_payload(errno, message))
        return self

    @property
    def total_payload(self):
        return sum(len(p) for p in self.payloads)

    def to_bytes(self):
        """Serialize, splitting oversized packets into 16MB fragments."""
        out = bytearray()
        seq = 1
        for payload in self.payloads:
            pos = 0
            while True:
                frag = payload[pos : pos + MAX_PACKET_LEN]
                out += len(frag).to_bytes(3, "little")
                out.append(seq % 256)
                out += frag
                seq += 1
                pos += len(frag)
                if len(frag) < MAX_PACKET_LEN:
                    break
        return bytes(out)


class FakeServer:
    """Byte-level fake server for one connection.

    ``_read_bytes`` and ``_write_bytes`` are replaced so the real packet
    reader, budget accounting and drain logic run.  Responses are fed with
    :meth:`feed`; bytes written by the client collect in ``written`` and
    every read size is recorded in ``read_sizes``.
    """

    def __init__(self, conn):
        self.conn = conn
        self._incoming = bytearray()
        self.read_sizes = []
        self.written = []
        self._patches = [
            mock.patch.object(conn, "_read_bytes", side_effect=self._read),
            mock.patch.object(conn, "_write_bytes", side_effect=self.written.append),
        ]

    def __enter__(self):
        for patch in self._patches:
            patch.start()
        return self

    def __exit__(self, *exc_info):
        for patch in self._patches:
            patch.stop()

    def feed(self, data):
        self._incoming.extend(data)

    def _read(self, n):
        self.read_sizes.append(n)
        if len(self._incoming) < n:
            self.conn._force_close()
            raise err.OperationalError(
                CR.CR_SERVER_LOST, "Lost connection to MySQL server during query"
            )
        out = bytes(self._incoming[:n])
        del self._incoming[:n]
        return out


def _connection(**kwargs):
    conn = pymysql.connect(
        user="fake", password="", ssl_disabled=True, defer_connect=True, **kwargs
    )
    conn._sock = mock.Mock()
    conn._current_timeout = None
    conn.server_status = 0
    return conn


def _limit_through(response, count):
    """A result_max_bytes that exactly covers the first ``count`` packets."""
    return sum(len(p) for p in response.payloads[:count])


def _drain_from(response, count):
    """The exact drain budget needed when packet ``count`` is the first
    unread one: its payload plus the headers and payloads of the rest."""
    return len(response.payloads[count]) + sum(
        4 + len(p) for p in response.payloads[count + 1 :]
    )


class TestLimitParameters:
    @pytest.mark.parametrize("value", [True, False, 0, -1, 1.5, "100", b"x"])
    def test_result_max_bytes_invalid(self, value):
        with pytest.raises(ValueError):
            _connection(result_max_bytes=value)

    @pytest.mark.parametrize("value", [True, False, -1, 1.5, "0"])
    def test_result_drain_bytes_invalid(self, value):
        with pytest.raises(ValueError):
            _connection(result_drain_bytes=value)

    def test_valid_values(self):
        conn = _connection(result_max_bytes=1, result_drain_bytes=0)
        assert conn._result_max_bytes == 1
        assert conn._result_drain_bytes == 0
        conn = _connection(result_max_bytes=None, result_drain_bytes=10)
        assert conn._result_max_bytes is None
        conn = _connection()
        assert conn._result_max_bytes is None
        assert conn._result_drain_bytes == 0

    def test_limit_rejects_local_infile(self):
        with pytest.raises(ValueError, match="local_infile"):
            _connection(result_max_bytes=100, local_infile=True)
        # without a limit, local_infile is still fine
        _connection(local_infile=True)

    def test_error_is_operational_error(self):
        assert issubclass(err.ResponseLimitError, err.OperationalError)
        assert pymysql.ResponseLimitError is err.ResponseLimitError


class TestBufferedCursorLimit:
    def test_response_exactly_at_limit(self):
        response = Response().resultset(["a", "b"], [("1", "x"), ("2", "y")])
        conn = _connection(result_max_bytes=response.total_payload)
        with FakeServer(conn) as server:
            server.feed(response.to_bytes())
            cur = conn.cursor()
            assert cur.execute("SELECT a, b FROM t") == 2
            assert cur.fetchall() == (("1", "x"), ("2", "y"))
            assert cur.description is not None
        assert conn.open

    def test_limit_exceeded_stops_results_and_recovers(self):
        response = Response().resultset(["a"], [("1",), ("2",)])
        conn = _connection(
            result_max_bytes=response.total_payload - 1, result_drain_bytes=64
        )
        with FakeServer(conn) as server:
            server.feed(response.to_bytes())
            cur = conn.cursor()
            with pytest.raises(err.ResponseLimitError):
                cur.execute("SELECT a FROM t")
            # the response was drained, so the connection is reusable
            assert conn.open
            # the query is poisoned until a new query succeeds
            assert cur.description is None
            for method in (cur.fetchone, cur.fetchall, cur.fetchmany, cur.nextset):
                with pytest.raises(err.ResponseLimitError):
                    method()
            # connection recovery: a new query works on the same connection
            server.feed(Response().resultset(["n"], [("42",)]).to_bytes())
            cur.execute("SELECT 42")
            assert cur.description is not None
            assert cur.fetchall() == (("42",),)

    def test_no_drain_budget_closes_connection(self):
        response = Response().resultset(["a"], [("1",)])
        conn = _connection(result_max_bytes=1)  # result_drain_bytes=0
        with FakeServer(conn) as server:
            server.feed(response.to_bytes())
            cur = conn.cursor()
            with pytest.raises(err.ResponseLimitError):
                cur.execute("SELECT a FROM t")
            assert not conn.open

    def test_drain_budget_exact_boundary(self):
        response = Response().resultset(
            ["a"], [("x" * 100,), ("y" * 100,), ("z" * 100,)]
        )
        limit = _limit_through(response, 3)  # exceed at the first row
        drain = _drain_from(response, 3)
        # exactly enough drain budget: the connection survives
        conn = _connection(result_max_bytes=limit, result_drain_bytes=drain)
        with FakeServer(conn) as server:
            server.feed(response.to_bytes())
            with pytest.raises(err.ResponseLimitError):
                conn.query("SELECT a FROM t")
            assert conn.open
        # one byte short: the connection is closed
        conn = _connection(result_max_bytes=limit, result_drain_bytes=drain - 1)
        with FakeServer(conn) as server:
            server.feed(response.to_bytes())
            with pytest.raises(err.ResponseLimitError):
                conn.query("SELECT a FROM t")
            assert not conn.open

    def test_drain_reads_at_most_64kib_at_a_time(self):
        big = b"x" * (200 * 1024)
        response = Response().resultset(["a"], [(big,), ("1",)])
        limit = _limit_through(response, 3)  # exceed at the big row
        conn = _connection(
            result_max_bytes=limit, result_drain_bytes=_drain_from(response, 3)
        )
        with FakeServer(conn) as server:
            server.feed(response.to_bytes())
            with pytest.raises(err.ResponseLimitError):
                conn.query("SELECT a FROM t")
            assert conn.open
            # the 200KB payload was discarded in chunks of at most 64 KiB
            assert max(server.read_sizes) <= 64 * 1024
            assert 64 * 1024 in server.read_sizes

    def test_error_packet_counts_toward_limit(self):
        response = Response().error(errno=1064, message=b"syntax error")
        # the error packet fits: the normal MySQL error is raised
        conn = _connection(result_max_bytes=response.total_payload)
        with FakeServer(conn) as server:
            server.feed(response.to_bytes())
            with pytest.raises(err.ProgrammingError):
                conn.query("broken")
            assert conn.open
        # the error packet does not fit: ResponseLimitError, and the error
        # packet is a valid drain terminator so the connection survives
        conn = _connection(
            result_max_bytes=response.total_payload - 1,
            result_drain_bytes=response.total_payload,
        )
        with FakeServer(conn) as server:
            server.feed(response.to_bytes())
            with pytest.raises(err.ResponseLimitError):
                conn.query("broken")
            assert conn.open

    def test_followup_commands_are_not_charged(self):
        response = Response().resultset(["a"], [("1",)])
        conn = _connection(result_max_bytes=response.total_payload)
        with FakeServer(conn) as server:
            server.feed(response.to_bytes())
            conn.query("SELECT a FROM t")
            # the budget was exactly consumed and disarmed; COMMIT's OK
            # packet must not be charged to the finished query
            server.feed(Response().ok().to_bytes())
            conn.commit()
            assert conn.open

    def test_cursor_close_after_exceed_does_not_raise_again(self):
        response = Response().resultset(["a"], [("1",), ("2",)])
        limit = _limit_through(response, 4)  # exceed at the second row
        conn = _connection(result_max_bytes=limit, result_drain_bytes=64)
        with FakeServer(conn) as server:
            server.feed(response.to_bytes())
            cur = conn.cursor()
            with pytest.raises(err.ResponseLimitError):
                cur.execute("SELECT a FROM t")
            cur.close()
            assert cur.connection is None


class TestSSCursorLimit:
    # 20-byte rows leave enough headroom below the limit for the small
    # result set used to prove the connection is reusable afterwards.
    ROWS = [("r%d" % i + "x" * 18,) for i in range(4)]

    def test_exceed_mid_fetch_and_recover(self):
        response = Response().resultset(["a"], self.ROWS)
        limit = _limit_through(response, 5)  # header packets + two rows
        conn = _connection(
            result_max_bytes=limit, result_drain_bytes=_drain_from(response, 5)
        )
        with FakeServer(conn) as server:
            server.feed(response.to_bytes())
            cur = conn.cursor(cursors.SSCursor)
            cur.execute("SELECT a FROM t")
            assert cur.description is not None
            assert cur.fetchone() == self.ROWS[0]
            assert cur.fetchone() == self.ROWS[1]
            with pytest.raises(err.ResponseLimitError):
                cur.fetchone()
            # rows already delivered stay usable
            assert cur.description is None
            for method in (cur.fetchone, cur.fetchall, cur.fetchmany, cur.nextset):
                with pytest.raises(err.ResponseLimitError):
                    method()
            assert conn.open
            # the cursor recovers with a new query
            server.feed(Response().resultset(["n"], [("9",)]).to_bytes())
            cur.execute("SELECT 9")
            assert cur.description is not None
            assert cur.fetchone() == ("9",)
            assert cur.fetchone() is None

    def test_cleanup_for_next_command_hits_limit(self):
        response = Response().resultset(["a"], self.ROWS[:3])
        limit = _limit_through(response, 4)  # header packets + one row
        conn = _connection(
            result_max_bytes=limit, result_drain_bytes=_drain_from(response, 4)
        )
        with FakeServer(conn) as server:
            server.feed(response.to_bytes())
            cur = conn.cursor(cursors.SSCursor)
            cur.execute("SELECT a FROM t")
            assert cur.fetchone() == self.ROWS[0]
            # executing a new query must finish the unbuffered result first;
            # that hits the limit and the new command is not sent
            with (
                pytest.warns(UserWarning, match="unbuffered"),
                pytest.raises(err.ResponseLimitError),
            ):
                cur.execute("SELECT 2")
            assert len(server.written) == 1
            # the old response was drained, so the retry goes through
            server.feed(Response().resultset(["n"], [("2",)]).to_bytes())
            cur.execute("SELECT 2")
            assert len(server.written) == 2
            assert cur.fetchone() == ("2",)
            assert cur.fetchone() is None

    def test_close_uses_the_query_budget(self):
        response = Response().resultset(["a"], self.ROWS[:3])
        limit = _limit_through(response, 4)  # header packets + one row
        conn = _connection(
            result_max_bytes=limit, result_drain_bytes=_drain_from(response, 4)
        )
        with FakeServer(conn) as server:
            server.feed(response.to_bytes())
            cur = conn.cursor(cursors.SSCursor)
            cur.execute("SELECT a FROM t")
            assert cur.fetchone() == self.ROWS[0]
            # closing finishes the unbuffered result, which hits the limit
            with pytest.raises(err.ResponseLimitError):
                cur.close()
            assert cur.connection is None
            assert conn.open  # drained within budget
            # the connection is reusable with a fresh cursor
            server.feed(Response().resultset(["n"], [("5",)]).to_bytes())
            cur2 = conn.cursor()
            cur2.execute("SELECT 5")
            assert cur2.fetchall() == (("5",),)


class TestNextsetLimit:
    """Multi-statement scenarios mirroring pymysql/tests/test_nextset.py."""

    def test_budget_spans_result_sets(self):
        response = (
            Response().resultset(["a"], [("1",)], more=True).resultset(["b"], [("2",)])
        )
        conn = _connection(result_max_bytes=response.total_payload)
        with FakeServer(conn) as server:
            server.feed(response.to_bytes())
            cur = conn.cursor()
            cur.execute("SELECT 1; SELECT 2;")
            assert cur.fetchall() == (("1",),)
            assert cur.nextset()
            assert cur.fetchall() == (("2",),)
            assert cur.nextset() is None

    def test_ok_and_next(self):
        response = (
            Response()
            .resultset(["a"], [("1",)], more=True)
            .ok(more=True)
            .resultset(["b"], [("2",)])
        )
        conn = _connection(result_max_bytes=response.total_payload)
        with FakeServer(conn) as server:
            server.feed(response.to_bytes())
            cur = conn.cursor()
            cur.execute("SELECT 1; commit; SELECT 2;")
            assert cur.fetchall() == (("1",),)
            assert cur.nextset()
            assert cur.nextset()
            assert cur.fetchall() == (("2",),)
            assert not cur.nextset()

    def test_exceed_during_nextset(self):
        response = (
            Response().resultset(["a"], [("1",)], more=True).resultset(["b"], [("2",)])
        )
        limit = _limit_through(response, 5)  # the whole first result set
        conn = _connection(
            result_max_bytes=limit, result_drain_bytes=_drain_from(response, 5)
        )
        with FakeServer(conn) as server:
            server.feed(response.to_bytes())
            cur = conn.cursor()
            cur.execute("SELECT 1; SELECT 2;")
            assert cur.fetchall() == (("1",),)
            with pytest.raises(err.ResponseLimitError):
                cur.nextset()
            assert cur.description is None
            with pytest.raises(err.ResponseLimitError):
                cur.fetchall()
            assert conn.open
            server.feed(Response().resultset(["n"], [("7",)]).to_bytes())
            cur.execute("SELECT 7")
            assert cur.fetchall() == (("7",),)

    def test_skipped_nextset_cleanup_hits_limit(self):
        # like test_skip_nextset: a new execute() must clean up the pending
        # result sets of the previous query first
        response = (
            Response()
            .resultset(["a"], [("1" + "x" * 40,)], more=True)
            .resultset(["b"], [("2",)])
        )
        limit = _limit_through(response, 5)
        conn = _connection(
            result_max_bytes=limit, result_drain_bytes=_drain_from(response, 5)
        )
        with FakeServer(conn) as server:
            server.feed(response.to_bytes())
            cur = conn.cursor()
            cur.execute("SELECT 1; SELECT 2;")
            assert cur.fetchall() == (("1" + "x" * 40,),)
            # cleaning up the old response hits the limit for the first
            # time; the new command is not sent
            with pytest.raises(err.ResponseLimitError):
                cur.execute("SELECT 42")
            assert len(server.written) == 1
            # the old response was drained; the retry succeeds
            server.feed(Response().resultset(["n"], [("42",)]).to_bytes())
            cur.execute("SELECT 42")
            assert cur.fetchall() == (("42",),)
            assert len(server.written) == 2


class TestFragmentedPackets:
    def test_split_packet_payloads_add_up(self):
        big = b"x" * (MAX_PACKET_LEN + 10)
        response = Response().resultset(["a"], [(big,)])
        # the budget covers the summed fragment payloads exactly; the
        # 4-byte packet headers are not counted
        conn = _connection(result_max_bytes=response.total_payload)
        with FakeServer(conn) as server:
            server.feed(response.to_bytes())
            cur = conn.cursor()
            cur.execute("SELECT a FROM t")
            assert cur.fetchone() == (big.decode(),)
        assert conn.open

    def test_limit_stops_before_fragment_payload(self):
        big = b"x" * (MAX_PACKET_LEN + 10)
        response = Response().resultset(["a"], [(big,)])
        # the first row fragment (MAX_PACKET_LEN bytes) no longer fits
        limit = _limit_through(response, 3) + MAX_PACKET_LEN - 1
        conn = _connection(result_max_bytes=limit)
        with FakeServer(conn) as server:
            server.feed(response.to_bytes())
            cur = conn.cursor()
            with pytest.raises(err.ResponseLimitError):
                cur.execute("SELECT a FROM t")
            assert not conn.open
            # the oversized payload was never read
            assert MAX_PACKET_LEN not in server.read_sizes


class TestDrainFailure:
    def test_incomplete_response_closes_connection(self):
        response = Response().resultset(["a"], [("1",), ("2",)])
        limit = _limit_through(response, 4)  # exceed at the second row
        # the server disappears in the middle of the offending payload
        cut = sum(4 + len(p) for p in response.payloads[:4]) + 4 + 1
        conn = _connection(result_max_bytes=limit, result_drain_bytes=1024)
        with FakeServer(conn) as server:
            server.feed(response.to_bytes()[:cut])
            with pytest.raises(err.ResponseLimitError):
                conn.query("SELECT a FROM t")
            assert not conn.open

    def test_desynced_response_closes_connection(self):
        response = Response().resultset(["a"], [("1",), ("2",)])
        limit = _limit_through(response, 4)
        data = bytearray(response.to_bytes())
        # corrupt the sequence number of the packet after the offending one
        offset = sum(4 + len(p) for p in response.payloads[:5])
        data[offset + 3] = 0xFF
        conn = _connection(result_max_bytes=limit, result_drain_bytes=1024)
        with FakeServer(conn) as server:
            server.feed(bytes(data))
            with pytest.raises(err.ResponseLimitError):
                conn.query("SELECT a FROM t")
            assert not conn.open

    def test_unconfirmable_response_closes_connection(self):
        # a LOAD LOCAL packet cannot be answered when limits are enabled
        # (local_infile is rejected), so the endpoint cannot be confirmed
        response = Response()
        response.add(b"\xfb/etc/passwd")
        response.ok()
        conn = _connection(result_max_bytes=1, result_drain_bytes=1024)
        with FakeServer(conn) as server:
            server.feed(response.to_bytes())
            with pytest.raises(err.ResponseLimitError):
                conn.query("SELECT 1")
            assert not conn.open


class TestLoadLocalDataLimit:
    """Bulk rows built from pymysql/tests/data/load_local_data.txt."""

    @staticmethod
    def _rows():
        with open(LOAD_LOCAL_DATA, "rb") as f:
            return [(line,) for line in f.read().splitlines()]

    def test_exact_limit_and_recovery(self):
        rows = self._rows()
        response = Response().resultset(["line"], rows)
        total = response.total_payload
        # exactly at the limit the whole response is read
        conn = _connection(result_max_bytes=total)
        with FakeServer(conn) as server:
            server.feed(response.to_bytes())
            cur = conn.cursor()
            assert cur.execute("SELECT line FROM t") == len(rows)
            assert cur.fetchone()[0] == rows[0][0].decode()
        # one byte short the query fails, then the connection is reused
        conn = _connection(result_max_bytes=total - 1, result_drain_bytes=64)
        with FakeServer(conn) as server:
            server.feed(response.to_bytes())
            cur = conn.cursor()
            with pytest.raises(err.ResponseLimitError):
                cur.execute("SELECT line FROM t")
            assert conn.open
            server.feed(Response().resultset(["n"], [("1",)]).to_bytes())
            cur.execute("SELECT 1")
            assert cur.fetchone() == ("1",)

    def test_partial_limit_with_sscursor(self):
        rows = self._rows()
        response = Response().resultset(["line"], rows)
        limit = _limit_through(response, 103)  # header packets + 100 rows
        conn = _connection(
            result_max_bytes=limit, result_drain_bytes=_drain_from(response, 103)
        )
        with FakeServer(conn) as server:
            server.feed(response.to_bytes())
            cur = conn.cursor(cursors.SSCursor)
            cur.execute("SELECT line FROM t")
            fetched = []
            with pytest.raises(err.ResponseLimitError):
                while True:
                    row = cur.fetchone()
                    if row is None:
                        break
                    fetched.append(row)
            # 100 rows were delivered before the limit and stay usable
            assert len(fetched) == 100
            assert fetched[0][0] == rows[0][0].decode()
            assert conn.open
            # all drain reads were at most 64 KiB
            assert max(server.read_sizes) <= 64 * 1024


class TestAuthWithLimit:
    """The authentication state machine (test_auth_state_machine.py) is
    unaffected by response limits; only Connection.query() responses are
    charged."""

    def test_auth_exchange_is_not_charged(self):
        conn = pymysql.connect(
            user="router-user",
            password=b"router-password",
            ssl_disabled=True,
            defer_connect=True,
            result_max_bytes=100,
        )
        conn.server_version = "8.0.0"
        conn.server_capabilities = CLIENT.PLUGIN_AUTH | CLIENT.SECURE_CONNECTION
        conn.client_flag = CLIENT.PLUGIN_AUTH | CLIENT.SECURE_CONNECTION
        conn.salt = b"01234567890123456789"
        conn._auth_plugin_name = "caching_sha2_password"
        conn._secure = True
        packets = [
            MysqlPacket(b"\x01\x04", "utf8"),
            MysqlPacket(b"\0\0\0\2\0\0\0", "utf8"),
        ]
        with (
            mock.patch.object(conn, "write_packet"),
            mock.patch.object(conn, "_read_packet", side_effect=packets),
        ):
            conn._request_authentication()
        assert conn._result_budget is None
