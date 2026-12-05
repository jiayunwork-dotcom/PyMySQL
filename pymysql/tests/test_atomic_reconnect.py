"""In-process protocol tests for atomic session replacement.

These tests drive the real client protocol over a ``socket.socketpair()``: a
small fake MySQL server thread speaks just enough of the wire protocol
(handshake, authentication, COM_QUERY/COM_QUIT) to exercise
``Connection.connect(sock=...)`` with ``atomic_reconnect=True`` end to end.
No running MySQL server is required.
"""

import contextlib
import socket
import struct
import threading
import unittest

import pymysql
from pymysql import err
from pymysql.constants import CLIENT, COMMAND, FIELD_TYPE, SERVER_STATUS

# A minimal OK packet payload (header byte 0 plus the required fixed fields).
_OK = b"\x00\x00\x00\x00\x00\x00\x00"


def _lenenc_str(value):
    if isinstance(value, str):
        value = value.encode()
    assert len(value) < 251
    return bytes([len(value)]) + value


def _packet(payload, seq):
    return len(payload).to_bytes(3, "little") + bytes([seq & 0xFF]) + payload


def _handshake_packet(status=0):
    caps = (
        CLIENT.LONG_PASSWORD
        | CLIENT.LONG_FLAG
        | CLIENT.PROTOCOL_41
        | CLIENT.TRANSACTIONS
        | CLIENT.SECURE_CONNECTION
        | CLIENT.MULTI_RESULTS
        | CLIENT.PLUGIN_AUTH
        | CLIENT.PLUGIN_AUTH_LENENC_CLIENT_DATA
        | CLIENT.CONNECT_ATTRS
    )
    salt = b"0123456789abcdef0123"  # 20 bytes
    data = bytearray()
    data += bytes([10])  # protocol version
    data += b"8.0.0-fake\x00"
    data += struct.pack("<I", 4242)  # thread id
    data += salt[:8] + b"\x00"  # auth-plugin-data-part-1 + filler
    data += struct.pack("<H", caps & 0xFFFF)
    data += bytes([45])  # utf8mb4_general_ci
    data += struct.pack("<H", status)
    data += struct.pack("<H", caps >> 16)
    data += bytes([21])  # auth-plugin-data length (max(12, 21-9) = 12)
    data += b"\x00" * 10  # reserved
    data += salt[8:20]
    data += b"\x00"  # filler
    data += b"mysql_native_password\x00"
    return bytes(data)


def _field_descriptor(name, type_code=FIELD_TYPE.VAR_STRING, charsetnr=45):
    return (
        b"\x03def"  # catalog
        + b"\x00"  # db
        + b"\x00"  # table
        + b"\x00"  # org_table
        + _lenenc_str(name)
        + b"\x00"  # org_name
        + b"\x00"  # filler
        + struct.pack("<H", charsetnr)
        + struct.pack("<I", 255)  # column length
        + struct.pack("<B", type_code)
        + struct.pack("<H", 0)  # flags
        + struct.pack("<B", 0)  # decimals
        + b"\x00\x00"  # filler
    )


def _eof_packet(more=False):
    status = SERVER_STATUS.SERVER_MORE_RESULTS_EXISTS if more else 0
    return b"\xfe" + struct.pack("<HH", 0, status)


def _result_payloads(rows, more=False, type_code=FIELD_TYPE.VAR_STRING):
    """A single-column result set, one payload per wire packet."""
    payloads = [b"\x01", _field_descriptor("v", type_code), _eof_packet()]
    for row in rows:
        value = row[0] if isinstance(row, (tuple, list)) else row
        payloads.append(_lenenc_str(value))
    payloads.append(_eof_packet(more=more))
    return payloads


def _error_payload(error_code=1105, message=b"init failed"):
    return b"\xff" + struct.pack("<h", error_code) + b"#HY000" + message


class Stalled:
    """A response group the fake server holds back until released."""

    def __init__(self, payloads):
        self.payloads = payloads
        self.release = threading.Event()
        self.waiting = threading.Event()


class FakeMySQLServer:
    """A scripted, in-process MySQL server bound to one end of a socketpair."""

    def __init__(self, responses=None, *, handshake_status=0, stall_handshake=False):
        self.client_sock, self.server_sock = socket.socketpair()
        self._responses = list(responses or [])
        self._index = 0
        self._handshake_status = handshake_status
        self._handshake_release = threading.Event()
        if not stall_handshake:
            self._handshake_release.set()
        self.handshake_waiting = threading.Event()
        self.queries = []
        self.thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        self.thread.start()
        return self

    def release_handshake(self):
        self._handshake_release.set()

    def close(self):
        self._handshake_release.set()
        for sock in (self.client_sock, self.server_sock):
            with contextlib.suppress(OSError):
                sock.close()

    def _send(self, payload, seq):
        self.server_sock.sendall(_packet(payload, seq))

    @staticmethod
    def _read_exact(rf, length):
        chunks = []
        remaining = length
        while remaining:
            chunk = rf.read(remaining)
            if not chunk:
                return None
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _read_command(self, rf):
        header = rf.read(4)
        if len(header) < 4:
            return None
        length = int.from_bytes(header[:3], "little")
        return self._read_exact(rf, length)

    def _run(self):
        rf = self.server_sock.makefile("rb")
        try:
            if not self._handshake_release.is_set():
                self.handshake_waiting.set()
                self._handshake_release.wait()
            self._send(_handshake_packet(self._handshake_status), 0)

            auth = self._read_command(rf)
            if auth is None:
                return
            self._send(_OK, 2)

            while True:
                body = self._read_command(rf)
                if body is None or not body:
                    return
                if body[0] == COMMAND.COM_QUIT:
                    return
                self.queries.append(body[1:])
                if self._index < len(self._responses):
                    group = self._responses[self._index]
                else:
                    group = [_OK]
                self._index += 1
                if isinstance(group, Stalled):
                    group.waiting.set()
                    group.release.wait()
                    group = group.payloads
                for seq, payload in enumerate(group, start=1):
                    self._send(payload, seq)
        except (OSError, ValueError):
            pass
        finally:
            with contextlib.suppress(Exception):
                rf.close()


class AtomicReconnectTestCase(unittest.TestCase):
    def make_conn(self, **kwargs):
        params = {
            "user": "atomic",
            "password": "",
            "ssl_disabled": True,
            "defer_connect": True,
        }
        params.update(kwargs)
        conn = pymysql.connect(**params)
        self.addCleanup(self._silent_close, conn)
        return conn

    def start_server(self, responses=None, **kwargs):
        server = FakeMySQLServer(responses, **kwargs).start()
        self.addCleanup(server.close)
        return server

    @staticmethod
    def _silent_close(conn):
        with contextlib.suppress(Exception):
            conn.close()

    def connect_first(self, conn, server):
        conn.connect(server.client_sock)


class TestAtomicReconnectOption(AtomicReconnectTestCase):
    def test_non_bool_raises_type_error(self):
        for value in (1, 0, "yes", None, object()):
            with self.assertRaises(TypeError):
                pymysql.connect(
                    user="atomic",
                    password="",
                    ssl_disabled=True,
                    defer_connect=True,
                    atomic_reconnect=value,
                )

    def test_bool_accepted_by_factory_and_constructor(self):
        conn = self.make_conn(atomic_reconnect=True)
        self.assertTrue(conn._atomic_reconnect)
        self.assertFalse(self.make_conn(atomic_reconnect=False)._atomic_reconnect)

    def test_first_connect_uses_default_path(self):
        """Deferred first connections behave exactly like the legacy path."""
        server = self.start_server([[_OK], _result_payloads([("ok",)])])
        conn = self.make_conn(atomic_reconnect=True)
        self.connect_first(conn, server)
        cur = conn.cursor()
        cur.execute("SELECT 1")
        self.assertEqual(cur.fetchall(), (("ok",),))
        self.assertEqual(server.queries[0], b"SET NAMES utf8mb4")


class TestAtomicReplacement(AtomicReconnectTestCase):
    config_init_command = "SET @marker=1"

    def _config_server(self, extra=None):
        responses = [[_OK], [_OK], [_OK]]  # SET NAMES, init_command, autocommit
        if extra:
            responses.extend(extra)
        return self.start_server(responses)

    def test_replacement_replays_original_configuration(self):
        """Handshake, auth, charset, init_command and autocommit all run."""
        conn = self.make_conn(
            atomic_reconnect=True,
            init_command=self.config_init_command,
            autocommit=True,
        )
        first = self._config_server([_result_payloads([("old",)])])
        self.connect_first(conn, first)
        self.assertEqual(
            first.queries,
            [b"SET NAMES utf8mb4", b"SET @marker=1", b"SET AUTOCOMMIT = 1"],
        )

        replacement = self._config_server([_result_payloads([("new",)])])
        conn.connect(replacement.client_sock)
        self.assertEqual(
            replacement.queries,
            [b"SET NAMES utf8mb4", b"SET @marker=1", b"SET AUTOCOMMIT = 1"],
        )

        # New queries go only to the replacement socket.
        before = len(first.queries)
        cur = conn.cursor()
        cur.execute("SELECT 1")
        self.assertEqual(cur.fetchall(), (("new",),))
        self.assertEqual(len(first.queries), before)
        self.assertEqual(replacement.queries[-1], b"SELECT 1")

    def test_handshake_stall_keeps_old_session_readable(self):
        """The caller blocks on the new handshake; the old stream still reads."""
        conn = self.make_conn(atomic_reconnect=True)
        old = self.start_server([[_OK], _result_payloads([("r1",), ("r2",)])])
        self.connect_first(conn, old)
        old_cur = conn.cursor(pymysql.cursors.SSCursor)
        old_cur.execute("SELECT 1")
        self.assertEqual(old_cur.fetchone(), ("r1",))

        stalled = self.start_server([[_OK]], stall_handshake=True)
        outcome = {}

        def replace():
            try:
                conn.connect(stalled.client_sock)
                outcome["ok"] = True
            except BaseException as e:
                outcome["error"] = e

        thread = threading.Thread(target=replace)
        thread.start()
        # The replacement is stuck reading the handshake packet.
        self.assertTrue(stalled.handshake_waiting.wait(5))
        self.assertTrue(thread.is_alive())

        # Old session is untouched: continue reading the old unbuffered stream.
        self.assertEqual(old_cur.fetchone(), ("r2",))
        # Leave the old stream partially consumed for the post-swap check.

        stalled.release_handshake()
        thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertIsNone(outcome.get("error"))
        self.assertTrue(outcome.get("ok"))

        # After the swap the old cursor is stale, the new session works.
        with self.assertRaises(err.InterfaceError):
            old_cur.fetchone()
        cur = conn.cursor()
        cur.execute("SELECT 1")
        self.assertIsNotNone(cur.fetchall())

    def test_old_session_queries_while_replacement_is_stalled(self):
        """A stalled replacement must not block fresh queries on the old session."""
        conn = self.make_conn(atomic_reconnect=True)
        old = self.start_server([[_OK], _result_payloads([("old",)])])
        self.connect_first(conn, old)

        stalled_init = Stalled([_OK])  # withhold the SET NAMES reply
        new = self.start_server([stalled_init])
        outcome = {}

        def replace():
            try:
                conn.connect(new.client_sock)
                outcome["ok"] = True
            except BaseException as e:
                outcome["error"] = e

        thread = threading.Thread(target=replace)
        thread.start()
        self.assertTrue(stalled_init.waiting.wait(5))

        # The old session issues a real query while the new one is initializing.
        old_cur = conn.cursor()
        old_cur.execute("SELECT 1")
        self.assertEqual(old_cur.fetchall(), (("old",),))
        old_cur.close()

        stalled_init.release.set()
        thread.join(5)
        self.assertIsNone(outcome.get("error"))
        self.assertTrue(outcome.get("ok"))

    def test_failed_init_keeps_old_session_and_allows_retry(self):
        """A mid-init failure closes only the new socket and retries cleanly."""
        conn = self.make_conn(atomic_reconnect=True)
        old = self.start_server([[_OK], _result_payloads([("r1",), ("r2",), ("r3",)])])
        self.connect_first(conn, old)
        old_cur = conn.cursor(pymysql.cursors.SSCursor)
        old_cur.execute("SELECT 1")
        self.assertEqual(old_cur.fetchone(), ("r1",))

        broken = self.start_server([[_error_payload()]])
        with self.assertRaises(err.OperationalError) as cm:
            conn.connect(broken.client_sock)
        self.assertEqual(cm.exception.args[0], 1105)

        # Old session, its transaction and cursor progress survive.
        self.assertEqual(old_cur.fetchone(), ("r2",))
        self.assertEqual(old_cur.fetchone(), ("r3",))

        # Retrying with a fresh socket succeeds.
        good = self.start_server([[_OK], _result_payloads([("new",)])])
        conn.connect(good.client_sock)
        cur = conn.cursor()
        cur.execute("SELECT 1")
        self.assertEqual(cur.fetchall(), (("new",),))

    def test_two_replacements_from_same_session_only_one_wins(self):
        conn = self.make_conn(atomic_reconnect=True)
        old = self.start_server([[_OK]])
        self.connect_first(conn, old)

        servers = [
            self.start_server(
                [[_OK], _result_payloads([(label,)])], stall_handshake=True
            )
            for label in ("a", "b")
        ]
        outcomes = []

        def replace(server):
            try:
                conn.connect(server.client_sock)
                outcomes.append(("ok", None))
            except BaseException as e:
                outcomes.append(("error", e))

        threads = [
            threading.Thread(target=replace, args=(server,)) for server in servers
        ]
        for thread in threads:
            thread.start()
        for server in servers:
            self.assertTrue(server.handshake_waiting.wait(5))
        for server in servers:
            server.release_handshake()
        for thread in threads:
            thread.join(5)
            self.assertFalse(thread.is_alive())

        oks = [o for o in outcomes if o[0] == "ok"]
        errors = [o for o in outcomes if o[0] == "error"]
        self.assertEqual(len(oks), 1)
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0][1], err.InterfaceError)

        # The loser closes its own socket: the fake server side sees EOF and
        # stops listening, while the winner remains connected.
        cur = conn.cursor()
        cur.execute("SELECT 1")
        surviving = cur.fetchall()

        losers = [s for s in servers if b"SELECT 1" not in s.queries]
        winners = [s for s in servers if b"SELECT 1" in s.queries]
        self.assertEqual((len(losers), len(winners)), (1, 1))
        losers[0].thread.join(5)
        self.assertFalse(losers[0].thread.is_alive())
        self.assertTrue(winners[0].thread.is_alive())
        self.assertEqual(
            surviving, (("a",),) if winners[0] is servers[0] else (("b",),)
        )

        # The surviving session is fully usable.
        self.assertIsNotNone(surviving)

    def test_close_during_init_makes_late_success_stale(self):
        conn = self.make_conn(atomic_reconnect=True)
        old = self.start_server([[_OK]])
        self.connect_first(conn, old)

        stalled_init = Stalled([_OK])  # SET NAMES response is withheld
        new_server = self.start_server([stalled_init])
        outcome = {}

        def replace():
            try:
                conn.connect(new_server.client_sock)
                outcome["ok"] = True
            except BaseException as e:
                outcome["error"] = e

        thread = threading.Thread(target=replace)
        thread.start()
        # Wait until the builder is stuck waiting for the SET NAMES reply.
        self.assertTrue(stalled_init.waiting.wait(5))

        conn.close()  # explicit close while the new session is initializing
        stalled_init.release.set()

        thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertIsInstance(outcome.get("error"), err.InterfaceError)


class TestCursorBehaviorAfterReplacement(AtomicReconnectTestCase):
    def _connect_with(self, responses):
        conn = self.make_conn(atomic_reconnect=True)
        server = self.start_server(responses)
        self.connect_first(conn, server)
        return conn, server

    def _replace(self, conn, extra=None):
        responses = [[_OK]]
        if extra:
            responses.extend(extra)
        server = self.start_server(responses)
        conn.connect(server.client_sock)
        return server

    def test_buffered_cursor_rows_survive(self):
        conn, old = self._connect_with(
            [[_OK], _result_payloads([("r1",), ("r2",), ("r3",)])]
        )
        cur = conn.cursor()
        cur.execute("SELECT 1")
        cur.fetchone()  # partially consume the buffered result
        old_query_count = len(old.queries)

        new = self._replace(conn, [_result_payloads([("new",)])])

        # Buffered rows are local; all of them can still be read.
        self.assertEqual(cur.fetchall(), (("r2",), ("r3",)))
        # The replacement did not consult the old session.
        self.assertEqual(len(old.queries), old_query_count)
        cur.close()
        # Closing the stale cursor must not touch the new session either.
        self.assertEqual(new.queries, [b"SET NAMES utf8mb4"])

        fresh = conn.cursor()
        fresh.execute("SELECT 1")
        self.assertEqual(fresh.fetchall(), (("new",),))

    def test_unrelated_nextset_still_works(self):
        """A valid multi-result cursor is unaffected by the new guards."""
        conn, _ = self._connect_with(
            [
                [_OK],
                _result_payloads([("a",)], more=True) + _result_payloads([("b",)]),
            ]
        )
        cur = conn.cursor()
        cur.execute("SELECT 1; SELECT 2")
        self.assertEqual(cur.fetchall(), (("a",),))
        self.assertTrue(cur.nextset())
        self.assertEqual(cur.fetchall(), (("b",),))
        self.assertFalse(cur.nextset())
        cur.close()

    def test_stale_nextset_raises(self):
        conn, _ = self._connect_with(
            [
                [_OK],
                _result_payloads([("a",)], more=True) + _result_payloads([("b",)]),
            ]
        )
        cur = conn.cursor()
        cur.execute("SELECT 1; SELECT 2")
        self.assertEqual(cur.fetchall(), (("a",),))

        self._replace(conn, [_result_payloads([("new",)])])
        with self.assertRaises(err.InterfaceError):
            cur.nextset()
        # Old cursor may still be closed safely.
        cur.close()

    def test_sscursor_partial_stream_raises(self):
        conn, _ = self._connect_with(
            [[_OK], _result_payloads([("r1",), ("r2",), ("r3",)])]
        )
        cur = conn.cursor(pymysql.cursors.SSCursor)
        cur.execute("SELECT 1")
        self.assertEqual(cur.fetchone(), ("r1",))

        self._replace(conn, [_result_payloads([("new",)])])

        for operation in (
            cur.fetchone,
            cur.read_next,
            cur.fetchall,
            lambda: cur.fetchmany(2),
            lambda: cur.scroll(1),
            lambda: list(cur),
            lambda: list(cur.fetchall_unbuffered()),
        ):
            with self.assertRaises(err.InterfaceError):
                operation()

        cur.close()

    def test_re_execute_on_unclosed_stale_cursor_uses_new_session(self):
        conn, _ = self._connect_with([[_OK], _result_payloads([("old",)])])
        cur = conn.cursor()
        cur.execute("SELECT 1")
        self.assertEqual(cur.fetchall(), (("old",),))

        new = self._replace(conn, [_result_payloads([("new",)])])
        cur.execute("SELECT 1")  # same, unclosed cursor
        self.assertEqual(cur.fetchall(), (("new",),))
        self.assertEqual(new.queries[-1], b"SELECT 1")


if __name__ == "__main__":
    unittest.main()
