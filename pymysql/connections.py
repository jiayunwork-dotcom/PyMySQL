# Python implementation of the MySQL client-server protocol
# http://dev.mysql.com/doc/internals/en/client-server-protocol.html
# Error codes:
# https://dev.mysql.com/doc/refman/5.5/en/error-handling.html
from __future__ import annotations

import contextlib
import errno
import os
import socket
import struct
import sys
import threading
import traceback
import warnings

from . import VERSION_STRING, _auth, converters, err
from .charset import charset_by_id, charset_by_name
from .constants import CLIENT, COMMAND, CR, ER, FIELD_TYPE, SERVER_STATUS
from .cursors import Cursor
from .local_infile import (
    LocalInfilePolicy,
    _LocalInfileStatement,
    statement_filename,
)
from .optionfile import Parser
from .protocol import (
    EOFPacketWrapper,
    FieldDescriptorPacket,
    LoadLocalPacketWrapper,
    MysqlPacket,
    OKPacketWrapper,
    dump_packet,
)

try:
    import ssl

    SSL_ENABLED = True
except ImportError:
    ssl = None
    SSL_ENABLED = False

try:
    import getpass

    DEFAULT_USER = getpass.getuser()
    del getpass
except (ImportError, KeyError, OSError):
    # When there's no entry in OS database for a current user:
    # KeyError is raised in Python 3.12 and below.
    # OSError is raised in Python 3.13+
    DEFAULT_USER = None

DEBUG = False
_DEFAULT_AUTH_PLUGIN = None  # if this is not None, use it instead of server's default.

TEXT_TYPES = {
    FIELD_TYPE.BIT,
    FIELD_TYPE.BLOB,
    FIELD_TYPE.LONG_BLOB,
    FIELD_TYPE.MEDIUM_BLOB,
    FIELD_TYPE.STRING,
    FIELD_TYPE.TINY_BLOB,
    FIELD_TYPE.VAR_STRING,
    FIELD_TYPE.VARCHAR,
    FIELD_TYPE.GEOMETRY,
}


DEFAULT_CHARSET = "utf8mb4"

MAX_PACKET_LEN = 2**24 - 1


def _pack_int24(n):
    return struct.pack("<I", n)[:3]


# https://dev.mysql.com/doc/internals/en/integer.html#packet-Protocol::LengthEncodedInteger
def _lenenc_int(i):
    if i < 0:
        raise ValueError(
            "Encoding %d is less than 0 - no representation in LengthEncodedInteger" % i
        )
    elif i < 0xFB:
        return bytes([i])
    elif i < (1 << 16):
        return b"\xfc" + struct.pack("<H", i)
    elif i < (1 << 24):
        return b"\xfd" + struct.pack("<I", i)[:3]
    elif i < (1 << 64):
        return b"\xfe" + struct.pack("<Q", i)
    else:
        raise ValueError(
            f"Encoding {i:x} is larger than {1 << 64:x} - no representation in LengthEncodedInteger"
        )


class _ResultBudget:
    """Per-query response byte budget.

    One instance is armed by :meth:`Connection.query` when
    ``result_max_bytes`` is set and stays armed until the query's whole
    response (including any follow-up result sets read through
    ``next_result()``) has been consumed.  The payload of every packet of
    the response - column definitions, rows, status and error packets - is
    charged to :attr:`used`; the 4-byte packet headers are not counted and
    fragments of a split packet add up.

    The object also follows the response structure so that, when the limit
    is exceeded, the remainder of the response can be drained and discarded
    within ``result_drain_bytes`` to keep the connection usable.
    """

    # What the next logical packet on the wire is expected to be.
    RESULT_START = 0  # first packet of a result (OK, error or field count)
    FIELD = 1  # column definition
    FIELDS_EOF = 2  # EOF packet terminating the column definitions
    ROW = 3  # row packet, or the EOF packet terminating the rows
    DONE = 4  # the response's final OK, EOF or error packet was read
    UNKNOWN = 5  # the structure cannot be confirmed; draining is unsafe

    #: Bytes kept of a drained packet for classification.  Enough for the
    #: field count, and for the server status of an OK or EOF packet.
    HEAD_SIZE = 24
    #: Discarded bytes held in memory at a time while draining.
    CHUNK_SIZE = 64 * 1024

    def __init__(self, connection, max_bytes, drain_bytes):
        self.connection = connection
        self.max_bytes = max_bytes
        self.drain_bytes = drain_bytes
        self.used = 0
        self.exceeded = False
        self.state = self.RESULT_START
        self.pending_fields = 0
        self.last_server_status = None

    def check_payload(self, size, logical_head):
        """Account for the fragment payload of ``size`` bytes whose header
        was just read, before the payload itself is read.

        ``logical_head`` is the head of the current logical packet when the
        fragment is a continuation of a split (>16MB) packet, else None.
        Raises :class:`pymysql.err.ResponseLimitError` when the payload does
        not fit the budget; a payload that exactly reaches the limit fits.
        """
        if size > self.max_bytes - self.used:
            self.exceed(size, logical_head)

    def charge(self, size):
        """Charge ``size`` payload bytes that were just read."""
        self.used += size

    def note_packet(self, data):
        """Advance the response structure with a fully read logical packet."""
        self._advance(data, len(data))

    def exceed(self, first_size, logical_head):
        """Handle a budget exceedance.

        Stops result building, tries to drain the rest of the response
        within ``drain_bytes`` so the connection stays usable, closes the
        connection when that is not possible, and always raises
        :class:`pymysql.err.ResponseLimitError`.
        """
        self.exceeded = True
        conn = self.connection
        conn._result_budget = None
        drained = False
        try:
            drained = self._drain(first_size, logical_head)
        except Exception:
            drained = False
        if drained:
            # The response is fully consumed; keep the connection usable.
            result = conn._result
            if result is not None:
                result.unbuffered_active = False
                result.has_next = False
                result.connection = None
            if self.last_server_status is not None:
                conn.server_status = self.last_server_status
        else:
            conn._force_close()
        raise err.ResponseLimitError(
            f"query response exceeded the result_max_bytes limit of "
            f"{self.max_bytes} bytes"
            + (
                "; the response was drained and the connection is reusable"
                if drained
                else "; the connection was closed"
            )
        )

    def _drain(self, first_size, logical_head):
        """Read and discard the rest of the response.

        ``first_size`` is the unread payload size of the packet that
        exceeded the budget; its header was already consumed and is not
        charged.  Every following packet header and payload counts against
        the drain budget.  Returns True only when the query's final OK, EOF
        or error packet was reached within the budget.
        """
        conn = self.connection
        left = self.drain_bytes
        size = first_size
        need_header = False
        head = logical_head
        # A continued logical packet already had at least one full fragment.
        logical_total = MAX_PACKET_LEN if head is not None else 0
        while True:
            if need_header:
                if left < 4:
                    return False
                header = self._drain_read(4)
                if header is None or len(header) < 4:
                    return False
                left -= 4
                btrl, btrh, seq = struct.unpack("<HBB", header)
                if seq != conn._next_seq_id:
                    return False
                conn._next_seq_id = (conn._next_seq_id + 1) % 256
                size = btrl + (btrh << 16)
            if size > left:
                return False
            left -= size
            frag_head = self._drain_read(size)
            if frag_head is None:
                return False
            logical_total += size
            if head is None:
                head = frag_head
            if size == MAX_PACKET_LEN:
                # The logical packet continues in the next fragment.
                need_header = True
                continue
            self._advance(head, logical_total)
            if self.state == self.DONE:
                return True
            if self.state == self.UNKNOWN:
                return False
            head = None
            logical_total = 0
            need_header = True

    def _drain_read(self, n):
        """Read and discard ``n`` bytes, keeping only the head bytes.

        Returns None when the read fails.  Never holds more than
        CHUNK_SIZE discarded bytes in memory at a time.
        """
        head = b""
        read = self.connection._read_bytes
        try:
            while n > 0:
                chunk = read(min(n, self.CHUNK_SIZE))
                if not head:
                    head = chunk[: self.HEAD_SIZE]
                n -= len(chunk)
        except Exception:
            return None
        return head

    def _advance(self, head, total_len):
        """Advance the response structure with one logical packet.

        ``head`` holds the first bytes of the payload (the whole payload
        when it fits in HEAD_SIZE) and ``total_len`` its full length.
        """
        first = head[0] if head else None
        if first == 0xFF:
            # An error packet terminates the whole response.
            self.state = self.DONE
            return
        if self.state == self.RESULT_START:
            if first == 0x00 and total_len >= 7:
                self._finish_statement(self._ok_server_status(head))
            elif first == 0xFB:
                # LOAD DATA LOCAL request: local_infile is rejected when a
                # limit is configured, so this cannot be confirmed.
                self.state = self.UNKNOWN
            else:
                count = self._lenenc_value(head)
                if count is None:
                    self.state = self.UNKNOWN
                else:
                    self.pending_fields = count
                    self.state = self.FIELDS_EOF if count == 0 else self.FIELD
        elif self.state == self.FIELD:
            self.pending_fields -= 1
            if self.pending_fields <= 0:
                self.state = self.FIELDS_EOF
        elif self.state == self.FIELDS_EOF:
            if first == 0xFE and total_len < 9:
                self.state = self.ROW
            else:
                self.state = self.UNKNOWN
        elif self.state == self.ROW and first == 0xFE and total_len < 9:
            self._finish_statement(self._eof_server_status(head))
        # DONE and UNKNOWN are terminal.

    def _finish_statement(self, server_status):
        if server_status is None:
            self.state = self.UNKNOWN
            return
        self.last_server_status = server_status
        if server_status & SERVER_STATUS.SERVER_MORE_RESULTS_EXISTS:
            self.state = self.RESULT_START
        else:
            self.state = self.DONE

    @staticmethod
    def _lenenc_value(head):
        """Read a length-encoded integer from the start of ``head``."""
        if not head:
            return None
        c = head[0]
        if c < 0xFB:
            return c
        if c == 0xFC and len(head) >= 3:
            return struct.unpack_from("<H", head, 1)[0]
        if c == 0xFD and len(head) >= 4:
            low, high = struct.unpack_from("<HB", head, 1)
            return low + (high << 16)
        if c == 0xFE and len(head) >= 9:
            return struct.unpack_from("<Q", head, 1)[0]
        return None

    @classmethod
    def _ok_server_status(cls, head):
        """Extract the server status from an OK packet head, if present."""
        pos = 1  # skip the 0x00 header
        for _ in range(2):  # affected_rows, insert_id (length-encoded)
            value = cls._lenenc_value(head[pos:])
            if value is None:
                return None
            pos += cls._lenenc_size(head[pos])
        if pos + 2 > len(head):
            return None
        return struct.unpack_from("<H", head, pos)[0]

    @staticmethod
    def _lenenc_size(first_byte):
        if first_byte < 0xFB:
            return 1
        if first_byte == 0xFC:
            return 3
        if first_byte == 0xFD:
            return 4
        return 9

    @staticmethod
    def _eof_server_status(head):
        if len(head) < 5:
            return None
        return struct.unpack_from("<H", head, 3)[0]


class Connection:
    """
    Representation of a socket with a mysql server.

    The proper way to get an instance of this class is to call
    connect().

    Establish a connection to the MySQL database. Accepts several
    arguments:

    :param host: Host where the database server is located.
    :param user: Username to log in as.
    :param password: Password to use.
    :param database: Database to use, None to not use a particular one.
    :param port: MySQL port to use, default is usually OK. (default: 3306)
    :param bind_address: When the client has multiple network interfaces, specify
        the interface from which to connect to the host. Argument can be
        a hostname or an IP address.
    :param unix_socket: Use a unix socket rather than TCP/IP.
    :param read_timeout: The timeout for reading from the connection in seconds.
        (default: None - no timeout)
    :param write_timeout: The timeout for writing to the connection in seconds.
        (default: None - no timeout)
    :param str charset: Charset to use. "utf8" (or "utf8mb4") is recommended.
        legacy multibyte encodings may pose security risks.
        Do not use such encodings for public-facing systems.
    :param str collation: Collation name to use.
    :param sql_mode: Default SQL_MODE to use.
    :param read_default_file:
        Specifies  my.cnf file to read these parameters from under the [client] section.
    :param conv:
        Conversion dictionary to use instead of the default one.
        This is used to provide custom marshalling and unmarshalling of types.
        See converters.
    :param use_unicode:
        Whether or not to default to unicode strings.
        This option defaults to true.
    :param client_flag: Custom flags to send to MySQL. Find potential values in constants.CLIENT.
    :param cursorclass: Custom cursor class to use.
    :param init_command: Initial SQL statement to run when connection is established.
    :param connect_timeout: The timeout for connecting to the database in seconds.
        (default: 10, min: 1, max: 31536000)
    :param ssl: An ssl.SSLContext, or a dict of arguments similar to mysql_ssl_set()'s parameters.
        Passing a dict is deprecated; use the individual ``ssl_*`` parameters or an
        ``ssl.SSLContext`` instead.
    :param ssl_ca: Path to the file that contains a PEM-formatted CA certificate.
    :param ssl_cert: Path to the file that contains a PEM-formatted client certificate.
    :param ssl_disabled: A boolean value that disables usage of TLS. Unlike other SSL options,
        setting this to True explicitly prohibits the use of TLS, even if the server supports it.
    :param ssl_key: Path to the file that contains a PEM-formatted private key for
        the client certificate.
    :param ssl_key_password: The password for the client certificate private key.
    :param ssl_verify_cert: Set to true to check the server certificate's validity.
    :param ssl_verify_identity: Set to true to check the server's identity.
    :param read_default_group: Group to read from in the configuration file.
    :param autocommit: Autocommit mode. None means use server default. (default: False)
    :param local_infile: Boolean to enable the use of LOAD DATA LOCAL command. (default: False)
    :param local_infile_policy: Optional :class:`~pymysql.LocalInfilePolicy`
        restricting which files the server may request through
        ``LOAD DATA LOCAL INFILE``.  Ignored unless ``local_infile`` is true.
        When set, a file is only sent if the current cursor's statement is a
        single ``LOAD DATA LOCAL INFILE`` statement whose filename matches the
        server request, and the file passes the policy's root, symlink and
        size checks. (default: None, legacy behavior)
    :param max_allowed_packet: Max size of packet sent to server in bytes. (default: 16MB)
        Only used to limit size of "LOAD LOCAL INFILE" data packet smaller than default (16KB).
    :param result_max_bytes: Max total size, in bytes, of the payload a single
        query response may have, counted from :meth:`query` until the whole
        response has been read.  Column definitions, rows, status and error
        packets all share the same budget; the 4-byte packet headers are not
        counted, and a response that exactly reaches the limit is allowed.
        When the limit is exceeded, result building stops and
        :class:`pymysql.err.ResponseLimitError` is raised.  Cannot be combined
        with ``local_infile``.  None means no limit. (default: None)
    :param result_drain_bytes: How many bytes may be read to discard the
        remainder of an over-limit response, counting from the unread payload
        of the offending packet and including all following packet headers and
        payloads.  The connection stays usable only if the query's final OK,
        EOF or error packet is reached within this budget; otherwise it is
        closed.  Discarded bytes are held in memory at most 64 KiB at a time
        and rows are not converted while draining.  Only meaningful together
        with ``result_max_bytes``. (default: 0 - close on limit)
    :param defer_connect: Don't explicitly connect on construction - wait for connect call.
        (default: False)
    :param auth_plugin_map: A dict of plugin names to a class that processes that plugin.
        The class will take the Connection object as the argument to the constructor.
        The class needs an authenticate method taking an authentication packet as
        an argument.  For the dialog plugin, a prompt(echo, prompt) method can be used
        (if no authenticate method) for returning a string from the user. (experimental)
    :param server_public_key: SHA256 authentication plugin public key value. (default: None)
    :param binary_prefix: **DEPRECATED**
    :param compress: Not supported.
    :param named_pipe: Not supported.
    :param db: **DEPRECATED** Alias for database.
    :param passwd: **DEPRECATED** Alias for password.

    See `Connection <https://www.python.org/dev/peps/pep-0249/#connection-objects>`_ in the
    specification.
    """

    _sock = None
    _rfile = None
    _auth_plugin_name = ""
    _closed = False
    _secure = False
    _result_budget = None

    def __init__(
        self,
        *,
        user=None,  # The first four arguments is based on DB-API 2.0 recommendation.
        password="",
        host=None,
        database=None,
        unix_socket=None,
        port=0,
        charset="",
        collation=None,
        sql_mode=None,
        read_default_file=None,
        conv=None,
        use_unicode=True,
        client_flag=0,
        cursorclass=Cursor,
        init_command=None,
        connect_timeout=10,
        read_default_group=None,
        autocommit=False,
        local_infile=False,
        local_infile_policy=None,
        max_allowed_packet=16 * 1024 * 1024,
        result_max_bytes=None,
        result_drain_bytes=0,
        defer_connect=False,
        auth_plugin_map=None,
        read_timeout=None,
        write_timeout=None,
        bind_address=None,
        binary_prefix=False,
        program_name=None,
        server_public_key=None,
        ssl=None,
        ssl_ca=None,
        ssl_cert=None,
        ssl_disabled=None,
        ssl_key=None,
        ssl_key_password=None,
        ssl_verify_cert=None,
        ssl_verify_identity=None,
        compress=None,  # not supported
        named_pipe=None,  # not supported
        passwd=None,  # deprecated
        db=None,  # deprecated
    ):
        if db is not None and database is None:
            warnings.warn("'db' is deprecated, use 'database'", DeprecationWarning, 3)
            database = db
        if passwd is not None and not password:
            warnings.warn(
                "'passwd' is deprecated, use 'password'", DeprecationWarning, 3
            )
            password = passwd

        if compress or named_pipe:
            raise NotImplementedError(
                "compress and named_pipe arguments are not supported"
            )

        if result_max_bytes is not None and (
            isinstance(result_max_bytes, bool)
            or not isinstance(result_max_bytes, int)
            or result_max_bytes <= 0
        ):
            raise ValueError("result_max_bytes must be None or a positive integer")
        if (
            isinstance(result_drain_bytes, bool)
            or not isinstance(result_drain_bytes, int)
            or result_drain_bytes < 0
        ):
            raise ValueError("result_drain_bytes must be a non-negative integer")
        if result_max_bytes is not None and local_infile:
            raise ValueError(
                "result_max_bytes cannot be used together with local_infile"
            )
        self._result_max_bytes = result_max_bytes
        self._result_drain_bytes = result_drain_bytes

        self._local_infile = bool(local_infile)
        if self._local_infile:
            client_flag |= CLIENT.LOCAL_FILES

        if local_infile_policy is not None:
            if not isinstance(local_infile_policy, LocalInfilePolicy):
                raise TypeError(
                    "local_infile_policy must be a LocalInfilePolicy instance"
                )
            if not self._local_infile:
                raise ValueError(
                    "local_infile_policy requires local_infile=True; "
                    "local_infile remains the master switch for LOAD DATA "
                    "LOCAL INFILE"
                )
        self._local_infile_policy = local_infile_policy
        # Serializes queries so per-execution LOAD LOCAL authorization cannot
        # interleave between threads sharing a connection.
        self._query_lock = threading.Lock()
        # _LocalInfileStatement for the statement currently in flight, or None.
        self._local_infile_statement = None

        if read_default_group and not read_default_file:
            if sys.platform.startswith("win"):
                read_default_file = "c:\\my.ini"
            else:
                read_default_file = "/etc/my.cnf"

        if read_default_file:
            if not read_default_group:
                read_default_group = "client"

            cfg = Parser()
            cfg.read(os.path.expanduser(read_default_file))

            def _config(key, arg):
                if arg:
                    return arg
                try:
                    return cfg.get(read_default_group, key)
                except Exception:
                    return arg

            user = _config("user", user)
            password = _config("password", password)
            host = _config("host", host)
            database = _config("database", database)
            unix_socket = _config("socket", unix_socket)
            port = int(_config("port", port))
            bind_address = _config("bind-address", bind_address)
            charset = _config("default-character-set", charset)
            if not ssl:
                ssl = {}
            if isinstance(ssl, dict):
                for key in ["ca", "capath", "cert", "key", "password", "cipher"]:
                    value = _config("ssl-" + key, ssl.get(key))
                    if value:
                        ssl[key] = value

        self.ssl = False
        self._ssl_required = False
        if not ssl_disabled:
            if ssl_ca or ssl_cert or ssl_key or ssl_verify_cert or ssl_verify_identity:
                ssl_verify_identity = bool(ssl_verify_identity)
                if ssl_verify_identity:
                    verify_mode = True
                elif ssl_verify_cert is not None:
                    verify_mode = ssl_verify_cert
                else:
                    verify_mode = False
                ssl = {
                    "ca": ssl_ca,
                    "check_hostname": ssl_verify_identity,
                    "verify_mode": verify_mode,
                }
                if ssl_cert is not None:
                    ssl["cert"] = ssl_cert
                if ssl_key is not None:
                    ssl["key"] = ssl_key
                if ssl_key_password is not None:
                    ssl["password"] = ssl_key_password
            if ssl:
                if not SSL_ENABLED:
                    raise NotImplementedError("ssl module not found")
                self.ssl = True
                self._ssl_required = True
                client_flag |= CLIENT.SSL
                self.ctx = self._create_ssl_ctx(ssl)
            elif SSL_ENABLED:
                # No explicit SSL options specified: use PREFERRED mode.
                # Attempt SSL but fall back gracefully if the server doesn't support it.
                self.ssl = True
                self._ssl_required = False
                self.ctx = self._create_ssl_ctx({})

        self.host = host or "localhost"
        self.port = port or 3306
        if type(self.port) is not int:
            raise ValueError("port should be of type int")
        self.user = user or DEFAULT_USER
        self.password = password or b""
        if isinstance(self.password, str):
            self.password = self.password.encode("latin1")
        self.db = database
        self.unix_socket = unix_socket
        self.bind_address = bind_address
        if not (0 < connect_timeout <= 31536000):
            raise ValueError("connect_timeout should be >0 and <=31536000")
        self.connect_timeout = connect_timeout or None
        if read_timeout is not None and read_timeout <= 0:
            raise ValueError("read_timeout should be > 0")
        self._read_timeout = read_timeout
        if write_timeout is not None and write_timeout <= 0:
            raise ValueError("write_timeout should be > 0")
        self._write_timeout = write_timeout

        self.charset = charset or DEFAULT_CHARSET
        self.collation = collation
        self.use_unicode = use_unicode

        self.encoding = charset_by_name(self.charset).encoding

        client_flag |= CLIENT.CAPABILITIES
        if self.db:
            client_flag |= CLIENT.CONNECT_WITH_DB

        self.client_flag = client_flag

        self.cursorclass = cursorclass

        self._result = None
        self._result_budget = None
        self._affected_rows = 0
        self.host_info = "Not connected"

        # specified autocommit mode. None means use server default.
        self.autocommit_mode = autocommit

        if conv is None:
            conv = converters.conversions

        # Need for MySQLdb compatibility.
        self.encoders = {k: v for (k, v) in conv.items() if type(k) is not int}
        self.decoders = {k: v for (k, v) in conv.items() if type(k) is int}
        self.sql_mode = sql_mode
        self.init_command = init_command
        self.max_allowed_packet = max_allowed_packet
        self._auth_plugin_map = auth_plugin_map or {}
        self.server_public_key = server_public_key

        self._connect_attrs = {
            "_client_name": "pymysql",
            "_client_version": VERSION_STRING,
            "_pid": str(os.getpid()),
        }

        if program_name:
            self._connect_attrs["program_name"] = program_name

        if defer_connect:
            self._sock = None
        else:
            self.connect()

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        del exc_info
        self.close()

    def _create_ssl_ctx(self, sslp):
        if isinstance(sslp, ssl.SSLContext):
            return sslp
        ca = sslp.get("ca")
        capath = sslp.get("capath")
        hasnoca = ca is None and capath is None
        ctx = ssl.create_default_context(cafile=ca, capath=capath)

        # Python 3.13 enables VERIFY_X509_STRICT by default.
        # But self signed certificates that are generated by MySQL automatically
        # doesn't pass the verification.
        ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT

        ctx.check_hostname = not hasnoca and sslp.get("check_hostname", True)
        verify_mode_value = sslp.get("verify_mode")
        if verify_mode_value is None:
            ctx.verify_mode = ssl.CERT_NONE if hasnoca else ssl.CERT_REQUIRED
        elif isinstance(verify_mode_value, bool):
            ctx.verify_mode = ssl.CERT_REQUIRED if verify_mode_value else ssl.CERT_NONE
        else:
            if isinstance(verify_mode_value, str):
                verify_mode_value = verify_mode_value.lower()
            if verify_mode_value in ("none", "0", "false", "no"):
                ctx.verify_mode = ssl.CERT_NONE
            elif verify_mode_value == "optional":
                ctx.verify_mode = ssl.CERT_OPTIONAL
            elif verify_mode_value in ("required", "1", "true", "yes"):
                ctx.verify_mode = ssl.CERT_REQUIRED
            else:
                ctx.verify_mode = ssl.CERT_NONE if hasnoca else ssl.CERT_REQUIRED
        if "cert" in sslp:
            ctx.load_cert_chain(
                sslp["cert"], keyfile=sslp.get("key"), password=sslp.get("password")
            )
        if "cipher" in sslp:
            ctx.set_ciphers(sslp["cipher"])
        ctx.options |= ssl.OP_NO_SSLv2
        ctx.options |= ssl.OP_NO_SSLv3
        return ctx

    def close(self):
        """
        Send the quit message and close the socket.

        See `Connection.close() <https://www.python.org/dev/peps/pep-0249/#Connection.close>`_
        in the specification.

        :raise Error: If the connection is already closed.
        """
        if self._closed:
            raise err.Error("Already closed")
        self._closed = True
        if self._sock is None:
            return
        send_data = struct.pack("<iB", 1, COMMAND.COM_QUIT)
        try:
            with contextlib.suppress(Exception):
                self._write_bytes(send_data)
        finally:
            self._force_close()

    @property
    def open(self):
        """Return True if the connection is open."""
        return self._sock is not None

    def _force_close(self):
        """Close connection without QUIT message."""
        self._result_budget = None
        if self._rfile:
            self._rfile.close()
        if self._sock:
            try:
                self._sock.close()
            except:  # noqa
                pass
        self._sock = None
        self._rfile = None

    __del__ = _force_close

    def autocommit(self, value):
        self.autocommit_mode = bool(value)
        current = self.get_autocommit()
        if value != current:
            self._send_autocommit_mode()

    def get_autocommit(self):
        return bool(self.server_status & SERVER_STATUS.SERVER_STATUS_AUTOCOMMIT)

    def _read_ok_packet(self):
        pkt = self._read_packet()
        if not pkt.is_ok_packet():
            raise err.OperationalError(
                CR.CR_COMMANDS_OUT_OF_SYNC,
                "Command Out of Sync",
            )
        ok = OKPacketWrapper(pkt)
        self.server_status = ok.server_status
        return ok

    def _send_autocommit_mode(self):
        """Set whether or not to commit after every execute()."""
        self._execute_command(
            COMMAND.COM_QUERY, "SET AUTOCOMMIT = %s" % self.escape(self.autocommit_mode)
        )
        self._read_ok_packet()

    def begin(self):
        """Begin transaction."""
        self._execute_command(COMMAND.COM_QUERY, "BEGIN")
        self._read_ok_packet()

    def commit(self):
        """
        Commit changes to stable storage.

        See `Connection.commit() <https://www.python.org/dev/peps/pep-0249/#commit>`_
        in the specification.
        """
        self._execute_command(COMMAND.COM_QUERY, "COMMIT")
        self._read_ok_packet()

    def rollback(self):
        """
        Roll back the current transaction.

        See `Connection.rollback() <https://www.python.org/dev/peps/pep-0249/#rollback>`_
        in the specification.
        """
        self._execute_command(COMMAND.COM_QUERY, "ROLLBACK")
        self._read_ok_packet()

    def show_warnings(self):
        """Send the "SHOW WARNINGS" SQL command."""
        self._execute_command(COMMAND.COM_QUERY, "SHOW WARNINGS")
        result = MySQLResult(self)
        result.read()
        return result.rows

    def select_db(self, db):
        """
        Set current db.

        :param db: The name of the db.
        """
        self._execute_command(COMMAND.COM_INIT_DB, db)
        self._read_ok_packet()

    def escape(self, obj, mapping=None) -> str:
        """Escape whatever value is passed.

        Non-standard, for internal use; do not use this in your applications.
        """
        if isinstance(obj, str):
            return f"'{self._escape_string(obj)}'"

        if isinstance(obj, (bytes, bytearray)):
            return f"X'{obj.hex()}'"

        # don't use isinstance here. it breaks subclasses like time.struct_time.
        if type(obj) in (tuple, list, set, frozenset):
            escape = self.escape
            return "(" + ",".join([escape(item, mapping) for item in obj]) + ")"

        if mapping is None:
            mapping = self.encoders
        return converters.escape_item(obj, self.encoding, mapping=mapping)

    def literal(self, obj) -> str:
        """Alias for escape().

        Non-standard, for internal use; do not use this in your applications.
        """
        warnings.warn(
            "literal() is deprecated and will be removed in the next version.",
            DeprecationWarning,
            stacklevel=2,
        )
        return self.escape(obj)

    def _escape_string(self, s: str):
        if self.server_status & SERVER_STATUS.SERVER_STATUS_NO_BACKSLASH_ESCAPES:
            return s.replace("'", "''")  # Escape only single quote. Use '' quote
        return converters.escape_string(s)

    def cursor(self, cursor=None):
        """
        Create a new cursor to execute queries with.

        :param cursor: The type of cursor to create. None means use Cursor.
        :type cursor: :py:class:`Cursor`, :py:class:`SSCursor`, :py:class:`DictCursor`,
            or :py:class:`SSDictCursor`.
        """
        if cursor:
            return cursor(self)
        return self.cursorclass(self)

    # The following methods are INTERNAL USE ONLY (called from Cursor)
    def query(self, sql, unbuffered=False):
        # if DEBUG:
        #     print("DEBUG: sending query:", sql)
        if isinstance(sql, str):
            sql = sql.encode(self.encoding)
        # The lock makes the per-execution LOAD LOCAL INFILE authorization
        # atomic: another thread sharing this connection cannot interleave a
        # statement (and its LOAD_LOCAL packet handling) with this one.
        with self._query_lock:
            self._bind_local_infile_statement(sql)
            try:
                self._execute_command(COMMAND.COM_QUERY, sql)
                # The response read from here on belongs to this query and
                # is charged to a fresh budget.  Reads performed by
                # _execute_command() above finish the *previous* response
                # and are charged to that query's budget.
                if self._result_max_bytes is None:
                    self._result_budget = None
                else:
                    self._result_budget = _ResultBudget(
                        self, self._result_max_bytes, self._result_drain_bytes
                    )
                self._affected_rows = self._read_query_result(unbuffered=unbuffered)
            finally:
                # Authorization never outlives the execute() that created it.
                self._local_infile_statement = None
        return self._affected_rows

    def _bind_local_infile_statement(self, sql):
        """Register the statement about to run for LOAD LOCAL validation.

        Only a single ``LOAD DATA LOCAL INFILE`` statement creates an
        authorization slot; everything else (including multi-statement
        queries) leaves the connection unable to answer a LOAD_LOCAL packet.
        """
        policy = self._local_infile_policy
        if policy is None:
            self._local_infile_statement = None
            return
        no_backslash = bool(
            self.server_status & SERVER_STATUS.SERVER_STATUS_NO_BACKSLASH_ESCAPES
        )
        filename = statement_filename(sql, no_backslash)
        if filename is None:
            self._local_infile_statement = None
        else:
            self._local_infile_statement = _LocalInfileStatement(filename)

    def _authorize_local_infile(self, requested_filename):
        """Validate a server LOAD_LOCAL request against the current statement.

        Runs while ``_query_lock`` is held (inside :meth:`query`), so the
        per-execution state cannot be interleaved with another execute().
        Returns an open, policy-bounded file object on success.
        """
        statement = self._local_infile_statement
        if statement is None:
            raise err.OperationalError(
                CR.CR_LOAD_DATA_LOCAL_INFILE_REJECTED,
                "LOAD DATA LOCAL INFILE rejected: the executed statement is "
                "not a single LOAD DATA LOCAL INFILE statement",
            )
        if statement.consumed:
            raise err.OperationalError(
                CR.CR_LOAD_DATA_LOCAL_INFILE_REJECTED,
                "LOAD DATA LOCAL INFILE rejected: a file was already sent for "
                "this statement; only one file request is allowed",
            )
        # The LOAD_LOCAL packet payload is raw bytes; statement_filename()
        # returns the literal in the same byte representation, so this is an
        # exact byte comparison.
        if requested_filename != statement.expected_filename:
            raise err.OperationalError(
                CR.CR_LOAD_DATA_LOCAL_INFILE_REJECTED,
                "LOAD DATA LOCAL INFILE rejected: server requested "
                f"{requested_filename!r} but the executed statement names "
                f"{statement.expected_filename!r}",
            )
        # Mark consumed before opening so a second packet for the same
        # statement is rejected even if opening the file fails.
        statement.consumed = True
        return self._local_infile_policy.open_file(requested_filename)

    def next_result(self, unbuffered=False):
        self._affected_rows = self._read_query_result(unbuffered=unbuffered)
        return self._affected_rows

    def affected_rows(self):
        return self._affected_rows

    def kill(self, thread_id):
        if not isinstance(thread_id, int):
            raise TypeError("thread_id must be an integer")
        self.query(f"KILL {thread_id:d}")

    def ping(self, reconnect=False):
        """
        Check if the server is alive.

        `reconnect` is deprecated. Create a new connection if you want to reconnect.

        :param reconnect: If the connection is closed, reconnect.
        :type reconnect: boolean

        :raise Error: If the connection is closed and reconnect=False.
        """
        # emit deprecation warning for reconnect.
        if reconnect:
            warnings.warn(
                "The 'reconnect' argument is deprecated. Create a new connection if you want to reconnect.",
                DeprecationWarning,
                2,
            )
        if self._sock is None:
            if reconnect:
                self.connect()
                reconnect = False
            else:
                raise err.Error("Already closed")
        try:
            self._execute_command(COMMAND.COM_PING, "")
            self._read_ok_packet()
        except Exception:
            if reconnect:
                self.connect()
                self.ping(False)
            else:
                raise

    def set_charset(self, charset):
        """Deprecated. Use set_character_set() instead."""
        warnings.warn(
            "'set_charset' is deprecated, use 'set_character_set' instead",
            DeprecationWarning,
            2,
        )
        # This function has been implemented in old PyMySQL.
        # But this name is different from MySQLdb.
        # So we keep this function for compatibility and add
        # new set_character_set() function.
        self.set_character_set(charset)

    def set_character_set(self, charset, collation=None):
        """
        Set charset (and collation)

        Send "SET NAMES charset [COLLATE collation]" query.
        Update Connection.encoding based on charset.
        """
        # Make sure charset is supported.
        encoding = charset_by_name(charset).encoding

        if collation:
            query = f"SET NAMES {charset} COLLATE {collation}"
        else:
            query = f"SET NAMES {charset}"
        self._execute_command(COMMAND.COM_QUERY, query)
        self._read_packet()
        self.charset = charset
        self.encoding = encoding
        self.collation = collation

    def connect(self, sock=None):
        self._closed = False
        # A fresh connection starts without a response budget; any response
        # from before belongs to the abandoned socket.
        self._result_budget = None
        try:
            if sock is None:
                if self.unix_socket:
                    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    sock.settimeout(self.connect_timeout)
                    sock.connect(self.unix_socket)
                    self.host_info = "Localhost via UNIX socket"
                    self._secure = True
                    if DEBUG:
                        print("connected using unix_socket")
                else:
                    kwargs = {}
                    if self.bind_address is not None:
                        kwargs["source_address"] = (self.bind_address, 0)
                    while True:
                        try:
                            sock = socket.create_connection(
                                (self.host, self.port), self.connect_timeout, **kwargs
                            )
                            break
                        except OSError as e:
                            if e.errno == errno.EINTR:
                                continue
                            raise
                    self.host_info = "socket %s:%d" % (self.host, self.port)
                    if DEBUG:
                        print("connected using socket")
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)

            self._sock = sock
            sock.settimeout(self._read_timeout)
            self._current_timeout = self._read_timeout
            self._rfile = sock.makefile("rb")
            self._next_seq_id = 0

            self._get_server_information()
            self._request_authentication()

            # Send "SET NAMES" query on init for:
            # - Ensure charset (and collation) is set to the server.
            #   - collation_id in handshake packet may be ignored.
            # - If collation is not specified, we don't know what is server's
            #   default collation for the charset. For example, default collation
            #   of utf8mb4 is:
            #   - MySQL 5.7, MariaDB 10.x: utf8mb4_general_ci
            #   - MySQL 8.0: utf8mb4_0900_ai_ci
            #
            # Reference:
            # - https://github.com/PyMySQL/PyMySQL/issues/1092
            # - https://github.com/wagtail/wagtail/issues/9477
            # - https://zenn.dev/methane/articles/2023-mysql-collation (Japanese)
            self.set_character_set(self.charset, self.collation)

            if self.sql_mode is not None:
                c = self.cursor()
                c.execute("SET sql_mode=%s", (self.sql_mode,))
                c.close()

            if self.init_command is not None:
                c = self.cursor()
                c.execute(self.init_command)
                c.close()

            if self.autocommit_mode is not None:
                self.autocommit(self.autocommit_mode)
        except BaseException as e:
            self._force_close()

            if isinstance(e, OSError):
                exc = err.OperationalError(
                    CR.CR_CONN_HOST_ERROR,
                    f"Can't connect to MySQL server on {self.host!r} ({e})",
                )
                # Keep original exception and traceback to investigate error.
                exc.original_exception = e
                exc.traceback = traceback.format_exc()
                if DEBUG:
                    print(exc.traceback)
                raise exc

            # If e is neither DatabaseError or IOError, It's a bug.
            # But raising AssertionError hides original error.
            # So just reraise it.
            raise

    def write_packet(self, payload):
        """Writes an entire "mysql packet" in its entirety to the network
        adding its length and sequence number.
        """
        # Internal note: when you build packet manually and calls _write_bytes()
        # directly, you should set self._next_seq_id properly.
        data = _pack_int24(len(payload)) + bytes([self._next_seq_id]) + payload
        if DEBUG:
            dump_packet(data)
        self._write_bytes(data)
        self._next_seq_id = (self._next_seq_id + 1) % 256

    def _read_packet(self, packet_type=MysqlPacket):
        """Read an entire "mysql packet" in its entirety from the network
        and return a MysqlPacket type that represents the results.

        :raise OperationalError: If the connection to the MySQL server is lost.
        :raise InternalError: If the packet sequence number is wrong.
        :raise ResponseLimitError: If the packet's payload would exceed the
            current query's ``result_max_bytes`` budget.
        """
        # Although `socket.settimeout()` may appear fast, it temporarily releases
        # the GIL, which can hurt performance in multithreaded applications.
        # Avoid calling it repeatedly at high frequency.
        if self._current_timeout != self._read_timeout:
            self._sock.settimeout(self._read_timeout)
            self._current_timeout = self._read_timeout

        buff = []
        budget = self._result_budget
        while True:
            packet_header = self._read_bytes(4)
            # if DEBUG: dump_packet(packet_header)

            btrl, btrh, packet_number = struct.unpack("<HBB", packet_header)
            bytes_to_read = btrl + (btrh << 16)
            if packet_number != self._next_seq_id:
                self._force_close()
                if packet_number == 0:
                    # MariaDB sends error packet with seqno==0 when shutdown
                    raise err.OperationalError(
                        CR.CR_SERVER_LOST,
                        "Lost connection to MySQL server during query",
                    )
                raise err.InternalError(
                    "Packet sequence number wrong - got %d expected %d"
                    % (packet_number, self._next_seq_id)
                )
            self._next_seq_id = (self._next_seq_id + 1) % 256

            if budget is not None:
                # The header alone tells whether this fragment's payload fits
                # the budget; if not, stop before reading it.
                budget.check_payload(
                    bytes_to_read, buff[0][: _ResultBudget.HEAD_SIZE] if buff else None
                )

            recv_data = self._read_bytes(bytes_to_read)
            if budget is not None:
                budget.charge(bytes_to_read)
            if DEBUG:
                dump_packet(recv_data)
            buff.append(recv_data)
            # https://dev.mysql.com/doc/internals/en/sending-more-than-16mbyte.html
            if bytes_to_read < MAX_PACKET_LEN:
                break

        data = b"".join(buff)
        packet = packet_type(data, self.encoding)
        if budget is not None:
            budget.note_packet(data)
            if budget.state == _ResultBudget.DONE:
                # The whole response was read within the limit; disarm so
                # unrelated commands are not charged to this query.
                self._result_budget = None
        if packet.is_error_packet():
            if self._result is not None and self._result.unbuffered_active is True:
                self._result.unbuffered_active = False
            packet.raise_for_error()
        return packet

    def _read_bytes(self, num_bytes):
        # NOTE: caller should call self._sock.settimeout(self._read_timeout)
        # before first read.
        while True:
            try:
                data = self._rfile.read(num_bytes)
                break
            except OSError as e:
                if e.errno == errno.EINTR:
                    continue
                self._force_close()
                raise err.OperationalError(
                    CR.CR_SERVER_LOST,
                    f"Lost connection to MySQL server during query ({e})",
                )
            except BaseException:
                # Don't convert unknown exception to MySQLError.
                self._force_close()
                raise
        if len(data) < num_bytes:
            self._force_close()
            raise err.OperationalError(
                CR.CR_SERVER_LOST, "Lost connection to MySQL server during query"
            )
        return data

    def _write_bytes(self, data):
        if self._current_timeout != self._write_timeout:
            self._sock.settimeout(self._write_timeout)
            self._current_timeout = self._write_timeout
        try:
            self._sock.sendall(data)
        except OSError as e:
            self._force_close()
            raise err.OperationalError(
                CR.CR_SERVER_GONE_ERROR, f"MySQL server has gone away ({e!r})"
            )

    def _read_query_result(self, unbuffered=False):
        self._result = None
        result = MySQLResult(self)
        if unbuffered:
            result.init_unbuffered_query()
        else:
            result.read()
        self._result = result
        if result.server_status is not None:
            self.server_status = result.server_status
        return result.affected_rows

    def insert_id(self):
        if self._result:
            return self._result.insert_id
        else:
            return 0

    def _execute_command(self, command, sql):
        """
        :raise InterfaceError: If the connection is closed.
        :raise ValueError: If no username was specified.
        """
        if not self._sock:
            raise err.InterfaceError(0, "")

        # If the last query was unbuffered, make sure it finishes before
        # sending new commands
        if self._result is not None:
            if self._result.unbuffered_active:
                warnings.warn("Previous unbuffered result was left incomplete")
                self._result._finish_unbuffered_query()
            while self._result.has_next:
                self.next_result()
            self._result = None

        if isinstance(sql, str):
            sql = sql.encode(self.encoding)

        packet_size = min(MAX_PACKET_LEN, len(sql) + 1)  # +1 is for command

        # tiny optimization: build first packet manually instead of
        # calling self..write_packet()
        prelude = struct.pack("<iB", packet_size, command)
        packet = prelude + sql[: packet_size - 1]
        self._write_bytes(packet)
        if DEBUG:
            dump_packet(packet)
        self._next_seq_id = 1

        if packet_size < MAX_PACKET_LEN:
            return

        sql = sql[packet_size - 1 :]
        while True:
            packet_size = min(MAX_PACKET_LEN, len(sql))
            self.write_packet(sql[:packet_size])
            sql = sql[packet_size:]
            if not sql and packet_size < MAX_PACKET_LEN:
                break

    def _request_authentication(self):
        # https://dev.mysql.com/doc/internals/en/connection-phase-packets.html#packet-Protocol::HandshakeResponse
        if int(self.server_version.split(".", 1)[0]) >= 5:
            self.client_flag |= CLIENT.MULTI_RESULTS

        if self.user is None:
            raise ValueError("Did not specify a username")

        charset_id = charset_by_name(self.charset).id
        if isinstance(self.user, str):
            self.user = self.user.encode(self.encoding)

        # Determine flags for the initial handshake packet.
        # CLIENT.SSL is added conditionally: for REQUIRED mode it is already set in
        # self.client_flag, but for PREFERRED mode it is only added when the server
        # also advertises SSL support.
        # _do_ssl is set here and checked below for sha256_password auth.
        client_flags = self.client_flag
        if self.ssl:
            if self.server_capabilities & CLIENT.SSL:
                # SSL upgrade: include CLIENT.SSL flag and wrap the socket.
                _do_ssl = True
                client_flags |= CLIENT.SSL
            elif self._ssl_required:
                raise err.OperationalError(
                    CR.CR_SSL_CONNECTION_ERROR,
                    "SSL is required but the server doesn't support it",
                )
            else:
                # PREFERRED mode: server doesn't support SSL, fall back to non-SSL.
                _do_ssl = False
        else:
            _do_ssl = False

        data_init = struct.pack(
            "<iIB23s", client_flags, MAX_PACKET_LEN, charset_id, b""
        )

        if _do_ssl:
            self.write_packet(data_init)
            self._sock = self.ctx.wrap_socket(self._sock, server_hostname=self.host)
            self._rfile = self._sock.makefile("rb")
            self._secure = True

        data = data_init + self.user + b"\0"

        authresp = b""
        plugin_name = None

        if self._auth_plugin_name == "":
            plugin_name = b""
            authresp = _auth.scramble_native_password(self.password, self.salt)
        elif self._auth_plugin_name == "mysql_native_password":
            plugin_name = b"mysql_native_password"
            authresp = _auth.scramble_native_password(self.password, self.salt)
        elif self._auth_plugin_name == "caching_sha2_password":
            plugin_name = b"caching_sha2_password"
            if self.password:
                if DEBUG:
                    print("caching_sha2: trying fast path")
                authresp = _auth.scramble_caching_sha2(self.password, self.salt)
            else:
                if DEBUG:
                    print("caching_sha2: empty password")
        elif self._auth_plugin_name == "sha256_password":
            plugin_name = b"sha256_password"
            if _do_ssl:
                authresp = self.password + b"\0"
            elif self.password:
                authresp = b"\1"  # request public key
            else:
                authresp = b"\0"  # empty password

        if self.server_capabilities & CLIENT.PLUGIN_AUTH_LENENC_CLIENT_DATA:
            data += _lenenc_int(len(authresp)) + authresp
        elif self.server_capabilities & CLIENT.SECURE_CONNECTION:
            data += struct.pack("B", len(authresp)) + authresp
        else:  # pragma: no cover - not testing against servers without secure auth (>=5.0)
            data += authresp + b"\0"

        if self.db and self.server_capabilities & CLIENT.CONNECT_WITH_DB:
            if isinstance(self.db, str):
                self.db = self.db.encode(self.encoding)
            data += self.db + b"\0"

        if self.server_capabilities & CLIENT.PLUGIN_AUTH:
            data += (plugin_name or b"") + b"\0"

        if self.server_capabilities & CLIENT.CONNECT_ATTRS:
            connect_attrs = b""
            for k, v in self._connect_attrs.items():
                k = k.encode("utf-8")
                connect_attrs += _lenenc_int(len(k)) + k
                v = v.encode("utf-8")
                connect_attrs += _lenenc_int(len(v)) + v
            data += _lenenc_int(len(connect_attrs)) + connect_attrs

        self.write_packet(data)
        auth_packet = self._read_packet()

        # Authentication is a state machine. An authentication plugin can return
        # another transition packet (for example, MySQL Router can request full
        # caching_sha2_password authentication and then switch to the backend's
        # mysql_native_password plugin), so keep dispatching until the server
        # sends a terminal packet.
        auth_plugin_name = self._auth_plugin_name
        if isinstance(auth_plugin_name, str):
            auth_plugin_name = auth_plugin_name.encode("ascii")
        auth_plugin_handler = self._get_auth_plugin_handler(auth_plugin_name)
        auth_switch_received = False

        while True:
            # Custom authentication handlers historically did not need to return
            # the final OK packet after consuming the complete exchange.
            if auth_packet is None and auth_plugin_handler:
                break

            # if authentication method isn't accepted the first byte
            # will have the octet 254
            if auth_packet.is_auth_switch_request():
                if auth_switch_received:
                    raise err.OperationalError("received multiple auth switch requests")
                auth_switch_received = True
                if DEBUG:
                    print("received auth switch")
                # https://dev.mysql.com/doc/internals/en/connection-phase-packets.html#packet-Protocol::AuthSwitchRequest
                auth_packet.read_uint8()  # 0xfe packet identifier
                plugin_name = auth_packet.read_string()
                if (
                    self.server_capabilities & CLIENT.PLUGIN_AUTH
                    and plugin_name is not None
                ):
                    auth_plugin_name = plugin_name
                    auth_plugin_handler = self._get_auth_plugin_handler(plugin_name)
                    auth_packet = self._process_auth(
                        plugin_name, auth_packet, auth_plugin_handler
                    )
                    continue
                raise err.OperationalError("received unknown auth switch request")

            if auth_packet.is_extra_auth_data():
                if DEBUG:
                    print("received extra data")
                # https://dev.mysql.com/doc/internals/en/successful-authentication.html
                if auth_plugin_handler:
                    auth_packet = auth_plugin_handler.authenticate(auth_packet)
                    continue
                elif auth_plugin_name in (
                    b"caching_sha2_password",
                    "caching_sha2_password",
                ):
                    auth_packet = _auth.caching_sha2_password_auth(self, auth_packet)
                    continue
                if auth_plugin_name in (b"sha256_password", "sha256_password"):
                    auth_packet = _auth.sha256_password_auth(self, auth_packet)
                    continue
                raise err.OperationalError(
                    "Received extra packet for auth method %r", auth_plugin_name
                )

            if auth_packet.is_ok_packet():
                break
            raise err.OperationalError("unexpected packet during authentication")

        if DEBUG:
            print("Succeed to auth")

    def _process_auth(self, plugin_name, auth_packet, handler=None):
        if handler:
            try:
                return handler.authenticate(auth_packet)
            except AttributeError:
                if plugin_name != b"dialog":
                    raise err.OperationalError(
                        CR.CR_AUTH_PLUGIN_CANNOT_LOAD,
                        f"Authentication plugin '{plugin_name}'"
                        f" not loaded: - {type(handler)!r} missing authenticate method",
                    )
        if plugin_name == b"caching_sha2_password":
            return _auth.caching_sha2_password_auth(self, auth_packet)
        elif plugin_name == b"sha256_password":
            return _auth.sha256_password_auth(self, auth_packet)
        elif plugin_name == b"mysql_native_password":
            data = _auth.scramble_native_password(self.password, auth_packet.read_all())
        elif plugin_name == b"client_ed25519":
            data = _auth.ed25519_password(self.password, auth_packet.read_all())
        elif plugin_name == b"mysql_old_password":
            data = (
                _auth.scramble_old_password(self.password, auth_packet.read_all())
                + b"\0"
            )
        elif plugin_name == b"mysql_clear_password":
            # https://dev.mysql.com/doc/internals/en/clear-text-authentication.html
            data = self.password + b"\0"
        elif plugin_name == b"dialog":
            pkt = auth_packet
            while True:
                flag = pkt.read_uint8()
                echo = (flag & 0x06) == 0x02
                last = (flag & 0x01) == 0x01
                prompt = pkt.read_all()

                if prompt == b"Password: ":
                    self.write_packet(self.password + b"\0")
                elif handler:
                    resp = "no response - TypeError within plugin.prompt method"
                    try:
                        resp = handler.prompt(echo, prompt)
                        self.write_packet(resp + b"\0")
                    except AttributeError:
                        raise err.OperationalError(
                            CR.CR_AUTH_PLUGIN_CANNOT_LOAD,
                            f"Authentication plugin '{plugin_name}'"
                            f" not loaded: - {handler!r} missing prompt method",
                        )
                    except TypeError:
                        raise err.OperationalError(
                            CR.CR_AUTH_PLUGIN_ERR,
                            f"Authentication plugin '{plugin_name}'"
                            f" {handler!r} didn't respond with string. Returned '{resp!r}' to prompt {prompt!r}",
                        )
                else:
                    raise err.OperationalError(
                        CR.CR_AUTH_PLUGIN_CANNOT_LOAD,
                        f"Authentication plugin '{plugin_name}' not configured",
                    )
                pkt = self._read_packet()
                pkt.check_error()
                if pkt.is_ok_packet() or last:
                    break
            return pkt
        else:
            raise err.OperationalError(
                CR.CR_AUTH_PLUGIN_CANNOT_LOAD,
                "Authentication plugin '%s' not configured" % plugin_name,
            )

        self.write_packet(data)
        pkt = self._read_packet()
        pkt.check_error()
        return pkt

    def _get_auth_plugin_handler(self, plugin_name):
        plugin_class = self._auth_plugin_map.get(plugin_name)
        if not plugin_class and isinstance(plugin_name, bytes):
            plugin_class = self._auth_plugin_map.get(plugin_name.decode("ascii"))
        if plugin_class:
            try:
                handler = plugin_class(self)
            except TypeError:
                raise err.OperationalError(
                    CR.CR_AUTH_PLUGIN_CANNOT_LOAD,
                    f"Authentication plugin '{plugin_name}'"
                    f" not loaded: - {plugin_class!r} cannot be constructed with connection object",
                )
        else:
            handler = None
        return handler

    # _mysql support
    def thread_id(self):
        return self.server_thread_id[0]

    def character_set_name(self):
        return self.charset

    def get_host_info(self):
        return self.host_info

    def get_proto_info(self):
        return self.protocol_version

    def _get_server_information(self):
        i = 0
        packet = self._read_packet()
        data = packet.get_all_data()

        self.protocol_version = data[i]
        i += 1

        server_end = data.find(b"\0", i)
        self.server_version = data[i:server_end].decode("latin1")
        i = server_end + 1

        self.server_thread_id = struct.unpack("<I", data[i : i + 4])
        i += 4

        self.salt = data[i : i + 8]
        i += 9  # 8 + 1(filler)

        self.server_capabilities = struct.unpack("<H", data[i : i + 2])[0]
        i += 2

        if len(data) >= i + 6:
            lang, stat, cap_h, salt_len = struct.unpack("<BHHB", data[i : i + 6])
            i += 6
            # TODO: deprecate server_language and server_charset.
            # mysqlclient-python doesn't provide it.
            self.server_language = lang
            try:
                self.server_charset = charset_by_id(lang).name
            except KeyError:
                # unknown collation
                self.server_charset = None

            self.server_status = stat
            if DEBUG:
                print("server_status: %x" % stat)

            self.server_capabilities |= cap_h << 16
            if DEBUG:
                print("salt_len:", salt_len)
            salt_len = max(12, salt_len - 9)

        # reserved
        i += 10

        if len(data) >= i + salt_len:
            # salt_len includes auth_plugin_data_part_1 and filler
            self.salt += data[i : i + salt_len]
            i += salt_len

        i += 1
        # AUTH PLUGIN NAME may appear here.
        if self.server_capabilities & CLIENT.PLUGIN_AUTH and len(data) >= i:
            # Due to Bug#59453 the auth-plugin-name is missing the terminating
            # NUL-char in versions prior to 5.5.10 and 5.6.2.
            # ref: https://dev.mysql.com/doc/internals/en/connection-phase-packets.html#packet-Protocol::Handshake
            # didn't use version checks as mariadb is corrected and reports
            # earlier than those two.
            server_end = data.find(b"\0", i)
            if server_end < 0:  # pragma: no cover - very specific upstream bug
                # not found \0 and last field so take it all
                self._auth_plugin_name = data[i:].decode("utf-8")
            else:
                self._auth_plugin_name = data[i:server_end].decode("utf-8")

        if _DEFAULT_AUTH_PLUGIN is not None:  # for tests
            self._auth_plugin_name = _DEFAULT_AUTH_PLUGIN

    def get_server_info(self):
        return self.server_version

    Warning = err.Warning
    Error = err.Error
    InterfaceError = err.InterfaceError
    DatabaseError = err.DatabaseError
    DataError = err.DataError
    OperationalError = err.OperationalError
    IntegrityError = err.IntegrityError
    InternalError = err.InternalError
    ProgrammingError = err.ProgrammingError
    NotSupportedError = err.NotSupportedError
    ResponseLimitError = err.ResponseLimitError


class MySQLResult:
    def __init__(self, connection):
        """
        :type connection: Connection
        """
        self.connection = connection
        self.affected_rows = None
        self.insert_id = None
        self.server_status = None
        self.warning_count = 0
        self.message = None
        self.field_count = 0
        self.description = None
        self.rows = None
        self.has_next = None
        self.unbuffered_active = False

    def __del__(self):
        if self.unbuffered_active:
            self._finish_unbuffered_query()

    def read(self):
        try:
            first_packet = self.connection._read_packet()

            if first_packet.is_ok_packet():
                self._read_ok_packet(first_packet)
            elif first_packet.is_load_local_packet():
                self._read_load_local_packet(first_packet)
            else:
                self._read_result_packet(first_packet)
        finally:
            self.connection = None

    def init_unbuffered_query(self):
        """
        :raise OperationalError: If the connection to the MySQL server is lost.
        :raise InternalError:
        """
        first_packet = self.connection._read_packet()

        if first_packet.is_ok_packet():
            self.connection = None
            self._read_ok_packet(first_packet)
        elif first_packet.is_load_local_packet():
            try:
                self._read_load_local_packet(first_packet)
            finally:
                self.connection = None
        else:
            self.field_count = first_packet.read_length_encoded_integer()
            self._get_descriptions()

            # Apparently, MySQLdb picks this number because it's the maximum
            # value of a 64bit unsigned integer. Since we're emulating MySQLdb,
            # we set it to this instead of None, which would be preferred.
            self.affected_rows = 18446744073709551615
            self.unbuffered_active = True

    def _read_ok_packet(self, packet):
        ok_packet = OKPacketWrapper(packet)
        self.affected_rows = ok_packet.affected_rows
        self.insert_id = ok_packet.insert_id
        self.server_status = ok_packet.server_status
        self.warning_count = ok_packet.warning_count
        self.message = ok_packet.message
        self.has_next = ok_packet.has_next

    def _read_load_local_packet(self, first_packet):
        conn: Connection = self.connection
        if not conn._local_infile:
            raise RuntimeError(
                "**WARN**: Received LOAD_LOCAL packet but local_infile option is false."
            )
        load_packet = LoadLocalPacketWrapper(first_packet)
        policy = conn._local_infile_policy
        if policy is None:
            try:
                _send_local_file(load_packet.filename, conn)
            finally:
                # send the empty packet to signify we are done sending data
                conn.write_packet(b"")
                ok_packet = conn._read_packet()
                # If an error occurs while sending the file, exit here without
                # handling the OK packet.
        else:
            # The policy path keeps the connection usable on rejection: the
            # protocol-required empty packet is sent first and the server's
            # reply is drained before the OperationalError is raised.
            fileobj = None
            rejection = None
            try:
                fileobj = conn._authorize_local_infile(load_packet.filename)
                _send_local_file_data(fileobj, conn)
            except err.OperationalError as e:
                rejection = e
            finally:
                if fileobj is not None:
                    fileobj.close()
                conn.write_packet(b"")
                # Drain the server's reply (typically an error or OK packet)
                # so the next command starts from a clean packet stream.
                try:
                    ok_packet = conn._read_packet()
                except err.MySQLError:
                    ok_packet = None
            if rejection is not None:
                raise rejection
            if ok_packet is None or not ok_packet.is_ok_packet():
                raise err.OperationalError(
                    CR.CR_COMMANDS_OUT_OF_SYNC, "Commands Out of Sync"
                )
            self._read_ok_packet(ok_packet)
            return

        if not ok_packet.is_ok_packet():
            raise err.OperationalError(
                CR.CR_COMMANDS_OUT_OF_SYNC, "Commands Out of Sync"
            )
        self._read_ok_packet(ok_packet)

    def _check_packet_is_eof(self, packet):
        if not packet.is_eof_packet():
            return False
        # TODO: Support CLIENT.DEPRECATE_EOF
        # 1) Add DEPRECATE_EOF to CAPABILITIES
        # 2) Mask CAPABILITIES with server_capabilities
        # 3) if server_capabilities & CLIENT.DEPRECATE_EOF:
        #    use OKPacketWrapper instead of EOFPacketWrapper
        wp = EOFPacketWrapper(packet)
        self.warning_count = wp.warning_count
        self.has_next = wp.has_next
        return True

    def _read_result_packet(self, first_packet):
        self.field_count = first_packet.read_length_encoded_integer()
        self._get_descriptions()
        self._read_rowdata_packet()

    def _read_rowdata_packet_unbuffered(self):
        # Check if in an active query
        if not self.unbuffered_active:
            return

        # EOF
        packet = self.connection._read_packet()
        if self._check_packet_is_eof(packet):
            self.unbuffered_active = False
            self.connection = None
            self.rows = None
            return

        row = self._read_row_from_packet(packet)
        self.affected_rows = 1
        self.rows = (row,)  # rows should tuple of row for MySQL-python compatibility.
        return row

    def _finish_unbuffered_query(self):
        # After much reading on the MySQL protocol, it appears that there is,
        # in fact, no way to stop MySQL from sending all the data after
        # executing a query, so we just spin, and wait for an EOF packet.
        while self.unbuffered_active:
            try:
                packet = self.connection._read_packet()
            except err.OperationalError as e:
                if e.args[0] in (
                    ER.QUERY_TIMEOUT,
                    ER.STATEMENT_TIMEOUT,
                ):
                    # if the query timed out we can simply ignore this error
                    self.unbuffered_active = False
                    self.connection = None
                    return

                raise

            if self._check_packet_is_eof(packet):
                self.unbuffered_active = False
                self.connection = None  # release reference to kill cyclic reference.

    def _read_rowdata_packet(self):
        """Read a rowdata packet for each data row in the result set."""
        rows = []
        while True:
            packet = self.connection._read_packet()
            if self._check_packet_is_eof(packet):
                self.connection = None  # release reference to kill cyclic reference.
                break
            rows.append(self._read_row_from_packet(packet))

        self.affected_rows = len(rows)
        self.rows = tuple(rows)

    def _read_row_from_packet(self, packet):
        row = []
        for encoding, converter in self.converters:
            try:
                data = packet.read_length_coded_string()
            except IndexError:
                # No more columns in this row
                # See https://github.com/PyMySQL/PyMySQL/pull/434
                break
            if data is not None:
                if encoding is not None:
                    data = data.decode(encoding)
                if DEBUG:
                    print("DEBUG: DATA = ", data)
                if converter is not None:
                    data = converter(data)
            row.append(data)
        return tuple(row)

    def _get_descriptions(self):
        """Read a column descriptor packet for each column in the result."""
        self.fields = []
        self.converters = []
        use_unicode = self.connection.use_unicode
        conn_encoding = self.connection.encoding
        description = []

        for i in range(self.field_count):
            field = self.connection._read_packet(FieldDescriptorPacket)
            self.fields.append(field)
            description.append(field.description())
            field_type = field.type_code
            if use_unicode:
                if field_type == FIELD_TYPE.JSON:
                    # When SELECT from JSON column: charset = binary
                    # When SELECT CAST(... AS JSON): charset = connection encoding
                    # This behavior is different from TEXT / BLOB.
                    # We should decode result by connection encoding regardless charsetnr.
                    # See https://github.com/PyMySQL/PyMySQL/issues/488
                    encoding = conn_encoding  # SELECT CAST(... AS JSON)
                elif field_type in TEXT_TYPES:
                    if field.charsetnr == 63:  # binary
                        # TEXTs with charset=binary means BINARY types.
                        encoding = None
                    else:
                        encoding = conn_encoding
                else:
                    # Integers, Dates and Times, and other basic data is encoded in ascii
                    encoding = "ascii"
            else:
                encoding = None
            converter = self.connection.decoders.get(field_type)
            if converter is converters.through:
                converter = None
            if DEBUG:
                print(f"DEBUG: field={field}, converter={converter}")
            self.converters.append((encoding, converter))

        eof_packet = self.connection._read_packet()
        assert eof_packet.is_eof_packet(), "Protocol error, expecting EOF"
        self.description = tuple(description)


def _send_local_file(filename: str, conn: Connection):
    """Send data packets from the local file to the server.

    Legacy path used when no :class:`LocalInfilePolicy` is configured.  The
    filename comes straight from the server packet, exactly as before.
    """
    try:
        with open(filename, "rb") as file:
            _send_local_file_data(file, conn)
    except OSError as e:
        raise err.OperationalError(
            ER.FILE_NOT_FOUND,
            f"Can't open file '{filename}': {e}",
        )


def _send_local_file_data(fileobj, conn: Connection):
    """Stream an already-open file object to the server in data packets."""
    packet_size = min(conn.max_allowed_packet, 16 * 1024)
    # 16KB is efficient enough
    while True:
        chunk = fileobj.read(packet_size)
        if not chunk:
            break
        conn.write_packet(chunk)
