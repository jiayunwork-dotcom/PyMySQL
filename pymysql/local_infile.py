"""Policy support for ``LOAD DATA LOCAL INFILE``.

When ``local_infile`` is enabled, the MySQL protocol lets the *server* choose
which local file the client reads and sends back.  A malicious or compromised
server can therefore request arbitrary readable files (``/etc/passwd``,
private keys, ...) in response to any statement, not only
``LOAD DATA LOCAL INFILE``.

:class:`LocalInfilePolicy` restricts what the client is willing to send:

* the statement executed by the current cursor must actually be a single
  ``LOAD DATA LOCAL INFILE`` statement;
* the filename requested by the server must match the filename in the
  parameter-bound statement text;
* only one file may be sent per executed statement;
* the file must live inside the policy's root directory, be a regular file,
  and not be larger than ``max_bytes``.

The policy object itself is stateless and safe to share between threads and
connections.  Per-execution authorization state is kept on the connection.
"""

from __future__ import annotations

import os
import stat as stat_module

from .constants import CR
from .err import OperationalError

# Byte values used by the tiny SQL tokenizer below.
_SPACE = b" \t\r\n\v\f"
_QUOTES = b"\"'"
_BACKTICK = ord("`")
_BACKSLASH = ord("\\")
_SEMICOLON = ord(";")
_HASH = ord("#")
_DASH = ord("-")
_SLASH = ord("/")
_STAR = ord("*")


def _skip_whitespace(sql: bytes, pos: int):
    """Skip whitespace and SQL comments starting at ``pos``.

    Returns the position of the next token, or ``len(sql)``.  An unterminated
    comment leaves the position past the end of the input, which makes every
    subsequent token check fail safely.
    """
    n = len(sql)
    while pos < n:
        c = sql[pos]
        if c in _SPACE:
            pos += 1
        elif c == _HASH:
            # # comment, until end of line or input.
            nl = sql.find(b"\n", pos + 1)
            if nl < 0:
                return n
            pos = nl + 1
        elif c == _DASH:
            # "--" comment requires a following whitespace character.
            if pos + 2 < n and sql[pos + 1] == _DASH and sql[pos + 2] in _SPACE:
                nl = sql.find(b"\n", pos + 2)
                if nl < 0:
                    return n
                pos = nl + 1
            else:
                return pos
        elif c == _SLASH and pos + 1 < n and sql[pos + 1] == _STAR:
            end = sql.find(b"*/", pos + 2)
            if end < 0:
                return n
            pos = end + 2
        else:
            return pos
    return pos


def _match_keyword(sql: bytes, pos: int, keyword: bytes) -> int:
    """Match an unquoted keyword case-insensitively.

    Returns the position right after the keyword when it is bounded by a
    non-identifier character, otherwise ``-1``.
    """
    end = pos + len(keyword)
    if sql[pos:end].upper() != keyword:
        return -1
    if end < len(sql):
        following = sql[end : end + 1]
        if following.isalnum() or following == b"_":
            return -1
    return end


def _read_quoted_filename(sql: bytes, pos: int, no_backslash_escapes: bool):
    """Read a quoted filename literal starting at the opening quote.

    Returns ``(filename, position)``, or ``(None, pos)`` if the literal is
    malformed.  Doubled quote characters quote themselves; backslash escapes
    follow the MySQL string-literal rules unless ``NO_BACKSLASH_ESCAPES`` is
    active.
    """
    quote = sql[pos]
    pos += 1
    n = len(sql)
    out = bytearray()
    while pos < n:
        c = sql[pos]
        if c == quote:
            if pos + 1 < n and sql[pos + 1] == quote:
                out.append(quote)
                pos += 2
                continue
            return bytes(out), pos + 1
        if c == _BACKSLASH and not no_backslash_escapes and pos + 1 < n:
            nxt = sql[pos + 1]
            out.extend(_UNESCAPE.get(nxt, bytes([nxt])))
            pos += 2
            continue
        out.append(c)
        pos += 1
    return None, pos


# MySQL string-literal backslash escapes.
_UNESCAPE = {
    ord("0"): b"\0",
    ord("b"): b"\b",
    ord("n"): b"\n",
    ord("r"): b"\r",
    ord("t"): b"\t",
    ord("Z"): bytes([0x1A]),
    ord("\\"): b"\\",
    ord("'"): b"'",
    ord('"'): b'"',
}


def _has_trailing_statement(sql: bytes, pos: int, no_backslash_escapes: bool):
    """Return True if another statement follows the first one.

    Scans the remainder of ``LOAD DATA LOCAL INFILE ...`` honoring quotes,
    backticks and comments.  An unquoted semicolon followed by anything that
    is not whitespace or a comment means a second statement is present.
    """
    n = len(sql)
    while True:
        pos = _skip_whitespace(sql, pos)
        if pos >= n:
            return False
        c = sql[pos]
        if c in _QUOTES:
            filename, new_pos = _read_quoted_filename(sql, pos, no_backslash_escapes)
            if filename is None:
                # Unterminated literal: treat the input as unparseable, which
                # denies authorization rather than allowing it.
                return True
            pos = new_pos
            continue
        if c == _BACKTICK:
            pos += 1
            while pos < n:
                if sql[pos] == _BACKTICK:
                    if pos + 1 < n and sql[pos + 1] == _BACKTICK:
                        pos += 2
                        continue
                    pos += 1
                    break
                pos += 1
            continue
        if c == _SEMICOLON:
            trailing = _skip_whitespace(sql, pos + 1)
            return trailing < n
        pos += 1


def extract_load_data_local_infile_filename(sql, no_backslash_escapes=False):
    """Extract the filename from a single ``LOAD DATA LOCAL INFILE`` statement.

    ``sql`` is the exact statement text sent to the server (after parameter
    binding), as ``bytes`` or ``str``.

    Returns the filename as ``bytes`` (the same representation used in the
    MySQL protocol) when ``sql`` is a single ``LOAD DATA LOCAL INFILE``
    statement, otherwise ``None``.  Statements containing more than one
    statement (multi-statement queries), ``LOAD XML`` and any other statement
    return ``None``.
    """
    if isinstance(sql, str):
        sql = sql.encode("utf-8", "surrogateescape")
    elif not isinstance(sql, (bytes, bytearray)):
        return None
    sql = bytes(sql)

    pos = _skip_whitespace(sql, 0)
    for keyword in (b"LOAD", b"DATA", b"LOCAL", b"INFILE"):
        pos = _match_keyword(sql, pos, keyword)
        if pos < 0:
            return None
        pos = _skip_whitespace(sql, pos)

    if pos >= len(sql):
        return None
    if sql[pos] in _QUOTES:
        filename, pos = _read_quoted_filename(sql, pos, no_backslash_escapes)
        if filename is None:
            return None
    else:
        # Unquoted filename: read up to the next whitespace or semicolon.
        start = pos
        while pos < len(sql) and sql[pos] not in _SPACE and sql[pos] != _SEMICOLON:
            pos += 1
        if pos == start:
            return None
        filename = sql[start:pos]

    # Reject multi-statement queries outright.  A lone trailing semicolon is
    # still a single statement.
    if _has_trailing_statement(sql, pos, no_backslash_escapes):
        return None
    return filename


class LocalInfilePolicy:
    """Security policy for ``LOAD DATA LOCAL INFILE`` requests.

    A policy is an optional, shareable object passed to
    :func:`pymysql.connect` or :class:`~pymysql.connections.Connection` through
    the ``local_infile_policy`` parameter.  ``local_infile`` remains the master
    switch: a policy only takes effect when both are supplied.

    Files are resolved relative to *root*; an absolute filename is accepted
    as given but still has to resolve inside *root*.  The resolved real path
    must stay inside *root*, the file must be a regular file and, unless
    *allow_symlinks* is true, no path component may be a symbolic link.  A
    file whose size is larger than *max_bytes* is rejected before any byte is
    sent, and a file that grows or is replaced while it is being read is cut
    off at the same boundary.

    The object holds no per-execution state and can be shared safely between
    connections and threads.

    :param root: Directory that every readable file must stay within.
    :param max_bytes: Maximum number of bytes that may be sent for one file.
        A file of exactly this size is allowed.
    :param allow_symlinks: When false (the default), reject any path that
        contains a symbolic link component.

    Example::

        import pymysql
        from pymysql import LocalInfilePolicy

        policy = LocalInfilePolicy("/var/lib/mysql-load", max_bytes=10 * 1024**2)
        conn = pymysql.connect(
            user="app",
            local_infile=True,
            local_infile_policy=policy,
        )
        with conn.cursor() as cur:
            cur.execute(
                "LOAD DATA LOCAL INFILE %s INTO TABLE t",
                ("daily.csv",),
            )
    """

    def __init__(self, root, max_bytes, allow_symlinks=False):
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int):
            raise TypeError("max_bytes must be an integer")
        if max_bytes < 0:
            raise ValueError("max_bytes must be >= 0")
        root_real = os.path.realpath(root)
        if not os.path.isdir(root_real):
            raise ValueError(f"root is not a directory: {root!r}")
        self._root = root_real
        self._max_bytes = max_bytes
        self._allow_symlinks = bool(allow_symlinks)

    @property
    def root(self):
        """The real path of the directory files are confined to."""
        return self._root

    @property
    def max_bytes(self):
        """Maximum number of bytes readable from a single file."""
        return self._max_bytes

    @property
    def allow_symlinks(self):
        """Whether symbolic link path components are permitted."""
        return self._allow_symlinks

    def _reject(self, message):
        raise OperationalError(
            CR.CR_LOAD_DATA_LOCAL_INFILE_REJECTED,
            f"LOAD DATA LOCAL INFILE rejected: {message}",
        )

    def _check_no_symlink_component(self, path):
        # Walk every component of the lexical path.  ``os.path.split`` leaves
        # the root itself untouched, so symlinks above the policy root do not
        # matter.
        current = path
        parts = []
        while True:
            head, tail = os.path.split(current)
            if not tail:
                break
            parts.append(tail)
            current = head
        checked = current
        for part in reversed(parts):
            checked = os.path.join(checked, part)
            if os.path.islink(checked):
                self._reject(f"symbolic link in path: {os.fspath(checked)!r}")

    def open_file(self, filename):
        """Validate *filename* and open it for reading.

        Returns a binary file object that will never return more than
        ``max_bytes`` bytes, even if the underlying file grows or is replaced
        while being read.  Raises :class:`~pymysql.err.OperationalError` for
        every policy violation.
        """
        if isinstance(filename, bytes):
            filename = os.fsdecode(filename)
        if not isinstance(filename, str):
            self._reject("filename must be a string")
        if "\0" in filename:
            self._reject("NUL byte in filename")
        if os.path.isabs(filename):
            # Absolute paths are accepted as given and confined by the
            # realpath containment check below.
            candidate = os.path.normpath(filename)
        else:
            candidate = os.path.normpath(os.path.join(self._root, filename))

        if not self._allow_symlinks:
            self._check_no_symlink_component(candidate)

        try:
            real = os.path.realpath(candidate)
        except OSError as e:
            raise OperationalError(
                CR.CR_LOAD_DATA_LOCAL_INFILE_REALPATH_FAIL,
                f"LOAD DATA LOCAL INFILE rejected: can't resolve {filename!r}: {e}",
            ) from e

        # commonpath() raises ValueError for paths on different drives
        # (Windows); those can never be inside the root.
        try:
            inside = os.path.commonpath([self._root, real]) == self._root
        except ValueError:
            inside = False
        if not inside:
            self._reject(
                f"{filename!r} resolves to {real!r}, outside of the policy root"
            )

        try:
            st = os.stat(real)
        except OSError as e:
            self._reject(f"can't stat {filename!r}: {e}")
        if not stat_module.S_ISREG(st.st_mode):
            self._reject(f"{filename!r} is not a regular file")
        if st.st_size > self._max_bytes:
            self._reject(
                f"{filename!r} is {st.st_size} bytes, "
                f"larger than the limit of {self._max_bytes} bytes"
            )

        flags = os.O_RDONLY
        # Defense in depth against a symlink swap between the checks above and
        # the open().  O_NOFOLLOW is not available (or not meaningful) on
        # every platform.
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(real, flags)
        except OSError as e:
            self._reject(f"can't open {filename!r}: {e}")

        try:
            # Re-stat through the open descriptor to catch a last-second
            # replacement.
            fst = os.fstat(fd)
            if not stat_module.S_ISREG(fst.st_mode):
                self._reject(f"{filename!r} is not a regular file")
            if fst.st_size > self._max_bytes:
                self._reject(
                    f"{filename!r} is {fst.st_size} bytes, "
                    f"larger than the limit of {self._max_bytes} bytes"
                )
        except BaseException:
            os.close(fd)
            raise

        f = os.fdopen(fd, "rb")
        return _BoundedLocalFile(f, self._max_bytes, fst.st_ino, fst.st_dev, real)


class _BoundedLocalFile:
    """Read-only wrapper enforcing the size and replacement boundaries.

    The wrapper remembers the file identity (device/inode), the opened path
    and the size budget captured at open time.  Every read re-checks both the
    open descriptor and the path so a file that is replaced (different inode,
    including after an unlink/recreate that reuses the old inode number),
    deleted or grown past ``max_bytes`` aborts the transfer before another
    byte crosses the boundary.
    """

    def __init__(self, fileobj, max_bytes, inode, device, name):
        self._file = fileobj
        self._max_bytes = max_bytes
        self._inode = inode
        self._device = device
        self._name = name
        self._sent = 0

    def _abort(self, message):
        raise OperationalError(
            CR.CR_LOAD_DATA_LOCAL_INFILE_REJECTED,
            f"LOAD DATA LOCAL INFILE aborted: {message}",
        )

    def read(self, size=-1):
        remaining = self._max_bytes - self._sent
        if remaining <= 0:
            return b""
        if size is None or size < 0 or size > remaining:
            size = remaining
        try:
            st = os.fstat(self._file.fileno())
        except OSError as e:
            self._abort(f"can't fstat {self._name!r}: {e}")
        if (st.st_ino, st.st_dev) != (self._inode, self._device):
            self._abort(f"{self._name!r} was replaced while it was being read")
        if st.st_size > self._max_bytes:
            self._abort(
                f"{self._name!r} grew to {st.st_size} bytes, past the limit "
                f"of {self._max_bytes} bytes"
            )
        # Re-stat the path itself: replacing the directory entry may reuse the
        # old inode number (common on tmpfs), which descriptor checks alone
        # cannot notice.
        try:
            path_st = os.stat(self._name)
        except OSError as e:
            self._abort(f"{self._name!r} disappeared while it was being read: {e}")
        if (path_st.st_ino, path_st.st_dev) != (self._inode, self._device):
            self._abort(f"{self._name!r} was replaced while it was being read")
        chunk = self._file.read(size)
        if self._sent + len(chunk) > self._max_bytes:
            # Should be unreachable thanks to the clamped read size, but keep
            # the guarantee explicit.
            self._abort("size limit exceeded")
        self._sent += len(chunk)
        return chunk

    def close(self):
        self._file.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.close()


class _LocalInfileStatement:
    """Per-execution authorization state, owned by the connection."""

    __slots__ = ("consumed", "expected_filename")

    def __init__(self, expected_filename):
        self.expected_filename = expected_filename
        self.consumed = False


def statement_filename(sql, no_backslash_escapes=False):
    """Internal hook used by the connection to bind an executed statement."""
    return extract_load_data_local_infile_filename(sql, no_backslash_escapes)
