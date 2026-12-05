.. _examples:

========
Examples
========

.. _CRUD:

CRUD
----

The following examples make use of a simple table

.. code:: sql

   CREATE TABLE `users` (
       `id` int(11) NOT NULL AUTO_INCREMENT,
       `email` varchar(255) COLLATE utf8_bin NOT NULL,
       `password` varchar(255) COLLATE utf8_bin NOT NULL,
       PRIMARY KEY (`id`)
   ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin
   AUTO_INCREMENT=1 ;


.. code:: python

    import pymysql.cursors

    # Connect to the database
    connection = pymysql.connect(host='localhost',
                                 user='user',
                                 password='passwd',
                                 database='db',
                                 charset='utf8mb4',
                                 cursorclass=pymysql.cursors.DictCursor)

    with connection:
        with connection.cursor() as cursor:
            # Create a new record
            sql = "INSERT INTO `users` (`email`, `password`) VALUES (%s, %s)"
            cursor.execute(sql, ('webmaster@python.org', 'very-secret'))

        # connection is not autocommit by default. So you must commit to save
        # your changes.
        connection.commit()

        with connection.cursor() as cursor:
            # Read a single record
            sql = "SELECT `id`, `password` FROM `users` WHERE `email`=%s"
            cursor.execute(sql, ('webmaster@python.org',))
            result = cursor.fetchone()
            print(result)


This example will print:

.. code:: python

    {'id': 1, 'password': 'very-secret'}


.. _load-data-local-infile:

LOAD DATA LOCAL INFILE
----------------------

With ``local_infile=True`` the MySQL protocol lets the *server* decide which
local file the client sends back.  A malicious or compromised server can
request any file the client process can read (for example ``/etc/passwd`` or
private keys), even in response to an ordinary ``SELECT``.

``LocalInfilePolicy`` confines ``LOAD DATA LOCAL INFILE`` to files you choose.
``local_infile`` stays the master switch: the policy is only consulted when
both are enabled.  Without a policy, PyMySQL keeps its historical behavior.

.. code:: python

    import pymysql
    from pymysql import LocalInfilePolicy

    # Only files below /var/lib/mysql-load may be sent, never more than 10 MiB
    # each.  Symbolic links are rejected and every file has to be a regular
    # file.
    policy = LocalInfilePolicy(
        root="/var/lib/mysql-load",
        max_bytes=10 * 1024 * 1024,
    )

    connection = pymysql.connect(
        host="localhost",
        user="user",
        password="passwd",
        local_infile=True,
        local_infile_policy=policy,
    )

    with connection.cursor() as cursor:
        # Parameter binding produces the final statement text; the policy
        # compares the filename in it with the filename the server requests.
        cursor.execute(
            "LOAD DATA LOCAL INFILE %s INTO TABLE events "
            "FIELDS TERMINATED BY ','",
            ("daily.csv",),
        )
    connection.commit()

With a policy in place a file is only sent when:

* the statement executed by the current cursor is a single
  ``LOAD DATA LOCAL INFILE`` statement (multi-statement queries are denied);
* the filename requested by the server is exactly the filename in the
  parameter-bound statement;
* only one file is requested per executed statement;
* the file, after resolving symlinks, stays inside ``root``, is a regular
  file and is no larger than ``max_bytes`` (a file of exactly
  ``max_bytes`` is allowed).

A request that fails any of these checks is answered with the empty packet
required by the protocol and then raises
:class:`pymysql.err.OperationalError`; the connection remains usable and the
next ``execute()`` starts with no inherited authorization.  A policy object
is stateless and may be shared safely between connections and threads.


.. _atomic-reconnect:

Atomic reconnection
-------------------

Some applications rotate their network socket while keeping one logical
session, for example auditing connections written to a new proxy or TLS
endpoint.  The default ``connect(sock=...)`` path installs the new socket
immediately, so a failure during the handshake or ``init_command`` destroys
the previously usable session.  Set ``atomic_reconnect=True`` to replace a
live session only after the new one is fully initialized:

.. code:: python

    import pymysql

    connection = pymysql.connect(
        host="localhost",
        user="user",
        password="passwd",
        database="db",
        init_command="SET @app=1",
        autocommit=True,
        atomic_reconnect=True,
    )

    # ... later: a fresh socket was obtained from elsewhere ...
    connection.connect(sock=new_socket)

The new socket goes through the same handshake, authentication, ``SET NAMES``
(``charset``/``collation``), ``sql_mode``, ``init_command`` and autocommit
setup as the original configuration.  Until that finishes, the old session
stays fully usable, including cursors that are still streaming.  If
initialization fails, only the new socket is closed, the original exception
is re-raised, and the old session keeps its transaction and cursor position,
so the same call can be retried with another socket.

After a successful swap, new queries use only the new session.  Buffered rows
already fetched by a plain :class:`~pymysql.cursors.Cursor` remain readable,
but a :class:`~pymysql.cursors.SSCursor` whose stream was not drained raises
:class:`pymysql.err.InterfaceError` from further reads (``read_next``,
``fetchone``, ``fetchall``, ``fetchall_unbuffered()``, ``fetchmany``,
``scroll``, iteration, and ``nextset`` when another result set remains).
Old cursors can still be closed, and an unclosed cursor's next ``execute()``
runs against the new session.
