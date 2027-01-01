# Look at the tables of a database

In the Monitor: **Databases**, open a database, **Look at its tables**. A service that keeps its data in SQLite files has the same button in the list below. You see the tables, 50 rows at a time,
can sort by a column, search in one, and open a row to see its whole values. Nothing can be changed there. The code is `ats_tables.py`.

## Who can

Administrators, and accounts an administrator gave "Look at the rows in its database". No AI session, API key or connected app can, whatever it may do otherwise.

ATS's log says who looked at which table, once for each person, table and ten minutes. What they searched for is not written down.

## Why it cannot do harm

**PostgreSQL.** Every database has a user of its own for this, `<database>_see`. It may read that one database and nothing else, and cannot write. It has a password only for the moment ATS signs in, and no
one else ever gets it. Each look is a read-only transaction that is stopped after 10 seconds. It is not ATS's own user on purpose: looking at a view runs the functions the app put in it, and those then run
without any rights. A server that holds the second copy of a database cannot make that sign-in; look at it on the one that runs the service.

**SQLite.** A process of its own opens the file for reading only, as the Linux user the file belongs to, never as root. An app that is writing is not disturbed, and what it saved a moment ago is there. A
file that belongs to root and that only root may read is not opened; ATS says so.

Names of tables and columns are looked up in the database before they are used, and what you search for is given to it as a value, never as SQL.

Values longer than 300 characters are cut in the list and shown up to 20,000 in a row. Binary data is shown as its size.

## What it does not show

- PostgreSQL, MySQL and other databases that run inside a Compose app, or that ATS does not manage.
- Tables with row-level security show what their rules let a plain reader see, which may be nothing.
