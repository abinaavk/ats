# Rewind a database to any minute

A backup brings a database back as it was last night. Rewind brings it back as it was at 14:32 today, just before the wrong button was pressed. It works for every database that ATS
manages. It is off until you turn it on, because it takes disk space: **Databases > Rewind > Turn on** in the Monitor. The code is `ats_rewind.py`.

## What it keeps

PostgreSQL writes every change to its log first. ATS keeps two things beside the databases, in `<storage>/ats-postgres/rewind-<version>`, readable by PostgreSQL's user only:

- now and then a compressed copy of all databases, made while they work;
- every change since, received as it happens by a small service of its own, `ats-rewind`.

Turning it on restarts nothing. It takes the first copy, and from that moment on you can go back.

You choose two limits, and the history never passes either:

| | |
| --- | --- |
| Days | 1 to 30, at first 7. Older history is deleted |
| Space | 1 to 1000 GB, at first 10. When it is used up, the oldest days go first, so you may be able to go back less far than the days you chose |

When the disk has less than 5% free (at least 1 GB, at most 10 GB), the history gives way: the oldest part goes, and if that is not enough, it stops and ATS raises an alert. The databases go on.
It starts again by itself when there is room.

## Going back

Open the database in the Monitor, press **Rewind** and choose the day and the time. Two ways:

- **As a new database** (offered first): the database as it was then appears beside the current one, which is not touched. Look at it, copy what you need, or link a service to it. It has no secret until you make one.
- **In place of the current one**: a backup is made first ("before a rewind"), then the contents are swapped. Secrets and linked services keep working. To undo it, restore that backup, or rewind again to just before.

Only the database you chose goes back. The others on the same server stay as they are.

Meanwhile ATS unpacks the newest copy from before that moment in a folder of its own, replays the changes up to the moment in a second PostgreSQL that nobody can reach, and takes the one database out of it.
That needs free space of about twice the size of all databases plus 1 GB, for as long as it takes.

The moment is exact: a transaction that was finished by then is there, a later one is not.

## What it is not

- **Not a copy somewhere else.** It is on the same disk as the databases. If the disk dies, the nightly backups on Google Drive or the Monitor's own copies are what is left.
- **Not for SQLite or files**, and not for a database inside a Docker Compose app. Those go back to a backup.
- Moving a database to another server does not take the history along. There it starts anew, if it is on there.

## With a live copy on a second server

The databases of a live copy have a PostgreSQL of their own, with a history of its own. The primary keeps it. After the two change places, the new primary starts a new one, when rewind is on there too; what the
old one has stays until its days are over, but can only be used while that server is the primary. A rewind in place reaches the other server like any other change.

## Holes

If the receiver was away for so long that PostgreSQL had to let go of its changes (more than 2 GB of them), ATS starts again with a new copy. The times in between cannot be reached, and the page shows the history in parts.
