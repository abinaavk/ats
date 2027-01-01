# A live copy of a site on a second server

One server, the **primary**, runs the site. Another, the **secondary**, keeps a copy that follows it, ready to take its place. Set up from the Monitor: Settings > Load balancing > Live copies.
The code is `ats_copies.py` and `ats_link.py`.

## What follows, and how fast

| | |
| --- | --- |
| PostgreSQL databases made by ATS | At once, while they are written (streaming replication) |
| SQLite files | About once a minute, as a whole and consistent snapshot, also while the site writes |
| Other files, settings, code, the tunnel's key | About once a minute. Large sites less often, so that copying never takes more than a sixth of the time |
| Everything a Docker Compose app keeps, its own databases too | About once a minute, as one whole copy of one moment ([below](#docker-compose-apps)) |
| Backups | Made on the primary only. The older ones move along when the two change places |

## Safe and fast

- **Safe (default).** PostgreSQL confirms a write to the site only when both servers have it on disk. Each write waits for one trip to the other server and back. When the secondary goes away, writes stop for up to about 10 seconds;
  then the primary notes that the secondary is out of step, and goes on alone. When it is back it catches up, and the primary waits for it again.
- **Fast.** The primary does not wait. What it confirmed in the last moment can be missing on the secondary.

`in_step` in `copy.status` is true only while everything confirmed is on both servers and will be. It becomes false before the first write that only one server has.

## A PostgreSQL of its own

PostgreSQL copies a whole instance, not one database. So the databases of a set get an instance of their own on both servers: `ats-postgres-<id>`, in `<storage>/ats-postgres/<id>-<version>`, on this
machine only. When the first copy is made, the site stops for the seconds it takes to write its databases out and load them there; the last state before stays as a backup ("before live copy"). Both servers
need the same PostgreSQL major version and the same kind of processor.

Services that use the same database are always one set.

## Docker Compose apps

ATS does not know what runs inside such an app. It may be PostgreSQL, MySQL, Redis or anything else that keeps its data in many files which only make sense together, and following those one by one would give a copy that no database can open.
What they all survive is a power cut: every file as it was at one instant. So the copy is made that way (`ats_still.py`):

1. The primary copies what changed to a second folder beside the data, while the app runs, until little is left.
2. It pauses all containers, copies the rest and lets them go on. Requests wait for that moment. The page shows how long it was. It never lasts longer than 60 seconds: then the app goes on and ATS tries again later.
3. Only what changed crosses to the secondary, where it is put together in a second folder. That one takes the place of the data in one step. So the secondary holds a whole copy at every instant, also when a server or the line dies in the middle.

The more an app writes, the less often this happens: copying never takes more than a sixth of the time, and pauses never more than a hundredth. When nothing changed, nothing is paused.

What that means:

- **Changing places on purpose loses nothing.** The app is stopped first, and its last state goes the same way.
- **When the primary fails, what the app saved since the last copy is missing** on the secondary, usually up to about a minute. That goes for a database inside the app too, and safe mode does not change it. It stays on the old primary, set aside.
  For a site where every save has to survive, use a database that ATS manages and link it to the app: that one follows at once, as above.
- Both servers need the same kind of processor, and room for the data a second time on the primary and twice on the secondary. ATS looks first and says what is missing.
- The secondary uses exactly the images the primary runs where a registry has them. An image that is built from the repository is built on each server.
- Load balancing stays refused. Two copies of such an app that run at once would each have a database of its own, and what one visitor saves the next would not see.
- Extended attributes of files are not carried over. Sockets and pipes are made anew by the app.

Measured with real PostgreSQL 16, MariaDB 11 and Redis 7 in one app, all written to as fast as they take it (about 4,000 saves a second, 830 MB at the end): the containers stood still for 0.3 to 0.4 seconds per copy. All five copies
opened, and none lacked anything that had been confirmed before it was made. `tests/test_still.py` and `tests/test_compose_servers.py` cut the power and the line in the middle.

## The line between the servers

`ats-link.service` joins the two, under a user without rights. It is TLS 1.3 where each side accepts exactly one certificate per server, which the Monitor carried over. It tries the other server's private addresses first
(home network, Tailscale and the like, port 7843) and otherwise its Cloudflare tunnel, for which that server gets a tunnel and a name of its own (`link-<id>.<your domain>`). It leads only to the PostgreSQL of a set both are in, and to
the questions of `ats_move.ask`. PostgreSQL itself never listens beyond its own machine.

When a server gets another address in its network, it listens there within a minute, and the Monitor tells the other one.

If a firewall runs on a server, open port 7843 to the other one, or leave it closed: the tunnel is used then.

## Changing places

Settings > Load balancing > Make ... the primary. This is a move (see [moving.md](moving.md)) whose data is already there: the old primary stops the site and its PostgreSQL, which hands over every last change, the secondary checks that it has them all,
starts the site, and only then does the old one let go. It took 1.5 to 2 seconds between the test servers. The old primary follows the new one from then on.

## When the primary is gone

A person lets the secondary take over by typing the site's name in the Monitor. ATS refuses while the primary still answers, or while Cloudflare still sees it connected. The tunnel gets a new key first, so the old primary
can no longer take visitors, whatever it does.

A primary that starts after a power cut runs nothing of the set until it knows that nobody took over: it asks the other server, then the Monitor. While it can reach neither, the site stays down and the page offers "Run it here anyway".
If somebody did take over, it becomes the secondary. Its old database and files are renamed (`....aside-<date>`), never overwritten, because writes that the other server never had can only be there. Delete them on the same page when you no longer need them.

The secondary can also take over without a person: [two-servers.md](two-servers.md).

## What can be lost, measured

`tests/test_copies.py` runs whole servers with real PostgreSQL, a visitor who saves all the time and six connections that write as fast as they can, then cuts power and lines:

- safe mode, the primary's power cut under load: 2,433 confirmed writes, none missing;
- fast mode, the line cut one second before the power: 29,975 confirmed writes, 12,663 missing (they were set aside on the old primary);
- the secondary's power cut: the longest save took 4.6 seconds; with a line that goes silent, 9 seconds;
- SQLite and files after a power cut: up to the last minute is missing.

`tests/rehearsal/copy_random.py` cuts power or the line at random moments while the two change places: 12 rounds, nothing lost, never two serving.

## Stopping it

"Stop the live copy" deletes the copy on the secondary and gives the tunnel a new key. The site goes on where it is, and keeps the PostgreSQL of its own.
