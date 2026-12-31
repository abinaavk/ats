# Moving a site to another server

`ats_move.py`, driven by the Monitor (Settings > Move a site). A move brings a service with everything that belongs to it to another
ATS server: the code at the same commit, settings and environment, files, SQLite databases, databases ATS manages (same names, users
and secrets), its backups, and its address. Services that share a database move together. The original stays, switched off, until you
delete it.

## What happens

| | Old server | New server | Visitors |
| --- | --- | --- | --- |
| 1 | gives the site a Cloudflare tunnel of its own, once | gets the tunnel's key, the code and the settings; starts nothing | old server |
| 2 | runs on | copies files, then databases (a rehearsal: it shows that they load) | old server |
| 3 | stops the service and shuts its databases (**held**) | copies only what changed since | nobody |
| 4 | waits | starts its copy and checks that it answers | nobody |
| 5 | lets go (**released**) | opens the tunnel (**open**) | new server |

The site is away during 3 to 5. In the rehearsal with small data that was 6 to 12 seconds. It grows with what changed since step 2 and
with the size of the databases, which are written out and loaded once more. The DNS record does not change, so nobody waits for DNS.

The new server does the work, as one job (`move.take`). It asks the old one for what it needs through the Monitor both have joined
(`/agent/v1/move`): a server answers with up to 4 MB but takes requests of at most 256 KB, so pulling is fast and pushing is not. The old
server answers only the server, the services and the move that the Monitor named to it first (`move.offer`). Environment values and data
pass through the Monitor in memory; they are not stored or logged there, and a browser is never given them.

## Exactly one server, whatever fails

- The old server holds for a limited time (30 minutes, asked for again while a large copy goes on). If it has not let go by then, it
  starts the services again by itself.
- The new server's copy may run without an answer for two minutes less than that. After that it stops itself.
- Only the old server decides that it lets go, once, and only while it still holds. After that it never starts them again by itself.
- The new server writes down that it is about to ask before it asks. After a power cut it asks again until it knows.

`ATS_HOME/moves.json` holds this on both servers and the daemon acts on it every few seconds. So:

| What fails | Where the site ends up |
| --- | --- |
| Anything before "released" | On the old server. "Try again" keeps what was already copied; "Cancel" removes it. |
| The connection, or the Monitor | The job waits up to 30 minutes for it to come back, then as above |
| The new server's power after "released" | On the new server, when it is on again. Nobody else has the newest data. |
| The old server, for good, while it is asked to let go | On the new server, once a person says so (`move.force`, "Open it on …"). Refused while Cloudflare still sees the old server serving the site. The tunnel gets a new key, so the old copy cannot take visitors if it does come back; it is switched off then. |

## The old copy, and going back

A copy that was moved away stays off through restarts of the machine. Starting, updating, changing, backing up and deleting it are refused with
the reason, nightly and scheduled backups skip it, and it raises no alerts. Its databases let nobody sign in.

**Move back** is a move in the other direction onto that copy, so what was saved since comes along. **Delete the old copy** (`move.finish`)
needs the site's name typed. It makes a last backup of files and databases, which stays on that server, and deletes the rest. Then the new
server changes the tunnel's key and the site is an ordinary one again.

## What does not go along by itself

- The outside web address of a database: each server has an address of its own. Its secrets stay the same. The check says so beforehand.
- Data outside the service's folder, its database folder and its managed databases. A site that uses a database on the server ATS did not make is refused.
- A GitHub sign-in: private repositories need the new server's own (`gh auth login` or a deploy key).
- A load-balanced site: stop load balancing first.

## Tests

`tests/test_move.py` runs whole servers with real git, PostgreSQL and processes (`tests/machine.py`) and a visitor who writes all the time: every write that was
answered with "saved" must be on the server that serves afterwards, and never two may serve at once, also when either server loses its power or the connection at
the worst moments. `tests/rehearsal/move_random.py` does the same at random moments. `tests/move_rehearsal.py` in ats-monitor adds the real Monitor.
