# Two servers for one site: live copies and taking over

The plan for the parts that come after [moving a site](moving.md). The live copies are built: [live-copies.md](live-copies.md). Taking over without a person ("Who decides" below) is not built yet.
[Load balancing](load-balancing.md) (built) already runs a site on several servers when the site keeps no data of its own.

## What is promised, and what is not

- **Nobody loses what was saved** in the safe mode: a write to the database is confirmed to the site only when both servers have it.
- **Someone will notice.** When a server dies without warning, nobody can know in the same second. The others have to be sure first. The aim is 20 to 40
  seconds, during which the site answers with errors. A planned switch takes a few seconds. Open connections (uploads, live pages) end and have to be made again.
- **Never two at once.** When nobody can be sure, the site stays down rather than taking different data in two places.
- **SQLite and files** can follow within about a minute, not at once. Sites that must lose nothing keep their data in PostgreSQL.

## A set

One or more services and the managed databases they use, on an ordered list of servers: primary, secondary, and so on. All services that use a database are in its set. Only the
primary takes visitors and writes. Every set has a PostgreSQL instance of its own, because a live copy in PostgreSQL is of a whole instance.

- **Safe mode (default):** synchronous replication. If the secondary goes away, the primary first has it written down that the secondary is out of step, and then goes on alone. A
  secondary that is out of step never takes over by itself.
- **Fast mode:** the primary does not wait. The last seconds can be lost when it dies.
- **Files and SQLite** are copied every minute with the code that moves a site. Automatic switching for such a site has to be chosen, since it can lose up to that minute.

The servers talk over an encrypted link in which each proves who it is: directly when they are in one network, otherwise through the tunnel. PostgreSQL itself never listens beyond its own machine.

## Who decides that a server is down

**The Monitor, on a device of its own.** A primary may write while it has a fresh promise from its secondary, or a fresh lease from the judge. A secondary takes over only when both are true: its
own promise to the primary has run out, and the judge has not heard from the primary for a whole lease. So one lost connection between any two of them changes nothing.

**Cloudflare, only while the Monitor is down** (optional; it needs one more permission on the API token). Two judges must never give two answers, so there is one record both go by, in a small free Cloudflare database:

- The Monitor is the judge only while it holds the *judge's lease* in that record. It renews it every 5 seconds; it lasts 15. No lease it gives to a primary lasts longer than its own.
- Every lasting change (who is primary, whether the secondary is in step) is written to the record before anyone acts on it, as one conditional write with a counter that only goes up.
- Servers that cannot reach the Monitor ask the record. While the judge's lease there is fresh they get no answer but "wait": the Monitor is alive, and it decides. Once it has run out, the record's own clock decides, by the same rules.
- When the Monitor is back it takes the lease again, reads the record, and waits one full lease before it lets anyone take over.

| What fails | What happens |
| --- | --- |
| The primary | The secondary takes over, on the Monitor's word |
| The secondary | The primary goes on alone and says so |
| The Monitor | Nothing. If the primary dies as well: with the backup judge the secondary takes over, without it the site stays down until the Monitor is back |
| The line between the two servers | The primary goes on, on the Monitor's lease, after writing down that the secondary is out of step |
| The home line, with the Monitor and the primary both behind it | The Monitor cannot renew its lease, so the primary's runs out and it stops taking writes. The secondary outside asks the record and takes over. **Without the backup judge the site stays down**, and the page says so |
| Cloudflare's database only | Nothing. The Monitor cannot tell this from being cut off itself, so it gives no leases meanwhile; the two servers keep each other going |
| Cloudflare's database and the secondary in the same seconds | The primary stops until one of them is back. A secondary that was already written down as out of step does not matter |

If the Monitor runs on one of the servers in the set, its machine takes the judge along when it dies. The page that turns taking over on warns about this.

An old primary that comes back never starts writing by itself. It asks who is primary, and joins as a secondary with a fresh copy. If it holds writes the new primary never had (possible in fast mode only), its
old data folder is set aside first, not overwritten.

## Backups

Only the primary of a set makes them, after checking that it still is. The kept copies are listed under the set, whichever server made them.
