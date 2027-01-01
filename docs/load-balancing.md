# Load balancing: one site on several servers

A site can run on two or more ATS servers at once. When it stops working on one of them, visitors go to the others within about ten
seconds, and that server takes visitors again once its copy is healthy. You set it up in the Monitor (Settings > Load balancing);
this page says what ATS does on each server.

## How it works

Cloudflare lets one tunnel run on several servers and sends each visitor to the nearest running one. It notices when a server's
tunnel connection drops, but not when the app behind it fails. So:

1. Every balanced site gets a **tunnel of its own**, run on each server that has a copy. Other sites on those servers are not touched.
2. The ATS daemon on each server checks its own copy every 5 seconds, with the site's own health path when one is set in
   Deploys & health. This needs neither the Monitor nor the other servers.
3. A copy that fails has its **connector stopped**, so Cloudflare sends visitors to the others. It is started again when the copy is healthy.

| What the check sees | What happens |
|---|---|
| The service is not running, or refuses connections, twice in a row | out of rotation |
| Errors (5xx) or no answer in time, four times in a row | out of rotation, only while the Monitor knows another copy is healthy; back as soon as none is |
| Healthy twice in a row | back in rotation; a copy that keeps failing has to stay healthy longer each time |
| Taken out by hand | stays out until you put it back |
| Update, redeploy, rollback or restart from ATS | steps out first and returns after, when another copy is healthy |

**It is a takeover, not an even split.** Cloudflare picks the nearest copy, so with both servers in one place most visitors may use
the same one. An even split needs Cloudflare Load Balancing, which is a paid add-on.

## Which sites

Copies share nothing but their code and settings. A site that writes to a file (SQLite, uploads) would have different data on each
server, so visitors would see their notes or orders appear and disappear. `balance.check` reads the code (it runs nothing) and
looks in the site's database folder:

- `ready`: nothing found that is kept on the server
- `care`: live connections in memory, background jobs that the app itself starts and every copy would run (those in the Jobs tab run on the main server only), a sign-in key made at each start, or code ATS cannot read
- `data`: a database file or saved files; move them to a shared database or storage first

It is a search for known patterns, not a proof. Someone who knows the site decides.

## The tunnel's secret

- The **main server** (where the site already ran) creates the tunnel with its Cloudflare account and keeps the DNS record. A copy
  gets only this one tunnel's credentials: it cannot change DNS, the account or any other tunnel.
- `balance.credentials` hands them to the Monitor over the same signed HTTPS channel as every other operation, and the Monitor hands
  them to the server that joins. They are written to `/etc/cloudflared/<tunnel id>.json` (root only, 0600), and appear in no answer to a
  browser, log or command line.
- When a server is removed, `balance.rekey` gives the tunnel a new secret in Cloudflare, so a file kept on the old server no longer works.

## Operations

| Op | Where | Does |
|---|---|---|
| `balance.check {name, role?, domain?}` | both | what stands in the way, and the code check |
| `balance.start {name}` | main | makes the shared tunnel and moves the site to it; everything is undone if a step fails |
| `balance.credentials {name}` | main | the tunnel's secret, for the Monitor only |
| `balance.join {name, domain, tunnel, credentials}` | copy | writes the tunnel's files, stopped; run again to replace the credentials |
| `balance.open {name}` | copy | takes visitors, once the copy is deployed and healthy |
| `balance.sync {name, commit}` | copy | brings the copy to the exact commit the main server runs, newer or older |
| `balance.pause` / `balance.resume {name}` | both | take this server out by hand, and put it back |
| `balance.status {peers?}` | both | every copy here: health, commit, in or out and why; `peers` tells it how many others are healthy |
| `balance.rekey {name}` | main | a new secret |
| `balance.leave {name}` | copy | removes the tunnel's files (delete the copy with `services.delete` first) |
| `balance.stop {name}` | main | the site is served by this server alone; its tunnel becomes an ordinary one |

While a site is balanced, its domain and tunnel cannot be changed and it cannot be deleted on the main server: stop load balancing first.
What was decided is kept in `ATS_HOME/balance.json`; the running counters are in `/run/ats`, so nothing is written to disk by a check that
changes nothing. A copy that is out is also disabled at boot, so a restarted server does not bring back a broken one.
