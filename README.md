# ATS

Linux service manager for Python, Node and Docker apps with systemd and Cloudflare integration.

**Tech stack:** Python, SQLite, systemd, optional Docker, and Cloudflare tunnels.

**Status:** active. See the verification notes for current implementation limits.


Root-only service manager for Python, Node, static and optional Docker services,
with systemd, Cloudflare tunnel routes and backups. An [ATS Monitor](https://github.com/abinaavk/ats-monitor)
manages every server, receives the pushes from GitHub, Forgejo and Gitea, and hands each to the server that runs the site.

Run `sudo python3 app.py` interactively once to configure the instance. Preserve
its configuration and database when upgrading. Run `sudo python3 app.py --daemon`
as your existing ATS daemon service: it runs the scheduler and the connection to the Monitor.
Restart that daemon after upgrading; headless requests do not start one.

## Monitor integration

The monitor's Manage tab invokes the same ATS operations using JSON on stdin:

```sh
printf '{}' | sudo python3 app.py --api services.list
printf '{"name":"example","action":"restart"}' | sudo python3 app.py --api services.action
```

Stdout is NDJSON: optional `log` and `step` events, then exactly one `result`
with `ok` and either `data` or `code`/`error`. Exit status is zero on success.
Missing instance configuration fails with `not_configured`, without a wizard or
CLI lock. `ATS_CONFIG_FILE` and `ATS_INSTANCE` select the existing instance.

Operations cover `settings.get/set`, `services.list/get/deploy/redeploy/delete`,
`services.action`, `services.config.set`, `services.logs/clear`, status/resources,
`backups.list/create/restore/delete`, `webhook.get/set/test`, dependencies, port
suggestions, domain checks, Docker availability and Cloudflare status/sync/restart.
Arguments and validation are implemented in `ats_api.py` and
`ats_manage_runtime.py`; the interactive app and pushes from the Monitor share the update
path. Updates fast-forward the configured branch, install changed dependencies,
rebuild Docker images, restart and check health. Branch changes check out the new
branch; preserve any local changes before an update.

Use the matching `ats-monitor` Manage change. Configure its `ATS_CLI` to a
root-owned launcher for this instance and set up narrowly scoped sudo access if
needed. Keep the launcher, ATS code and their parent directories unwritable by
the monitor service account. See the monitor's `docs/manage.md` for deployment.

For Global management on port 9997, install the companion Monitor adapter and
preview its complete service environment with `server adapter`. See
[Global Monitor adapter setup](docs/global-monitor-adapter.md) and
[persistent startup](docs/persistent-startup.md). A passing signed health check
does not verify management reads or writes.

## Joining a Monitor

Every server joins a Monitor with a one-time code and keeps an outbound HTTPS connection to it, so it needs no open port:
`server join --monitor URL --code CODE`. It gets a subdomain of its own when it joins (`gaiaserver.example.com`), which
`server address` or Server Configuration changes at any time. ATS itself receives no webhooks.
See [docs/global-only.md](docs/global-only.md).

## Cloudflare tunnels

A server can run any number of Cloudflare tunnels, from different Cloudflare accounts, and each service picks the one it is served by.
On first run ATS offers to create a tunnel with a Cloudflare API token, or to use one already on the server; option **T** and the
Monitor's Tunnels tab create, rename, start, stop, restart and delete them. An existing tunnel keeps working as the `default` one.
See [docs/tunnels.md](docs/tunnels.md).

One site can run on several servers, with visitors sent to the healthy copies: see [docs/load-balancing.md](docs/load-balancing.md). A site can also be moved to another server with its data, and back: [docs/moving.md](docs/moving.md). A second server can keep a live copy, its database included ([docs/live-copies.md](docs/live-copies.md)), and take over by itself ([docs/two-servers.md](docs/two-servers.md)).

## AI access

AI sessions can manage services with `ats-ai`, within rules the owner sets in Monitor → Settings → AI access (off by default). See [docs/ai-access.md](docs/ai-access.md).

People without administrator rights can be given a terminal that sees nothing of the server, from the Monitor (off by default). See [docs/limited-terminal.md](docs/limited-terminal.md).

Everything ATS does is written down with who asked, on what, how it ended and how long it took. See [docs/log.md](docs/log.md).

## Databases

ATS makes and looks after PostgreSQL databases: one user and secret each, links to services, HTTPS access from outside when you turn
it on, nightly backups that can be restored or brought back. It also records where each service keeps its data. Use the Monitor's
Databases page or option **B**. See [docs/databases.md](docs/databases.md). With **Rewind** on, a database goes back to any
minute of the last days, as a new database or in its own place: [docs/rewind.md](docs/rewind.md). Administrators, and people they
allow, can look at the rows of a database without changing them: [docs/tables.md](docs/tables.md).

## App store

Apps such as Jellyfin, Navidrome, Vaultwarden and Uptime Kuma, installed from the Monitor with a name and an address, and looked after like any other service:
[docs/app-store.md](docs/app-store.md).

## Private sites

A sign-in in front of any site, without a change to its code: the people you name open it, everyone else sees a sign-in page. Parts of it can stay open for webhooks and apps:
[docs/private-sites.md](docs/private-sites.md).

## The "Back soon" page

While a site restarts or is down, its visitors see a short page that opens the site as soon as it is back, in place of Cloudflare's error. Every check still sees that the site is down:
[docs/back-soon.md](docs/back-soon.md).

## Docker's disk space

Old images and build cache of ATS's own Docker and Compose services are cleared every night; what an update or a rollback needs, volumes, and everything ATS did not make stay:
[docs/docker-space.md](docs/docker-space.md).

## Linux updates

Each server's Linux updates, security updates apart from the others, with what restarts while they install: seen and installed from the Monitor.
[docs/linux-updates.md](docs/linux-updates.md).

## Fleet operations

Numbered versions ([docs/releases.md](docs/releases.md)), one-click update and a way back, one-time pairing codes, key rotation, a fleet overview (CPU, memory, disk), alerts
(ntfy, Telegram, webhook), registry backups and restore, and the audit trail are described in
[docs/fleet-operations.md](docs/fleet-operations.md).

## Upgrade notes

- ATS no longer receives webhooks, and a server no longer becomes a primary Local. One that is a primary Local already keeps
  receiving and deploying pushes after this update, on the same port, until it joins a Monitor in Docker. That Monitor then takes
  over the same address and secrets. The move, with its way back: `docs/docker.md` in ats-monitor.
- Docker is optional. It requires a root Dockerfile and socket access for the
  configured service user. Apps with a Compose file have a runtime of their own
  ([docs/compose.md](docs/compose.md)). Systemd runs the foreground
  container; its CPU/memory limits and port forwarding are generated by ATS.
- Storage settings affect future deployments. Existing service and local backup
  paths are retained. Backups cover the service database directory; Docker mounts
  that directory at `/data`. Keep encryption keys with your recovery material.
- The newest backup of every service and database is restored in a place of its own every day to see that it comes back, and a failure
  raises an alert: [docs/restore-tests.md](docs/restore-tests.md).
- A backup holds the whole database directory, subfolders included. When the subfolders are larger than a quarter of the free
  disk space, only the files at the top are taken and the backup says so. A restore never deletes a folder its backup lacks.
- Without a schedule of its own every service is backed up at midnight (the last 7 are kept). When `rclone` has the Drive remote,
  an encrypted copy also goes there nightly. Services keep running during both.
- A redeploy keeps the files an app stores in its own code folder (uploads, a local database, `.env`); files changed by hand
  that belong to the repository are replaced and saved as a patch in `logs/`.
- Python services run `app:app` with gunicorn unless you name another entry point (`module:object`) when deploying or in
  Configuration. An app's own `gunicorn.conf.py` is used when it has one.
- Next.js, Vite and other apps with a build, plain HTML sites and FastAPI: see [docs/app-types.md](docs/app-types.md). A new version is built
  beside the running one, so a build that fails changes nothing.
- An app of several containers with a Compose file runs as one service, with its database and files in the backups: see
  [docs/compose.md](docs/compose.md).
- A branch or pull request can be tried at an address of its own, with a copy of the data, before it goes live: see
  [docs/test-copies.md](docs/test-copies.md).
- A service can have workers (programs that always run beside it) and scheduled tasks: see [docs/background.md](docs/background.md). They follow
  the site when it moves, and never run on two servers at once.
- A push whose checks at GitHub the Monitor waited for (`webhook.deliver` with `exact`) brings exactly the checked commit, not what was
  pushed after it, and never an older one than what runs.
- A push that arrives while the service is being updated, or while its server is offline, waits (up to an hour) and then runs.
- Cloudflare sync repairs current service routes and preserves unrelated routes
  and catch-all rules. Unowned routes require manual review rather than automatic
  deletion.
- With a Cloudflare API token stored, deploy and delete also create and remove the service's DNS record ([docs/cloudflare-dns.md](docs/cloudflare-dns.md)); it never overwrites a record pointing elsewhere.

## Tests

Requires PyYAML; the cross-repository bridge check also needs Flask and a sibling
`ats-monitor` checkout. Run from this directory:

```sh
python3 -m unittest discover -s tests -v
```

Host integration tests use temporary config, database and unit directories plus
fake Git, Docker, systemctl, OpenSSL and rclone commands. They do not verify a real
Docker daemon, systemd host, Cloudflare tunnel, Google Drive or GitHub delivery.
Use a disposable service for the final server check after an approved merge.

### Full-stack rehearsal

Mocks cannot prove that systemd, cloudflared and the Monitor accept what ATS generates, so
`tests/rehearsal/rehearse.py` runs the whole flow with real processes in a temporary directory:
`server setup --apply` against real `systemd-analyze` and `cloudflared ingress validate`, a real Global
daemon on a Flask-only Python, a TLS tunnel simulator that routes by the generated YAML, and a real Local
Monitor (pair, manage, rotate/replace credentials, ID change, revoke, outage diagnostics). It needs root,
free ports 443/19997/19998 and a sibling `ats-monitor`, and skips (exit 77) otherwise:

```sh
sudo REHEARSAL_MONITOR_PYTHON=/path/to/monitor-venv/bin/python python3 tests/rehearsal/rehearse.py
```

### Automatic Global service and tunnel setup

Use `server setup` to inspect detected settings and `server setup --apply` to
install/enable the API service and add its route to the existing Cloudflare
configuration. What the Monitor uses on this server (`companion/`) comes with ATS, so no Monitor has to be installed here.
`server doctor` checks a Global or every paired Global from the Local and explains each
failure with its fix. CLI option 12 exposes the same flow. Existing server entries
support `server replace-credentials --server-id ID --pairing-file FILE` with
verified, atomic credential updates. See [setup and recovery](docs/automatic-global-setup.md).

## License

[MIT](LICENSE).
