# Joining a Monitor (global-only mode)

In global-only mode every ATS is a server paired with one Monitor, and none is a "Local". The ATS keeps an outbound
HTTPS connection to its Monitor, so it needs no public API route (`/v1/request`) of its own. The Monitor side is described
in the ats-monitor repository's `docs/global-only.md`.

## Commands

```sh
sudo python3 app.py server join --monitor https://monitor.example.com --code ABCD-EFGH-JKLM   # a new server, code from the Monitor
sudo python3 app.py server join --monitor https://monitor.example.com                        # a Global the Monitor already has (migrated)
sudo python3 app.py server monitor        # which Monitor this server joined, and how it is reached
sudo python3 app.py server leave          # forget the Monitor (remove the server in the Monitor too)
sudo python3 app.py server convert-to-global   # the old primary Local becomes a Global with the same ID
sudo python3 app.py server doctor         # checks the Monitor connection with a signed request
```

What the Monitor uses to manage this server comes with ATS (`companion/`, see `ats_adapter.py`) and is updated with it. It needs
Flask for the Python that runs ATS; `join` and `server doctor` say so when it is missing.

Restart the ATS daemon after joining (`sudo systemctl restart ats`). The daemon starts the outbound connection
(`ats_agent.py`) when a Monitor is saved, and also keeps the inbound listener when this server has an API address.

## What is checked

- Requests from the Monitor are signed with this server's key and go through `ats_cluster.authenticate` (120-second
  window, one-use nonce, constant-time HMAC) and `ats_remote.dispatch`, exactly as inbound requests do.
- Polls are signed with the same key, and carry the ID of the Monitor this server joined. A reply from a different
  Monitor is refused.
- A join with a code sends this server's key once, over verified HTTPS. A join without a code is signed with the key the
  Monitor already holds and sends no key.
- Plain `http://` Monitor addresses are refused (loopback only with `ATS_AGENT_ALLOW_HTTP=1`, for tests).

## Converting the primary Local

`server convert-to-global` keeps the server's ID, makes a fresh key, clears the webhook hostname and leaves the old
registry (paired servers, mappings, mutes, alert settings) in place for the Monitor's `migrate` command. After the daemon
restarts, this server no longer runs the webhook receiver, so have ats-webhook ready to take over its port. The ats-monitor
repository's `docs/docker.md` has the whole move in order, without losing a push.

A service whose program now runs elsewhere on this server (the Monitor in Docker, for one) can be deleted in ATS: when something
else answers on its port, its Cloudflare route and DNS record are kept.

## AI access through the Monitor

Once a server has joined a Monitor, every request an AI session makes with `ats-ai` goes through the Monitor, even one for
the same server: ats-ai → this server's ATS → Monitor → the target server's ATS. The Monitor checks its rule for that pair of
servers and kind of action (Monitor → Settings → AI access → Between servers): by default AI may act on its own server and on no
other. The target's own Allow / Ask / Off rules still apply, so the Monitor can only narrow what a server allows.

    ats-ai services.list                       this server
    ats-ai --server web-2 services.list        another server, if the Monitor allows it

AI access must be turned on on the server where the AI session runs. A server that has not joined a Monitor keeps working
as before: its AI sessions manage that server only.

## Looking at a repository before deploying

`repo.inspect {repo_url, branch, name}` clones the repository shallowly as the service user into a temporary folder, reads up to
400 small text files and deletes the clone; nothing in it runs. It reports the runtime (Dockerfile, package.json, Python files),
ports named in the code (Dockerfile EXPOSE, app.run, uvicorn/gunicorn binds, PORT= in .env examples, listen()), the container
port for Docker, and databases (sqlite, postgres, mysql, mongodb, redis) with whether each looks local or on another host.
Credentials in database URLs are never repeated.

Each service now records `database_mode`: `local` (files in `<storage>/database/<name>`, which the unit exposes as
`ATS_DATABASE_DIR` and ATS backs up) or `remote` (another host: ATS does not back it up, and scheduled backups skip it).

## Updating servers set up by the installer

The installer puts each version in `/opt/ats/releases/<tag>` with `/opt/ats/current` pointing at the running one. The Monitor's
Update button then installs the newest GitHub release beside it: it checks the download against the release's `SHA256SUMS` (and
its minisign signature when `ATS_RELEASE_PUBKEY` is set), refuses archives with links or paths outside the folder, checks the code,
and only then moves `current` and restarts. If any step fails the running version stays. The previous two versions are kept.
A git checkout keeps updating with a fast-forward as before.

`backups.read {filename, index}` returns one 2 MiB part of a local backup, base64-encoded, for backups through the Monitor.
