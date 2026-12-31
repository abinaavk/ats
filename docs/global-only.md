# Joining a Monitor

Every ATS is a server of one Monitor, which runs on its own in Docker. The Monitor shows and manages all of them and receives the
pushes from GitHub, Forgejo and Gitea. The ATS keeps an outbound
HTTPS connection to its Monitor, so it needs no open port. The Monitor side is described
in the ats-monitor repository's `docs/global-only.md`.

## Commands

```sh
sudo python3 app.py server join --monitor https://monitor.example.com --code ABCD-EFGH-JKLM   # a new server, code from the Monitor
sudo python3 app.py server join --monitor https://monitor.example.com                        # a Global the Monitor already has (migrated)
sudo python3 app.py server monitor        # which Monitor this server joined, and how it is reached
sudo python3 app.py server leave          # forget the Monitor (remove the server in the Monitor too)
sudo python3 app.py server address --domain web-2.example.com   # give this server another subdomain; --remove takes it away
sudo python3 app.py server convert-to-global   # a primary Local of an earlier setup becomes a server like the others, with the same ID
sudo python3 app.py server doctor         # checks the Monitor connection with a signed request
```

What the Monitor uses to manage this server comes with ATS (`companion/`, see `ats_adapter.py`) and is updated with it. It needs
Flask for the Python that runs ATS; `join` and `server doctor` say so when it is missing.

Restart the ATS daemon after joining (`sudo systemctl restart ats`). The daemon starts the outbound connection
(`ats_agent.py`) when a Monitor is saved. The first start of a new ATS asks for the Monitor's address and a code by itself.

## The server's own subdomain

Joining gives the server `<its name>.<the main domain>`, for example `gaiaserver.example.com`: a route in its Cloudflare tunnel, and
the DNS record when a Cloudflare token is saved here. `--domain NAME` on `join` picks another one, `--no-address` none. Change it
later with `server address`, or in the menu under Server Configuration. The Monitor learns the new one by itself, within half a minute.

Only signed requests from the Monitor are answered on it. It is the second way to reach the server, for when its own connection to
the Monitor is down; without an address everything else works the same. A name that a service or anything else in the tunnel already
uses is refused, and a failure leaves the old address in place.

## Pushes

ATS receives no webhooks. The Monitor does, and hands each push to the server over the same connection. When it asks which pushes
were missed (`push.heads`), this server looks at the newest commit of its services' branches with `git ls-remote`. Automatic updates
can be turned off for each service, here or in the Monitor.

## What is checked

- Requests from the Monitor are signed with this server's key and go through `ats_cluster.authenticate` (120-second
  window, one-use nonce, constant-time HMAC) and `ats_remote.dispatch`, exactly as inbound requests do.
- Polls are signed with the same key, and carry the ID of the Monitor this server joined. A reply from a different
  Monitor is refused.
- A join with a code sends this server's key once, over verified HTTPS. A join without a code is signed with the key the
  Monitor already holds and sends no key.
- Plain `http://` Monitor addresses are refused (loopback only with `ATS_AGENT_ALLOW_HTTP=1`, for tests).

## A primary Local from an earlier setup

It keeps working after the update: its old Monitor manages the servers and `ats_old_receiver.py` receives the pushes, until it
moves. `docs/docker.md` in ats-monitor has the move. Its last step, `docker/move.py join`, makes this server join the new Monitor,
which takes over the pushes on the same port, and goes back by itself if anything fails.

By hand, `server convert-to-global` keeps the server's ID, makes a fresh key, clears the webhook hostname and leaves the old
registry (paired servers, mappings, mutes, alert settings) in place for the Monitor's `migrate` command. From then on nothing here
receives pushes. `server doctor` says when a server is still a primary Local. A new server cannot become one.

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
