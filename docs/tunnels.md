# Cloudflare tunnels

A server can run any number of Cloudflare tunnels, from one or more Cloudflare accounts. Each service is served by one tunnel,
which you pick when you deploy it (the default tunnel unless you pick another) and can change later. Everything here is also in
the Monitor: Settings → This server → Tunnels, the deploy dialog's Address step and a service's Configuration tab.

## First run

When `sudo python3 app.py` starts on a server with no tunnel, it asks once:

1. **Create a tunnel now**: paste a Cloudflare API token (below) and a name. ATS creates the tunnel in Cloudflare, writes its
   files and starts it. It becomes the default tunnel.
2. **Use a tunnel config already on this server**: give its config file and systemd unit. ATS uses it as it is.
3. **Later**: from the Monitor (its Tunnels tab shows a "Set up a tunnel" card while the server has none) or option **T** here.

A server that already had a tunnel (the `cloudflare_config` and `cloudflared_service` in Settings) keeps it: it shows as the
tunnel named `default`, not created by ATS, and every existing service keeps using it. Nothing is written until you change
something in Tunnels.

## The API token

Create a custom token at https://dash.cloudflare.com/profile/api-tokens with:

| Permission | Why |
|---|---|
| Account → Cloudflare Tunnel → Edit | create, rename, check and delete tunnels |
| Zone → Zone → Read | find the zone that holds a service's domain |
| Zone → DNS → Edit | create and remove the service's DNS record |

Add one account per token (Tunnels → Add account). If a token can see several accounts, you choose one. The same account added
again replaces its token. If a token shows no account at all (it may not list accounts and has no domain), give the account ID too:
the 32 characters after `dash.cloudflare.com/` in your browser. Tokens are kept in ATS's root-only `config.yml` (mode 0600), never returned by any operation, logged or
put on a command line; only their last four characters are shown.

A tunnel's DNS records are made with its own account's token, in that account's zones, because Cloudflare only routes a tunnel
hostname from a zone in the tunnel's account. A domain from another account still deploys: you get a warning and add its record
yourself. A token that may only manage tunnels works the same way. A tunnel with no account uses the DNS token from Settings →
Cloudflare, as before; set its account (Tunnels → Set account) to use that account's token and see its status in Cloudflare.

## What a created tunnel is

A locally managed tunnel, created through the API with a fresh 32-byte secret (no `cloudflared tunnel login`, no `cert.pem`):

- `/etc/cloudflared/<tunnel id>.json`: its credentials (0600, root only)
- `/etc/cloudflared/ats-<first 8 of the id>.yml`: its config, starting with only the catch-all rule
- `/etc/systemd/system/cloudflared-ats-<first 8 of the id>.service`: `cloudflared --no-autoupdate --config … tunnel run`,
  `Restart=always`, enabled at boot

`cloudflared` must be installed: the Monitor's Tunnels page and the command line offer to do it (from Cloudflare's signed package
repository, https://pkg.cloudflare.com). The unit reports success only once the tunnel is connected to Cloudflare. If any step fails, everything made so far is removed again,
including the tunnel in Cloudflare.

## Operations

| Op | Does |
|---|---|
| `tunnels.list {status}` | every tunnel, its account, whether it runs, its routes and services (with `status: true` also Cloudflare's own status) |
| `tunnels.setup {token, account_id?, name}` | first run: add the account and create the default tunnel |
| `tunnels.create {name, account, default?}` | create one more tunnel |
| `tunnels.adopt {config, service, name?, account?}` | add a tunnel that already runs here, unchanged |
| `tunnels.rename {id, name}` | rename it here and, with an account, in Cloudflare |
| `tunnels.account {id, account}` | say which added account a tunnel belongs to (checked with Cloudflare first); `null` takes it off one ATS did not create |
| `tunnels.default {id}` | the tunnel new services use; existing services stay where they are |
| `tunnels.action {id, action, confirm_server_link?}` | start, stop or restart its unit |
| `tunnels.delete {id, confirm, confirm_server_link?}` | refused while a service uses it or while it is the default of several |
| `tunnels.impact {id}` | what goes offline while it is down: services, other routes, the server address, the Monitor |
| `tunnels.server {id}` | make it the server tunnel and move the server link onto it (see below); answers `undo` |
| `tunnels.routes.move {from, to, hostnames}` | move routes from one tunnel to another; answers `moved`, `kept`, `warnings`, `undo` |
| `tunnels.discover` | cloudflared units and config files on this server that are not in the list (also in `tunnels.list` as `found`) |
| `cloudflare.accounts.list/check/add/update/refresh/remove` | Cloudflare accounts and their tokens |
| `services.deploy {…, tunnel}` / `services.config.set {name, tunnel}` | choose or change a service's tunnel |
| `services.deploy {…, new_tunnel: {name, account}}` | make a tunnel for this service while deploying it (deleted again if the deploy fails); others can use it later |
| `cloudflare.status/sync/restart/config.*  {tunnel}` | the existing route panel and config editor, for one tunnel |

Moving a service to another tunnel adds its route to the new tunnel, points its DNS record there (only a record that pointed at
one of this server's own tunnels is changed), then removes the old route. The app is not restarted. If a step fails, both
configs and the record are put back. Only trouble with the old tunnel does not stop the move, because a broken tunnel is a reason to leave it; one that is
stopped is not started for it.

When ATS cannot change the DNS record (the domain is in another Cloudflare account, or no token is stored), the old tunnel keeps the
route, so the site stays up; the answer's `warnings` say where to point the record. Both tunnels follow a later port change.

Deleting a tunnel ATS created stops it, removes its unit, config and credentials and the DNS records that point at it, and deletes
it in Cloudflare. Deleting one ATS did not create only removes it from the list.

## Restarts

cloudflared reads its file only when it starts, so a new, changed or removed address takes a restart. ATS does it so that the sites on that
tunnel miss no visit (`ats_steady.py`):

1. A second cloudflared starts with the new file, as a unit named `<unit>-relief-…`, and connects to the same tunnel.
2. The normal unit restarts and connects again. The second one serves the visitors meanwhile.
3. The second one finishes the requests it has and ends.

That takes about 7 seconds, and up to half a minute longer while someone downloads something: a request that is being answered is finished, for
up to 30 seconds. A connection that stays open longer than that, like a live chat, a terminal or a very big download, is cut and has to
connect again. During these seconds cloudflared needs its memory twice (about 40 MB more).

A file cloudflared does not accept is found out by the second one, so the running tunnel is never touched. When the second one cannot start for
another reason, or the host does not run systemd, the tunnel is restarted the plain way, and its sites can miss visits for that moment.

Measured with the real cloudflared, eight visitors asking all the time and one slow download (`tests/rehearsal/steady`): the plain restart
turned away every visitor for 15 seconds, because cloudflared first waits for the download. This way, none of 4,638 was turned away and the
download was complete. Real Cloudflare was not part of that test.

## The server link

A joined server reaches its Monitor over a connection it opens itself; that needs no tunnel on the server. Two routes do depend on
a tunnel, and every new site, port or domain change restarts the tunnel that holds them. Another cloudflared serves them meanwhile, but
a connection that is open all the time, as a server's to its Monitor is, has to connect again:

- this server's own address (`ats_address.py`, port 9997), the Monitor's second way in;
- on the server that runs the Monitor, the Monitor's own hostname (port 9998). Every server's connection goes there, so a restart of
  that tunnel briefly cuts all of them off. (Servers try again at least every 15 seconds.)

The **server tunnel** (`server_tunnel` in config.yml; the default tunnel until one is chosen) is the tunnel for these routes. Choose a
tunnel of their own with `tunnels.server` and apps (which go to the default tunnel, or the one picked when deploying) never restart it.
`tunnels.list` marks what each tunnel carries in `server_link`, and stopping, restarting or deleting a tunnel that carries any of it
is refused unless `confirm_server_link: true` is sent.

## Moving routes without going dark

`tunnels.routes.move` (and `tunnels.server`) adds every route to the new tunnel first, points its DNS record at the new tunnel, checks
that Cloudflare answers for it through the new tunnel (up to 45 seconds; `ATS_TUNNEL_PROBE=off` skips the check), and only then removes
it from the old tunnel. A route whose record ATS cannot change, or that does not answer, stays on the old tunnel and is said in
`warnings`. Running the same move again after it was cut off finishes it. `undo` holds the arguments that move the routes back.

## Tunnels made outside ATS

`found` in `tunnels.list` lists cloudflared systemd units and config files (in /etc/cloudflared, ~/.cloudflared of root and users) that
are not in the list yet. Add one with `tunnels.adopt` to see its routes and start, stop or restart it here; ATS changes nothing else in
it, and deleting it only removes it from the list. A tunnel run with `--token` is managed in the Cloudflare dashboard: it is shown
with `remote: true`, and its token is never read or shown.
