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
| `tunnels.action {id, action}` | start, stop or restart its unit |
| `tunnels.delete {id, confirm}` | refused while a service uses it or while it is the default of several |
| `cloudflare.accounts.list/check/add/update/refresh/remove` | Cloudflare accounts and their tokens |
| `services.deploy {…, tunnel}` / `services.config.set {name, tunnel}` | choose or change a service's tunnel |
| `cloudflare.status/sync/restart/config.*  {tunnel}` | the existing route panel and config editor, for one tunnel |

Moving a service to another tunnel adds its route to the new tunnel, points its DNS record there (only a record that pointed at
one of this server's own tunnels is changed), then removes the old route. The app is not restarted. If a step fails, both
configs and the record are put back. Only trouble with the old tunnel does not stop the move, because a broken tunnel is a reason to leave it; one that is
stopped is not started for it.

When ATS cannot change the DNS record (the domain is in another Cloudflare account, or no token is stored), the old tunnel keeps the
route, so the site stays up; the answer's `warnings` say where to point the record. Both tunnels follow a later port change.

Deleting a tunnel ATS created stops it, removes its unit, config and credentials and the DNS records that point at it, and deletes
it in Cloudflare. Deleting one ATS did not create only removes it from the list.
