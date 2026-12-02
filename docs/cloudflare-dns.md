# Cloudflare DNS records

ATS already adds a service's hostname to the tunnel's ingress rules. With a Cloudflare API token it also creates the matching
**DNS record** when a service is deployed and deletes it when the service is deleted, so the site resolves without a visit to the
Cloudflare dashboard. It is optional: with no token stored, nothing changes.

## Setup (once per ATS server)

1. Cloudflare dashboard > My Profile > API Tokens > **Create Token** > Custom token.
2. Permissions: **Zone > Zone > Read** and **Zone > DNS > Edit**. Zone resources: the zone(s) that hold your service domains.
3. Paste it in the Monitor: Settings > Cloudflare > DNS records. (CLI/API: `cloudflare.dns.set`.)

ATS checks the token can list your zones and read DNS before saving it. DNS **edit** access cannot be tested without changing a
record, so it is proven the first time a record is created; if it is missing you get a clear error then.

The token is stored in ATS's root-only `config.yml`, is never returned by any API, and never appears on a command line or in logs.
The tunnel's `config.yml` must contain `tunnel: <tunnel-id>` (the UUID form `cloudflared tunnel create` writes).

## What it does

| Event | DNS |
|---|---|
| Deploy a service | Creates a **proxied CNAME** `domain -> <tunnel-id>.cfargotunnel.com`. If it fails (see below) the deploy is rolled back, as a failed tunnel route is. |
| Delete a service | Deletes that CNAME. A DNS problem **never blocks the delete**: the service is deleted and you get a warning. |
| Change a service's domain | Creates the new record first; deletes the old one only after the whole change succeeded. A failed change leaves the old domain working. |
| Change a service's port | DNS is not touched. |
| Cloudflare sync | Also recreates missing records. One bad record is reported and the rest are still fixed. |

## Safety rules

- ATS only creates or deletes a CNAME that points at **its own tunnel**. An A/AAAA record, or a CNAME pointing anywhere else, at the
  same name is reported and **never overwritten or deleted**: remove or change it in Cloudflare yourself.
- A domain whose zone the token cannot see is left to you (no error, nothing created).
- An unproxied CNAME to our tunnel is switched to proxied, because an unproxied one does not reach the tunnel.
- Redirects from the API are never followed, so the token cannot be forwarded elsewhere.

`cloudflare.dns.check` (the Monitor's "Check DNS" button) reports each service as `ok`, `missing`, `unproxied`, `conflict`,
`unmanaged` or `error` without changing anything.
