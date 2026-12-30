# AI access

AI sessions on this server (Claude Code, Codex and others, running as the `ai_user` from `/etc/ats/config.yml`) can
create, change and run services with the `ats-ai` command. The owner decides what they may do in ATS Monitor →
Settings → AI access. It is **off** until the owner turns it on. On a server that joined a Monitor, the Monitor reads and changes
that server's own rules and shows its waiting requests.

| Kind | Operations | Default rule |
| --- | --- | --- |
| read | services.list, services.get, services.logs, operations.get, ports.suggest, domains.check, webhook.get, … | Allow |
| create | services.deploy | Allow |
| edit | services.config.set, services.env.set, services.resources, webhook.set, cloudflare.dns.set | Allow |
| deploy | services.redeploy (a fresh clone; needs `repo_url`), deployments.rollback | Allow |
| control | services.action (start, stop, restart, update = pull and restart), backups.create | Allow |
| delete | services.delete, services.logs.clear | Ask |
| secrets | environment values and webhook secrets in what the AI reads | Off |

- **Allow** runs at once. **Ask** shows the request in Monitor (a banner on every page, and Settings → AI access) and
  sends the alert channels a note; the command waits up to 15 minutes for Approve or Deny. **Off** refuses.
- Never reachable: ATS updates, tunnel configuration, backup restores, AI session control, ATS settings.
- `services.env.set {"name", "set": {...}, "unset": [...]}` changes some variables without reading or resending the
  others, so it works while secret values stay hidden.
- Every request (allowed, approved, denied, refused, failed) is kept in the registry and listed in Monitor.

## How it works

The daemon listens on `/run/ats-ai/ats.sock` (folder `root:<ai_user group> 0750`, socket `0660`), checks the caller with
`SO_PEERCRED` (root or the ai_user only), applies the rules, and runs the same `app.py --api <operation>` that Monitor
runs, in its own systemd scope. It links `tools/ats-ai` to `/usr/local/bin/ats-ai`.

```
ats-ai ai.policy
ats-ai services.logs '{"name": "shop", "source": "error", "lines": 80}'
ats-ai services.deploy '{"name": "shop", "repo_url": "git@github.com:me/shop.git", "domain": "shop.example.com"}'
```

Exit status: 0 done, 1 failed, 2 refused or denied, 3 ATS not reachable.
