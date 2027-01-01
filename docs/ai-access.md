# AI access

AI sessions on this server (Claude Code, Codex and others, running as the `ai_user` from `/etc/ats/config.yml`) can
create, change and run services with the `ats-ai` command. The owner decides what they may do in ATS Monitor →
Settings → AI access. It is **off** until the owner turns it on. On a server that joined a Monitor, the Monitor reads and changes
that server's own rules and shows its waiting requests.

| Kind | Operations | Default rule |
| --- | --- | --- |
| read | services.list, services.get, services.logs, background.list, preview.list, preview.plan, preview.logs, operations.get, ports.suggest, domains.check, webhook.get, … | Allow |
| create | services.deploy | Allow |
| edit | services.config.set, services.env.set, services.resources, webhook.set, cloudflare.dns.set | Allow |
| deploy | services.redeploy (a fresh clone; needs `repo_url`), services.build (build again, with other settings if given), deployments.rollback, background.save and background.delete (workers and scheduled tasks), preview.create, preview.update, preview.extend and preview.delete (test copies) | Allow |
| control | services.action (start, stop, restart, update = pull and restart), background.action, backups.create | Allow |
| delete | services.delete, services.logs.clear | Ask |
| secrets | environment values and webhook secrets in what the AI reads | Off |

- **Allow** runs at once. **Ask** shows the request in Monitor (a banner on every page, and Settings → AI access) and
  sends the alert channels a note; the command waits up to 15 minutes for Approve or Deny. **Off** refuses.
- **What AI never does** stands above these rules, and no approval gets past it. It starts with: opening, changing, restoring, linking or
  deleting a database, and seeing or changing passwords, tokens and environment variables. The owner edits the list under Settings → API and MCP, for all servers at once: putting
  new code on a service, making one and deleting one can be added.
- Never reachable: ATS updates, tunnel configuration, backup restores, AI session control, ATS settings.
- `services.env.set {"name", "set": {...}, "unset": [...]}` changes some variables without reading or resending the
  others, so it works while secret values stay hidden.
- Every request (allowed, approved, denied, refused, failed) is kept in the registry and listed in Monitor.

## What sessions are told

A session started from the Monitor is told at its start that it works through ATS, for which account and on which server, and what it never
does, so that it says so instead of trying (`ats_ai_note.py`):

| Tool | How |
| --- | --- |
| Claude Code | `--append-system-prompt`; a resumed conversation gets the new text from version 2.1.257 on, an older one keeps the first |
| Codex | `-c developer_instructions=…`, after your own `developer_instructions` if you have any |
| Antigravity (agy) | it has no option for this, but reads `AGENTS.md` in the folders of its workspace, so a folder of ATS's with one is added (`--add-dir`) |

Your own instruction files, settings and repositories are not changed. `ai_note: off` in `/etc/ats/config.yml` leaves the note out.
`ats-ai ai.whoami` tells any session the same, as it is now. ATS knows which account started a session from the process itself, so the log
and approvals name it whatever the session says; a session ATS did not start is shown as what it calls itself, marked as such.

**The note guides, it does not block.** What goes through `ats-ai`, the API or MCP is checked by ATS. But a session on the server also has a
shell as the AI sessions account, and with it can read what that account can read, such as a service's `.env` if its permissions allow that,
and a service whose code it may change can read its own database. To narrow that:

- Give `ai_user` an account that owns no services and is in no privileged group, and keep the services' folders closed to others
  (`chmod 750`). Claude Code and Codex then need to be signed in once as that user, with its own access to the repositories it works on.
  This is the only way that really keeps databases and passwords out of reach of a session on the server.
- Use the tools' own settings as a second fence: `permissions.deny` in Claude Code, a permission profile with `"deny"` paths in Codex, deny
  rules in Antigravity. They stop the tool, not every program it can start.
- Or do not run AI on the server at all, and connect it through the Monitor's MCP address: then ATS checks everything it does.

## How it works

The daemon listens on `/run/ats-ai/ats.sock` (folder `root:<ai_user group> 0750`, socket `0660`), checks the caller with
`SO_PEERCRED` (root or the ai_user only), applies the rules, and runs the same `app.py --api <operation>` that Monitor
runs, in its own systemd scope. It links `tools/ats-ai` to `/usr/local/bin/ats-ai`.

```
ats-ai ai.policy
ats-ai ai.whoami
ats-ai services.logs '{"name": "shop", "source": "error", "lines": 80}'
ats-ai services.deploy '{"name": "shop", "repo_url": "git@github.com:me/shop.git", "domain": "shop.example.com"}'
```

Exit status: 0 done, 1 failed, 2 refused or denied, 3 ATS not reachable.
