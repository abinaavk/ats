# The ATS log

`oplog.sqlite3`, beside `ats.db`, holds everything ATS does on this server: what, on which service, who asked, how it ended and
how long it took. ATS Monitor shows it under Activity → Full log, with search, filters, export and clean-up. Only root can read
the file.

**Two kinds of entry.** An *operation* runs from start to end: a request from the Monitor, an AI session, an API key or a Git
push, a nightly backup. A *step* is something ATS recorded while it ran (every `audit_log()` call), and belongs to its operation.
`audit.trace` is still written as before.

**Who asked:** a person signed in to the Monitor, an API key or connected app, an AI session, a Git push, ATS's own schedule,
someone at this server's command line, or the system. The name comes from the Monitor over its signed connection. An AI session
cannot name someone else.

**What is left out:** values of environment variables, tokens, passwords, connection addresses, file contents, and what is typed
in a terminal. An argument ATS does not know to be harmless is listed by name only. Reads that a page repeats every few seconds
are not kept; reads by AI sessions and API keys are.

**How long:** 90 days and at most 100,000 entries. Change it in the Monitor, or here:

```sh
echo '{"keep_days": 180}' | sudo python3 app.py --api log.settings.set
echo '{"search": "shop deploy", "limit": 20}' | sudo python3 app.py --api log.list
echo '{"days": 30}' | sudo python3 app.py --api log.clear      # removes what is older than 30 days, and writes that down
```

## Adding a feature

- An operation that goes through `ats_api.run`, and any change recorded with `a.audit_log(...)`, is logged without doing anything.
- Work ATS starts by itself: `with ats_oplog.operation(a, 'thing.done', target, actor=ats_oplog.SCHEDULE):` around it.
- The thing acted on is `args['name']` (or `service`). If yours has another name, add the operation to `ats_oplog.TARGETS`.
- A new argument is listed by name only until you add it to `SAFE_ARGS`. Never add one that can hold a secret.
- An operation that only looks and is polled by a page goes in `READS`.
