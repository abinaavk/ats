# Private sites

Any site can ask its visitors to sign in first. The site's code stays as it is, and so do its port and its own logins, if it has any. In the Monitor, open the service and its **Sign-in** tab: add the people with a name and a password, and turn it on.
The code is `ats_gate.py`.

Someone who is not signed in sees a short sign-in page. Programs that ask for data get a JSON answer. Both are **401**, and nothing of the request reaches the site.

## How it works

`ats-gate.service` is a small program on each server that has a private site. The tunnel leads the address of a private site to it, and it leads on to the site for those who signed in. Sites that are not private do not pass through it.

- **Closed when in doubt.** Nothing leads around it, so if the program is not there, a private site cannot be opened, and systemd starts the program again within a second.
- Every route ATS writes is checked against the service's setting. So deploys, a new domain, port or tunnel, a move to another server and **Sync** all keep the sign-in in front. If a tunnel's file is edited or restored by hand, ATS corrects the route within seconds.
- Passwords are kept only as scrypt hashes, in ATS's own database and in a file that only the program can read. They are never shown again, and never in logs.
- A sign-in is a cookie of that one address, signed with a key of the service. It lasts 30 days, or 12 hours without "Stay signed in". A new password, or taking a person off the list, ends their sign-ins at once. `/.ats-gate/out` signs out on one device: it asks first, so a link on another site cannot sign anybody out.
- After ten wrong passwords from one address in ten minutes, that address waits, also when the tries were all sent at the same moment. A right password does not count.
- The site gets each request as it was, without the sign-in's own cookie. WebSockets, uploads and pages that stream work.
- The site's answers tell Cloudflare not to store them, because Cloudflare hands what it stored to anyone. A Cache Rule of your own that ignores what the site says can undo this. What Cloudflare stored while the site was open can stay reachable until it runs out or you clear the cache.

## Addresses that stay open

Other services (a webhook, a payment provider) and phone or desktop apps cannot fill in the sign-in page. List the part of the address they use, such as `/api/webhook`. It covers that address and everything under it, and nothing else. Anyone can reach it, so the
site must check a key, signature or password of its own there. A path written in a way that two programs could read differently (`..`, `%2f`, `//`) is never open.

GitHub's pushes to ATS do not pass through the site and need nothing.

## Checks

ATS's own health checks go to the site's port, so they work as before. So do error alerts, visits and the "Back soon" page, which a signed-in visitor sees while the site is down. The check from outside gets the sign-in page. It still shows that the address, the
tunnel and the server work, and the health checks say whether the site behind it does.

## What goes along

A move, a live copy and a test copy take the sign-in with them: the same people, and after a move they stay signed in. A server with an older ATS refuses a private site until ATS is updated there. A load-balanced site cannot be private.

## What it does not cover

- Programs on the same server, and other machines in your network if the site itself listens to them, can still reach the site's port. Python, Docker and Compose services listen to the server only.
- Another address in a tunnel that leads to the same port. The tab names any there is.
- It is one list of people for each site. There is no "forgot password": give the person a new one in the tab.

```sh
printf '{"name":"photos"}' | sudo python3 app.py --api private.get
printf '{"name":"photos","on":true,"people":[{"name":"Asha","password":"..."}],"open":["/api/webhook"]}' | sudo python3 app.py --api private.set
printf '{"name":"photos","on":false}' | sudo python3 app.py --api private.set
journalctl -u ats-gate
```

`tests/test_private.py` runs the program with real connections: who gets in, what stays open, requests made to confuse, WebSockets and streams, and ATS putting it in front of a site and taking it away again.
