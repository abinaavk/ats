# The "Back soon" page

While nothing answers on a site's port, because the site restarts, is being updated or has stopped, its visitors see a short page in place of Cloudflare's error. It tries again by itself and opens the same address as soon as the site is back.
Programs that ask for data get a short JSON answer. The code is `ats_soon.py`.

It is on by default. Settings > This server has a switch for each server and names the sites whose visitors see it right now.

## It never hides an outage

- The answer is always **503** with `Retry-After` and the header `X-ATS-Back-Soon`. Everything that checks from outside counts it as down, and search engines come back later instead of keeping it.
- ATS's own checks (after a deploy, in Health, for load balancing and live copies) connect from `127.0.0.78`, which the rule below leaves alone. They see exactly what is on the port.
- It is never stored: `Cache-Control: no-store`.

## How it works

`ats-soon.service` watches which ports have a listener, five times a second. For a site whose port has none, and where a real connection was refused, it puts one rule into the kernel's `nftables`: connections from this machine to that
port go to its own small page. cloudflared is such a connection. When the site listens again the rule leads nobody there any more, and ten seconds later it is gone: visitors who are just being given the page still get all of it. The page steps in after about a tenth of a second and steps aside just as fast.

Why it is built like this, and not as a proxy in front of every site:

- A site that is up is never touched. Ten seconds after the last one is back, there is no rule at all.
- Every entry ends by itself after 20 seconds unless it is renewed, and systemd removes the rules when the program ends. So a crash cannot keep visitors away from a site that works.
- The rules are in a table of their own (`ip ats_soon`). Firewalls, Docker and other tables stay as they are. If another program clears all rules, they come back within seconds.

For a container, Docker holds the port before the app in it listens. There the program looks whether Docker hangs up, which it does while nobody is behind the port.

The program runs under a user of its own whose only right is to change network rules, and it reads only a list of ports.

## What it does not cover

- The whole server, its internet or cloudflared is off: then nothing here can answer, and visitors see Cloudflare's page. [A live copy](live-copies.md) is the answer to that.
- A site that is up and answers with errors, or hangs: what it says goes to the visitor as before.
- A server without `nftables` (`nft`). The Monitor says so and offers to install it. Until then everything is as before.

```sh
printf '{}' | sudo python3 app.py --api soon.get
printf '{"on":false}' | sudo python3 app.py --api soon.set
sudo nft list table ip ats_soon            # only there while a site is down
```

`tests/test_soon.py` runs the program with the rules of the machine's own kernel: a site that goes and comes back three times, a killed program, and rules that somebody else cleared.
