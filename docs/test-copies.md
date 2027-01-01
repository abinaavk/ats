# Test copies: try a change before it goes live

A test copy is a branch or a pull request of a service that runs at an address of its own, such as `shop-test-new-look-4bc6.example.com`. You
open it, try the change, and throw it away. The live site keeps running its own version the whole time.

In the Monitor it is the **Test copies** tab of a service. A service can have five at a time.

## What it gets

| | |
| --- | --- |
| Code | the newest commit of the branch or pull request, built with the settings of the live site |
| Data | a copy of the live data at that moment (files, SQLite and its managed PostgreSQL databases), or nothing if you start empty |
| Variables | those of the live site, except the ones below. You can leave some out and give others |
| Address | one level under your domain, through the tunnel of the live site, or this server's own if that one is shared with a second server |
| Time | 7 days unless you say otherwise, 30 at most. **Keep longer** gives it 7 more days from now |

It follows its branch: a new commit is there within a few minutes, also when the branch was rewritten. A version that does not build or start
leaves the earlier one running, and the tab says why. **Update now** does it at once. It does not wait
for the checks at GitHub, as a push to the live site does: a copy is there to look at work that is not finished.

## What it cannot reach

- **The live folders.** Its unit has no access to the code and data of the live site, whatever path its program is told to use.
- **The live database.** A variable that leads to a managed database of the live site leads to a copy of that database, or to an empty one. Any
  other database address or password is left out, because ATS cannot copy what it does not manage. Give the copy a test database in the form.
- **Paths and addresses of the live site** in variables are changed to those of the copy.

## What to know before you make one

- **Other keys are the live ones.** With the key of your mail or payment service, a test copy sends real mail and takes real payments. Untick
  those keys in the form or give test keys.
- **Anyone with the address can open it.** A copy of the live data is as private as the app's own sign-in makes it.
- **A pull request is somebody's code.** It runs on your server, with the variables you leave in. Only try one from a person you trust.
- A new address needs its DNS record, which can take a minute to work everywhere.

## What it does not do

It runs none of the workers and scheduled tasks of the **Jobs** tab, so they do nothing twice. It has no backups, raises no alerts, and does not count as a service in the
overview. Pushes reach it only by following its branch: it has no webhook.

- **Live copies and a shared address.** A test copy runs on the server it was made on and never takes over. The live site can have a live copy
  on another server all the same.
- **Moving the site.** A test copy does not move along. It stays on the old server until its time is up, or until the old site there is deleted.
- **Docker.** A container reaches a managed database through its web address, so set that address first (Databases page). A Docker Compose app is
  paused for some seconds while its data is copied, and all of its containers run in the copy, workers included.
- **Room.** Copying needs about three times the size of the data while it is made. ATS says so when there is not enough.

## The tunnel

A new address takes a restart of the tunnel that carries it, as with every new site ([tunnels](tunnels.md)). So when a copy is made and when it is
deleted, every site on that tunnel can miss a visit at that moment, the live one included. The live site itself is not restarted, and a new commit
in the copy does not restart the tunnel.

## Deleting

A copy is deleted with its code, data, databases, address and logs when its time is up, when you delete it, and when its service is deleted.
Nothing of the live site is touched.

For programs: `preview.plan` says what a copy would be like and changes nothing; `preview.create`, `preview.list`, `preview.update`,
`preview.extend`, `preview.logs` and `preview.delete` do the rest. They name the service, and the copy by its own name.
