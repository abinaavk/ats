# Versions

ATS and the Monitor have versions of their own, like v1.2.3. A version is a published release of its repository at GitHub. Servers and the
Monitor install only those: work that is merged but not in a version reaches nobody.

## Making one

1. Add a section at the top of `CHANGELOG.md`: `## v1.2.3`, then one `- ` line for each thing that changed, in words the person who runs the
   servers understands. These lines are what the Monitor shows. Merge it.
2. At GitHub, **Actions > release > Run workflow** on `main`. It runs all tests, packs the files and makes a **draft**. Nobody can install a draft.
3. On the **Releases** page, open the draft and press **Publish release**. That makes the tag, and from then on servers see the version.

Use the last number for fixes, the middle one for new things, and the first one when something has to be done by hand on a server. When a
change needs both sides, publish the Monitor first. A version never changes after it is out: fix it with the next one.

`tools/release.py` reads the version and the notes from `CHANGELOG.md`; `tests/test_release_tool.py` checks that it can.

## What a server does

| The server has | Update installs |
| --- | --- |
| ATS from a release (the installer's normal way) | the newest version, in a folder of its own beside the last ones |
| a git clone of the official repository on `main` (`--from-git`, or by hand) | the tag of the newest version. Before the first version is out it follows `main`, as it always did. One that is already ahead of the newest version stays where it is until a version has all of that |
| another branch, a fork, or `ATS_UPDATE_BRANCH` set | the newest commit of that branch, as before |

Each server looks once an hour which version is out, and says so in Settings > Servers. Nothing is installed by itself: someone presses **Update**.

After an update ATS is looked at again 25 seconds after its restart. When it is not running, or had to be started more than once, the version
before is put back, and the server's row says so. **Go back** does the same by hand. On a server the Monitor cannot reach:

```sh
sudo python3 app.py server version           # what runs, what is out, what was before
sudo python3 app.py server update
sudo python3 app.py server update --back
```

Going back changes the code of ATS only. Your services, databases and settings stay as they are.

## The Monitor in Docker

`sudo python3 docker/update.py` in its folder; see `docs/docker.md` in ats-monitor.
