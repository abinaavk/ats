# The app store

Known apps, installed from the Monitor with a name and an address: **Services > App store**. The code is `ats_store.py`, and each app has a folder in `store/`.

An installed app is an ordinary [Docker Compose service](compose.md). It has limits, logs, health checks and backups, can be [private](private-sites.md), and can move to another server or have a live copy. The server needs Docker with Compose.

## Installing

Besides the name and address, an app may ask for two things:

- **A folder** it may read, such as the one with your films. It can read that folder and nothing else of the server, and can change nothing in it. Folders of the system, of ATS and of somebody's whole home are refused. The folder is not in the backups.
- **Who can open it.** With many apps, whoever opens them first makes the administrator account. So for these the store suggests a sign-in in front, from the first moment. Phone and TV apps cannot pass it: turn it off in the service's Sign-in tab once your account is
  made. An app that can be given its first password gets one that ATS makes. You find it in the service's variables.

The address, the time zone and the like are filled in by ATS, and an app is told when its address changes.

## Updating

**Update** makes a backup and then gets the newest version of the app. If the app does not answer afterwards, the version before comes back. An app often changes its data when it is updated. So to go back later, restore the backup as well. Apps are not updated by
themselves.

## Adding an app

One folder: `store/<name>/app.json` says what it is, and `1.yaml` is its Compose file, as the makers of the app describe it. When that set-up has to change, add `2.yaml`. Never change a file that was released: installed apps follow the files one after the other, as
they would follow the commits of a repository.

| In `app.json` | |
| --- | --- |
| `name`, `kind`, `what`, `site` | what the store shows |
| `memory`, `cpu`, `download`, `arch` | its limits, its size in MB, and the processors it is made for |
| `first` | what its first visitor can do: `admin` (makes the administrator), `open` (anybody can make an account), `made` (ATS makes its password), `none` (it has no login) |
| `folders` | folders of the server it reads: the variable in the Compose file, the question, and where the app sees it |
| `env`, `secrets`, `login` | variables it starts with, passwords ATS makes, and which of them are its first login |
| `open` | addresses that stay open when it is private, for webhooks or apps with a key of their own |
| `then`, `apps` | what to do first, and what the sign-in means for its phone apps |

A Compose file may use `${ATS_APP_URL}`, `${ATS_APP_HOST}` and `${ATS_APP_TZ}`. Everything `docs/compose.md` refuses is refused here too.

```sh
printf '{}' | sudo python3 app.py --api store.list
printf '{"app":"navidrome","name":"music","domain":"music.example.com","folders":{"MUSIC":"/mnt/music"}}' | sudo python3 app.py --api store.install
printf '{"name":"music"}' | sudo python3 app.py --api store.update
```

`tests/test_store.py` checks every app's files and runs installing, updating and moving with a stand-in for Docker. `tests/store_real.py` starts the real apps in a real Docker, one after the other, and looks whether each answers, keeps its data and can be updated.
GitHub runs it when something in the store changes.
