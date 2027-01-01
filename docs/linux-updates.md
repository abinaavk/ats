# Linux updates

Each server's Linux gets updates of its own, apart from ATS and your sites. Some of them close security holes. ATS looks which ones wait, a few
times a day, and installs them when you say so: in the Monitor under **Settings > This server > Linux updates**.

It works on Debian, Ubuntu and Raspberry Pi OS. A server that updates its system as a whole, such as umbrelOS, says so in place of the list.

## What you see

- **Security updates**, and the others apart from them, each with the version it has and the one it gets.
- **What restarts while they install**, before you confirm: a package that runs as a service restarts it. An update of Docker stops every running
  container for a moment, also those of apps ATS does not manage, such as Immich.
- **What is left to do afterwards**: whether the server has to restart, and which sites still run with the old files. One button restarts those sites, one after the other.

The Overview shows a line while security updates wait. An alert comes when they have waited for three days (Settings > Servers > Alerts has the switch).

## What an install does

1. It fetches the package lists.
2. It tries the whole install without changing anything. If a package would have to be removed for it, nothing starts.
3. It installs: only the packages with a security update, or everything when you choose **Install all**. New packages come along only where an update needs them, as
   a new kernel does.

Deploys wait until it is done. It goes on when the connection to the Monitor is lost, and it is in the log with who asked.

## What it never does

- **Restart the server.** A new kernel is used from the next restart. Run `sudo reboot` in the Terminal when it suits you.
- **Remove a package**, or take away old kernels. When `/boot` is too full for a new one it says so and names the command.
- **Touch a package you hold** (`apt-mark hold`). It is listed as held.
- **Replace settings you changed.** Your file stays, and the package's own is put beside it with the ending `.dpkg-dist`.
- **Add a source of packages.** It uses the ones the server has.

## Good to know

- Ubuntu hands some updates out bit by bit. Those are listed as left out until it is this server's turn.
- Raspberry Pi OS on 32 bits does not say which updates are security updates, so all of them are in one list.
- A server with `unattended-upgrades` installs security updates by itself about once a day. The card says whether this one does. Both together are fine: they wait for each other.
- "An earlier installation was interrupted" means that somebody's install was cut off, for example by a power cut. `sudo dpkg --configure -a` finishes it.

```sh
printf '{}' | sudo python3 app.py --api linux.updates.get
printf '{}' | sudo python3 app.py --api linux.updates.check                      # fetches the lists first
printf '{"what":"security"}' | sudo python3 app.py --api linux.updates.install   # or "all"
printf '{}' | sudo python3 app.py --api linux.updates.restart                    # the sites that still use replaced files
```

`ats_patches.py`. `tests/test_linux_updates.py` runs the real apt and dpkg with packages made for it, in a folder of its own.
