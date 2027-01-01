# What changed

Each version has a section here, newest first. The newest one is the version the next release gets ([docs/releases.md](docs/releases.md)).
The Monitor shows these lines before you update a server.

## v1.0.0

The first numbered version. From here on a server installs versions like this one, and no longer whatever was merged last.

- Update installs the newest finished version, and the Monitor shows which one each server runs.
- Go back puts the version before back. A new version that does not stay up is taken back by itself.
- Adding, changing or removing a site no longer interrupts the other sites on its tunnel.
- A database can go back to any minute of the last days, in place or as a new database. Turn it on in Databases > Rewind.
- Old Docker images and build cache of ATS's own services are cleared every night. What an update or a rollback needs stays, and so does everything ATS did not make.
- The tables of a database can be looked at from the Monitor, without being able to change them.
- Docker Compose apps can have a live copy on a second server. It is about a minute behind; changing places on purpose loses nothing.
- The Linux updates that wait on a server can be seen and installed from the Monitor, security updates on their own. ATS never restarts the server or removes a package for them.
- The app store installs ready-made apps such as Jellyfin, Vaultwarden and Uptime Kuma from Services > App store. They are backed up and looked after like every other service.
- Any site can ask its visitors to sign in, without a change to its code. Turn it on in the Sign-in tab of a service.
- While a site restarts or is down, its visitors see a "Back soon" page in place of Cloudflare's error. Each server has a switch for it in Settings > This server.
