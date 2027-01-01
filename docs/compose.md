# Docker Compose apps

A repository with a Compose file (`compose.yaml`, `docker-compose.yml`) can run as **one service** with the runtime `compose`: the website
together with its workers, its database, Redis and whatever else the file has. It gets a domain, updates on a push, limits, logs, jobs,
backups and a place in the service list like any other.

The server needs Docker with Compose. Where the plugin is missing, the Monitor offers **Install Docker Compose** (`system.install` with
`docker-compose`): the package that belongs to the Docker that is there.

## What ATS does with the file

Compose itself reads the file, with the service's environment variables. ATS takes the result and writes a file of its own from it,
`.ats.compose.json`. That one runs. The file in the repository is never changed. The differences:

| In the Compose file | With ATS |
| --- | --- |
| `ports` of the part that answers visitors | on `127.0.0.1` only, on the service's port. The tunnel reaches it there |
| `ports` of any other part, such as a database | not open at all. The other parts reach it by its name, as always |
| volumes | in the service's database folder, `database/<name>/volumes/`, where backups and moves find them |
| a folder of the repository that is not in git, such as `./uploads` | `database/<name>/folders/uploads` |
| a file or folder that is in git, such as `./nginx.conf` | used from the code, as written |
| data an image keeps without a volume in the file, such as Redis in `/data` | gets a volume, so that it is not lost |
| `mem_limit`, `cpus`, `deploy` | the service's own limits, for each container |
| `container_name`, `logging` | left out; the logs are in the Logs tab, each line with the name of its part |
| `profiles` | parts with a profile do not run |

What it changed for your app is listed in the Overview under **What ATS runs differently**.

## Which part answers visitors

ATS takes the one that publishes a port and is not a database: a part named `web`, `app`, `nginx` or the like first, then the one nobody else
waits for. When it cannot tell, the deploy says so. `compose_service` and `container_port` set it by hand, `compose_file` names a file
with another name. All three are in the deploy dialog and later under **Configuration, Build and start** (`services.build`).

## Variables

`${NAME}` in the file is filled from the service's environment variables. The deploy dialog shows the ones the file asks for. They are also in
a `.env` file next to the Compose file, for `env_file: .env`, unless the repository has a `.env` of its own. The part that answers visitors
always gets all of them.

## What is refused

A service must not reach out of its app into the server or other services, whoever can deploy it. So these are refused, with the reason: the
Docker socket and any other folder outside the repository, `privileged`, the host's network or processes, devices, extra rights
(`SYS_ADMIN` and the like), and volumes or networks that are `external`. A setting ATS does not know is refused by its name too.

## Updates

The new images are built and fetched while the app keeps running. If that fails, nothing was stopped. Then the containers restart with the new
version. If the app does not answer within about a minute and a half, the previous code and images go back.

A restart stops all containers and starts them again, so the app is away for some seconds, and for up to 10 more when a program in it does not
react to being stopped.

## Backups

A backup holds all volumes and data folders, with their owners. All containers are paused for the copy, so it is one moment for the whole app. A
database in it sees the same as after a power cut, which PostgreSQL, MySQL and Redis recover from by themselves. Requests wait meanwhile, for
a large app some seconds. If ATS is killed in that moment, it lets the app go on within a minute of its next start.

It needs free space of twice the size of the data. Restoring puts every file and its owner back.

## With the other features

| | |
| --- | --- |
| Moving to another server | works. The containers' files keep their owners. The other server needs Docker with Compose |
| Jobs | a worker or task runs in a container of its own, from the image of the part that answers visitors |
| Databases that ATS manages | can be linked. The app reaches them by their web address, as a Docker service does |
| Load balancing | refused: every copy would have a database of its own |
| Live copies and switching by itself | work, about a minute behind: the second server gets a whole copy of all volumes, as they were at one moment ([live-copies.md](live-copies.md#docker-compose-apps)). Changing places on purpose loses nothing |
| Rollback | the code and images of the earlier version, never the data |

Deleting the service removes its containers, networks and images, and its data when you choose to delete its files.
