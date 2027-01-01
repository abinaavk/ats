# App types: builds, static sites and ASGI

A service has one runtime, chosen when it is deployed:

| Runtime | For | How it runs |
| --- | --- | --- |
| `python` | Flask, Django, FastAPI, Starlette, Quart | gunicorn in a virtualenv |
| `node` | Express, Next.js, Nuxt, NestJS, SvelteKit | `npm start`, or a start command of its own |
| `static` | plain HTML; Vite, Astro, React, Docusaurus | ATS's own small web server on the finished files |
| `docker` | anything with a Dockerfile | a container |
| `compose` | an app of several containers with a Compose file | see [compose.md](compose.md) |

`runtime: auto` in a deploy lets ATS read it from the code. The deploy dialog of the Monitor always looks and fills in what it found.
Nothing in the repository is run for that.

## Settings

| Setting | Runtime | Meaning |
| --- | --- | --- |
| `build_command` | node, static, python | what builds the app, such as `npm run build` |
| `start_command` | node | what starts it, when that is not `npm start` |
| `static_dir` | static | the folder with the finished files, such as `dist`; `.` is the repository |
| `app_server` | python | `asgi` for FastAPI, Starlette and Quart |

All are empty for services from before they existed, and those run exactly as they did: their units do not change.

Commands run without a shell, as the service user, in the folder of the app. `&&`, `|` and `>` are refused; put the steps in a script or
in `package.json`. A build sees the service's environment variables. The values never appear in the log or the list of processes.

`services.build` changes these settings and builds in one go. In the Monitor it is **Configuration, Build and start**.

## A build never takes the site down

For `node` and `static` with a build command, a new version is built in a folder of its own beside the running one. This holds for
updates, pushes, rollbacks, redeploys, changed build settings and load-balanced copies.

1. Get the code and install the packages there.
2. Run the build there. If it fails, nothing has changed and the site runs on.
3. Swap `node_modules` and what the build made into the service's folder, restart, and check that it answers.
4. If it does not answer, the previous build and code go back and are started again.

Files the app keeps in its own folder (uploads, a database) stay where they are. What a build made is remembered in `.ats.build.json`,
so a move to another server or a redeploy builds it again instead of copying it.

A Python build command, such as `python manage.py collectstatic --noinput`, runs in place after the packages are installed.

The server needs room for a second `node_modules` during a build, and memory for the build itself: it is not held to the service's limit.

## Node.js versions

ATS uses the server's own Node.js when it fits what the app and its framework ask for (`engines` in `package.json` and the lock file).
When it does not, the deploy says so, and **Install Node.js for newer apps** (`system.install` with `nodejs-lts`) puts the current long-term
version from nodejs.org in `/usr/local/lib/ats/node`, checked against the published checksums. Only services that need it use it. The
server's own Node.js, and the services that use it, stay as they are.

npm installs the packages. pnpm or yarn is used when the repository has its lock file and the server has the program.

## Node apps

The app must listen on `PORT`. ATS also sets `HOST` and `HOSTNAME` to `127.0.0.1` for apps with a build or a start command, so that only the
tunnel reaches them. For Next.js the start command is `next start -H 127.0.0.1`.

## Static sites

Served by `ats_static.py`, as the service user:

- `/about` finds `about`, `about/index.html` or `about.html`.
- An unknown address gets the site's `404.html`. Without one, a site with a build gets `index.html`, for apps with routes in the browser;
  a plain site gets a 404.
- Files with a hash in their name may be kept by browsers for good; everything else is asked for again.
- Names that start with a dot, and links that lead out of the folder, are never served. When the folder is the repository itself, everything
  else in the repository can be read by visitors.

## ASGI

With `app_server: asgi`, ATS installs `uvicorn` and `uvicorn-worker` and starts gunicorn with that worker. New ones get 2 workers, or 1 when the
code uses WebSockets, because people connected to different workers do not see each other. An app's own `gunicorn.conf.py` with a
`worker_class` decides for itself.

## Limits

- The runtime cannot be changed in place. Delete the service and deploy it again.
- A site with these settings moves only to a server whose ATS knows them. The move says so before anything happens.
- The deploy wizard in the ATS menu knows `python` and `node` without a build. Use the Monitor for the rest.
