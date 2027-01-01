# Background jobs: workers and scheduled tasks

A site can do more than answer visitors. ATS runs two kinds of jobs for a service:

| Kind | What it is | Example |
| --- | --- | --- |
| Worker | a program that always runs beside the site | `python worker.py`, `node queue.js`, `celery -A app worker` |
| Scheduled task | a command that runs at set times | `python manage.py clearsessions` every night at 3 |

In the Monitor they are in the **Jobs** tab of a service: add, edit, start, stop, run now, pause, see the last runs and open the log. A service
can have 20 jobs. A static site has none, because it has no program of its own.

A job runs in the folder of the service, as the same user, with the same environment variables, limits and protection as the site. The memory
and CPU limits hold for each job by itself. For a Docker service, a job is a container of its own from the same image, with the same folders and
variables and without a published port. A command is one command, without `&&` or `|`; put more in a script.

## Workers

A worker starts, stops and restarts with its site, so after an update it runs the new code. When it ends by itself, ATS starts it again after 5
seconds, for as long as it takes. A worker that is down for a minute raises an alert. One that was stopped by hand stays off until someone starts it.

## Scheduled tasks

A schedule is the five fields of cron (`30 6 * * 1-5`) in a time zone. The Monitor has a form for the common ones and shows the next times.

- **A time runs at most once.** ATS moves the next time on before it starts a task.
- **Two runs never overlap.** When a task still runs at its next time, that time is skipped and listed as skipped.
- **The server was off.** A time that is less than 15 minutes ago still runs when ATS is back. An older one is listed as missed, or runs once if
  the task has *run it when it is back*.
- **The site was stopped.** Its tasks are skipped. Stopping a site also ends a task that is running.
- **An update** waits up to 30 seconds for a running task. A longer one is not cut off: it ends with the code it began with.
- **A task that takes too long** is stopped after its limit, 60 minutes unless you say otherwise.
- **Changes of the clock:** a time that does not exist that night runs right after it, and one that is there twice runs once.

A run that fails, takes too long or is cut off by a restart of the server raises an alert, and the next good run ends it. The last 50 runs of a task
are kept.

## Several servers

Jobs run only where the site runs.

- **Moving a site:** its jobs move along, with their next times. They stop on the old server before they start on the new one.
- **A live copy:** its jobs are kept up to date there but switched off. They start when the servers change places. After an automatic takeover
  ATS cannot know what the lost server still ran, so a time that fell into the takeover is left out and listed as missed.
- **Load balancing:** jobs run on the main server only.

An ATS from before this feature does not know jobs. Moving or copying a site that has some to such a server is refused, with the advice to update it.

## Files and operations

A job of `shop` named `queue` is the systemd unit `shop.queue.service`. A worker's unit is bound to the site's. A task's unit has no timer: the ATS
daemon starts it, because only ATS knows whether this server is the one that serves the site. The output is in `logs/job-queue.log` in the service's
folder, and `services.logs` reads it as the source `job:queue`.

| Operation | Does | AI access |
| --- | --- | --- |
| `background.list` | the jobs of a service, their state, next times and last runs | read |
| `background.preview` | the next times of a schedule | read |
| `background.action` | `start`, `stop`, `restart` for workers; `run`, `cancel`, `pause`, `resume` for tasks | control |
| `background.save` | add or change a job | deploy |
| `background.delete` | delete a job with its log and history | deploy |

If you go back to an ATS from before this feature, workers keep running with their site and tasks no longer start.
