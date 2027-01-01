# Docker's disk space

Every deployment of a Docker or Compose service makes new image layers. The old ones stay on the disk: as images without a name, and as build cache, which `docker images` does not show at all. On a
server that deploys often that becomes tens of gigabytes. ATS clears what its own services left. The code is `ats_docker.py`.

## What it clears

Around every build ATS compares what Docker holds before and after, and writes down what the build added (`docker.json` in ATS's folder). Only what stands there can ever be removed. Of that, these stay:

- what the **present and the previous version** of every service used, so that the next update and a rollback take the cache instead of starting over. A failed build does not count as a version;
- every image that a container was made from, running or stopped, and every image that somebody gave another name;
- whatever was needed within the last days, 7 at first.

An image that a Compose app fetches (`postgres:16`) counts as ATS's only when it was not on the server before.

Volumes, containers and networks are never touched, and neither is the data of a service. Images and build cache of everything else on the server (Immich, Paperclip, your own builds, the Monitor) stay.
The worst that can happen to build cache is that a build takes longer.

## When

- **Every night** around 4, for what was not needed for the days you chose.
- **Every hour while the disk is 85% full or more**, without waiting for the days.
- **When you press Clear** in the Monitor (Docker > Images), without waiting for the days.

Never while a service is being built. Turn the automatic part off, or choose 1 to 90 days, in the same place. Or on the server:

```
printf '{}' | sudo python3 app.py --api docker.space.get
printf '{}' | sudo python3 app.py --api docker.tidy
printf '{"on":true,"days":14}' | sudo python3 app.py --api docker.tidy.set
```

## What it does not know

- **Build cache from before this version**, and that of other programs, is shown as "Other build cache" and left alone. To clear all of it yourself, whoever made it: `sudo docker builder prune`.
  Nothing that runs is touched by that, but the next builds take longer.
- **When somebody else builds at the same moment**, Docker's history says so and ATS claims nothing of that build's cache. An older Docker that keeps no such history cannot say; then the cache of
  both may count as ATS's.
- Builds with a builder of your own (`docker buildx create`) keep their cache elsewhere. ATS does not see it.
