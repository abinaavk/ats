# Does a site miss a visit while its tunnel restarts?

By hand, in a disposable machine or container that systemd runs. The real cloudflared, with a stand-in for Cloudflare's side.

1. Get the source of cloudflared, put `edge.go` into `cmd/fakeedge/main.go` there (it uses cloudflared's own protocol code), and build both:
   `go build -o cloudflared ./cmd/cloudflared && go build -o fakeedge ./cmd/fakeedge`. Put the two programs into `/cf`.
2. Put this checkout into `/src`. Run `bash setup.sh`: it makes the units `edge`, `site`, `cloudflared-ats-11111111` and `cloudflared`.
3. `python3 measure.py cloudflared-ats-11111111 plain`, then the same with `steady`, and both with `cloudflared` (a unit made by hand, which is
   not told when cloudflared is connected). Visitors ask all the time while a route is added. It prints how many were turned away.
4. `python3 failures.py`: a fixed metrics port, a file cloudflared refuses, and a unit that does not come back.

The stand-in is stricter than Cloudflare: a visit that a connection drops is not tried on another one.
