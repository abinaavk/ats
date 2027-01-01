"""measure.py UNIT plain|steady : visitors every 5 ms from 8 threads and one 20-second download, while a route is added and the tunnel restarted."""
import http.client, subprocess, sys, threading, time
sys.path.insert(0, '/src')
import ats_steady  # noqa: E402
unit, how = sys.argv[1:3]; stop = False; bad, good, gaps = [], 0, []
subprocess.run(['cp', '/t/base.yml', '/t/config.yml']); other = {'cloudflared': 'cloudflared-ats-11111111'}.get(unit, 'cloudflared')
subprocess.run(['systemctl', 'stop', other]); subprocess.run(['systemctl', 'restart', unit]); time.sleep(7); print(unit, how, 'connections', ats_steady.connections(unit))
def ask(path='/', host='a.example.com', timeout=40):
    c = http.client.HTTPConnection('127.0.0.1', 8080, timeout=timeout); c.request('GET', path, headers={'Host': host}); r = c.getresponse(); return r.status, r.read()
def visit():
    global good
    while not stop:
        t = time.time()
        try: s, b = ask(); ok = s == 200 and b == b'ok'
        except Exception as e: s, ok = type(e).__name__, False
        if ok: good += 1
        else: bad.append((t, s))
        time.sleep(.005)
slow = []
def download():
    try: s, b = ask('/slow'); slow.append((s, len(b)))
    except Exception as e: slow.append(type(e).__name__)
ts = [threading.Thread(target=visit) for _ in range(8)]; [t.start() for t in ts]; d = threading.Thread(target=download); d.start(); time.sleep(1)
text = open('/t/config.yml').read().replace('ingress:\n', 'ingress:\n  - hostname: b.example.com\n    service: http://127.0.0.1:9101\n'); open('/t/config.yml', 'w').write(text)
plain = lambda: subprocess.run(['systemctl', 'restart', unit], check=True)
t = time.time(); (plain if how == 'plain' else lambda: ats_steady.restart(unit, plain, print))(); took = time.time() - t
time.sleep(6); d.join(); stop = True; [x.join() for x in ts]
print(f'  took {took:.1f} s, visits answered {good}, missed {len(bad)}', f'over {max(x[0] for x in bad) - min(x[0] for x in bad):.1f} s, {sorted(set(str(x[1]) for x in bad))}' if bad else '', '| download', slow, '| new site', ask(host='b.example.com')[0])
time.sleep(1); print('  units left:', subprocess.run("systemctl list-units --all 'cloudflared*' --no-legend --plain | awk '{print $1,$3}'", shell=True, capture_output=True, text=True).stdout.split('\n')[:-1])
