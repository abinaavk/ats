import subprocess, sys, time, threading, http.client
sys.path.insert(0, '/src')
import ats_steady  # noqa: E402
U='cloudflared-ats-11111111'; sh=lambda c: subprocess.run(c, shell=True, capture_output=True, text=True).stdout.strip()
sh('systemctl stop cloudflared; cp /t/base.yml /t/config.yml; echo "metrics: 127.0.0.1:20299" >> /t/config.yml; systemctl restart '+U); time.sleep(5)
bad=[]; n=0; stop=False
def visit():
    global n
    while not stop:
        try:
            c=http.client.HTTPConnection('127.0.0.1',8080,timeout=20); c.request('GET','/',headers={'Host':'a.example.com'}); r=c.getresponse(); ok=r.status==200; r.read()
        except Exception as e: ok=False
        n+=1; bad.append(1) if not ok else None; time.sleep(.005)
ts=[threading.Thread(target=visit) for _ in range(6)]; [t.start() for t in ts]
plain=lambda: subprocess.run(['systemctl','restart',U],check=True)
pid=sh(f'systemctl show -p MainPID --value {U}'); t=time.time(); ats_steady.restart(U,plain,print); print('a fixed metrics port: %.1f s, missed %d of %d'%(time.time()-t,len(bad),n))
open('/t/config.yml','a').write('ingress: 7\n'); pid=sh(f'systemctl show -p MainPID --value {U}')
t=time.time()
try: ats_steady.restart(U,plain,print); print('NOT refused')
except ats_steady.Refused as e: print('refused after %.1f s: %s'%(time.time()-t,e))
print('same process:', pid==sh(f'systemctl show -p MainPID --value {U}'),'missed',len(bad),'of',n)
# the normal unit cannot start: the second one keeps the sites up
sh('cp /t/base.yml /t/config.yml')
def failing():
    sh(f'systemctl stop {U}'); raise RuntimeError('did not become active')
try: ats_steady.restart(U,failing,print)
except RuntimeError as e: print('failed:',e)
time.sleep(2); print('meanwhile missed',len(bad),'of',n, sh("systemctl list-units 'cloudflared*' --no-legend --plain | awk '{print $1,$3}'").split('\n'))
ats_steady.restart(U,lambda: sh(f'systemctl start {U}'),print); time.sleep(3)
print('after the repair missed',len(bad),'of',n, 'drop-ins:', sh(f'ls /run/systemd/system/{U}.service.d 2>/dev/null')); sh('systemctl stop "cloudflared*-relief-*"'); stop=True
