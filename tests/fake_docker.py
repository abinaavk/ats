"""A docker program for tests: it knows `docker compose` as far as ATS uses it, and runs the website of a Compose file as a plain process.
What the containers of a real app would leave behind, files of another user, is made here too. FAKE_STATE/docker holds what it knows."""

TOOL = r'''#!%(python)s
import json, os, re, sys, time
state = os.path.join(os.environ['FAKE_STATE'], 'docker'); os.makedirs(state, exist_ok=True)
args = sys.argv[1:]
with open(os.path.join(state, 'calls.log'), 'a') as f: f.write(' '.join(args) + '\n')
flag = lambda name: os.path.join(state, name)
if args[:2] == ['image', 'inspect']:
    try: print(json.dumps(json.load(open(flag('images.json')))[args[2]]))
    except (OSError, KeyError): sys.exit('Error response from daemon: No such image: ' + args[2])
    sys.exit()
if args[0] != 'compose': print('27.0.1'); sys.exit()
if args[1:2] == ['version']: print('Docker Compose version v2.40.3'); sys.exit()
i, project, files = 1, None, []
while args[i].startswith('-'):
    if args[i] == '-p': project = args[i + 1]
    if args[i] == '-f': files.append(args[i + 1])
    i += 2
verb, rest = args[i], args[i + 1:]
if verb == 'config':
    import yaml
    env = {}
    for at, x in enumerate(args):
        if x == '--env-file':
            for line in open(args[at + 1]):
                if '=' in line and line[0] != '#': k, v = line.rstrip('\n').split('=', 1); env[k] = re.sub(r'\\(.)', r'\1', v.strip('"'))
    def fill(m):
        if m[1] in env: return env[m[1]].replace('$', '$$')
        sys.exit('error while interpolating services.web.environment: required variable ' + m[1] + ' is missing a value') if m[2] == ':?' else None
        return m[3] if m[2] else ''
    def walk(x): return {k: walk(v) for k, v in x.items()} if isinstance(x, dict) else [walk(v) for v in x] if isinstance(x, list) else re.sub(r'(?<!\$)\$\{(\w+)(:\?|:-)?([^}]*)\}', fill, x) if isinstance(x, str) else x
    model = walk(yaml.safe_load(open(files[0])))
    where = os.path.dirname(files[0])
    for part in model['services'].values():
        if 'build' in part: part['build'] = {'context': os.path.normpath(os.path.join(where, part['build']))}
        part['volumes'] = [x if isinstance(x, dict) else dict({'type': 'bind' if x[0] in './' else 'volume', 'source': x.split(':')[0], 'target': x.split(':')[1]}, **({'read_only': True} if x.endswith(':ro') else {})) for x in part.get('volumes') or []]
        part['ports'] = [x if isinstance(x, dict) else {'target': int(str(x).split(':')[-1]), 'published': str(x).split(':')[0]} for x in part.get('ports') or []]
        for m in part['volumes']:
            if m['type'] == 'bind': m['source'] = os.path.normpath(os.path.join(where, m['source']))
    print(json.dumps(model)); sys.exit()
ours = json.load(open(files[0])); up = flag('up_' + project)
if verb == 'build':
    if os.path.exists(flag('fail_build')) and open(flag('fail_build')).read() in open(ours['services'][ours['x-ats']['web']]['build']['context'] + '/server.py').read(): sys.exit('failed to solve: exit code: 7')
elif verb == 'ps':
    on = os.path.exists(up)
    paused = os.path.exists(flag('paused_' + project))
    if '--quiet' in rest: print('abc' if on and paused == ('paused' in rest) else '', end='')
    else: print('\n'.join(json.dumps({'Service': n, 'State': 'running' if on else 'exited', 'Status': 'Up 2 minutes', 'Health': ''}) for n in ours['services']))
elif verb in ('pause', 'unpause') and os.path.exists(flag('paused_' + project)) != (verb == 'pause'):
    import signal
    try: os.killpg(os.getpgid(int(open(os.path.join(os.environ['FAKE_STATE'], 'pid_' + project[4:])).read().split()[0])), signal.SIGSTOP if verb == 'pause' else signal.SIGCONT)
    except (OSError, ValueError, IndexError): pass
    if verb == 'pause': open(flag('paused_' + project), 'w').close()
    else: os.unlink(flag('paused_' + project))
elif verb in ('stop', 'down') and os.path.exists(up): os.unlink(up)
elif verb == 'up':
    web = ours['services'][ours['x-ats']['web']]
    for v in ours.get('volumes', {}).values():                  # the database makes its files as its own user, in a folder nobody else reads
        device = v['driver_opts']['device']
        if 'pg' in device and not os.path.exists(device + '/PG_VERSION'):
            open(device + '/PG_VERSION', 'w').write('16'); os.chmod(device + '/PG_VERSION', 0o600); os.chown(device + '/PG_VERSION', 70, 70); os.chown(device, 70, 70); os.chmod(device, 0o700)
    if 'build' not in web: open(up, 'w').close(); os.execvp('python3', ['python3', '-m', 'http.server', os.environ['ATS_PORT'], '--bind', '127.0.0.1', '--directory', '/var/empty' if os.path.isdir('/var/empty') else state])      # a ready image
    data = next(ours['volumes'][m['source']]['driver_opts']['device'] for m in web['volumes'] if m['target'] == '/data')
    open(up, 'w').close(); os.chdir(web['build']['context'])
    os.execvpe('python3', ['python3', 'server.py'], dict(os.environ, **{k: str(v).replace('$$', '$') for k, v in web['environment'].items()}, PORT=os.environ['ATS_PORT'], ATS_DATABASE_DIR=data))
'''
