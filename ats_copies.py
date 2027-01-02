"""A live copy of a site on a second server: code, settings, files and managed databases. See docs/live-copies.md.

A *set* is one or more services and the managed databases they use, because services that share a database cannot be apart. Its
databases have a PostgreSQL of their own on both servers, since PostgreSQL copies a whole instance: the primary's streams every
change to the secondary's while it is written. Files, SQLite, settings and code follow every minute with the code that moves a site.

  - Safe mode: a write is confirmed to the site only when both servers have it. When the secondary goes away, the primary first
    writes down that it is out of step, and only then goes on alone.
  - Fast mode: the primary does not wait. The last moment can be missing on the secondary.

The two servers talk over a line of their own (ats_link.py), so they go on without the Monitor.

Only the primary runs the services. The secondary's are switched off like the old copy of a moved site (ats_move.asleep). Changing
places on purpose *is* a move (ats_move.take) whose data is already there, so it has the same promise: never two at once.

After a start of the machine a primary does not run anything of the set until it knows that the other server did not take over
meanwhile: from that server, or from the Monitor. Until then the units have no permit (a file in /run) and systemd does not start them.
An old primary that learns of a higher number (epoch) becomes the secondary, and its old data is set aside, not overwritten.

State: ATS_HOME/copies.json. The daemon looks after it (tick every 2 seconds, files every minute).
"""
import asyncio
import collections
import contextlib
import fcntl
import json
import os
import platform
import pwd
import re
import secrets
import shutil
import socket
import socketserver
import subprocess
import threading
import time

import ats_apps
import ats_background
import ats_balance
import ats_compose
import ats_databases
import ats_datamap
import ats_judge
import ats_link
import ats_manage_runtime as runtime
import ats_move
import ats_rewind
import ats_still
import ats_tunnels

pg = ats_databases.pg
OPS = {'copy.' + x for x in ('check', 'room.check', 'link', 'peer', 'reach.check', 'host', 'offer', 'create', 'switch', 'takeover', 'mode', 'stop', 'status', 'alone', 'aside.delete', 'auto')}
READS = {'copy.check', 'copy.room.check', 'copy.reach.check', 'copy.status'}
LINK_UNIT, LINK_USER, LINK_PORT = 'ats-link', 'ats-link', 7843
FIRST_PORT = 5480                 # PostgreSQL of the sets; the ordinary one is at 5433 or after
ROUND = 60                        # seconds between two looks at files and settings
REST = 100                        # a copy that held an app up is followed by this many times as long without one
GONE = 4                          # seconds without the secondary's stream before a safe primary goes on alone; PostgreSQL itself needs up to 8 to see a dead line
SETTLE = 3                        # seconds for every PostgreSQL process to take a new setting over
NEAR = 16 * 1024 ** 2             # bytes of changes still to come at which the primary starts to wait for the secondary
STUCK = 90                        # seconds a secondary may fail to stream over a working line before its database is copied anew
HOLD, SPARE = 240, 40             # like ats_move's, for changing places: there is little left to copy
PROMISE = 15                      # seconds the secondary promises not to take over, each time the primary asks
MARGIN = 1                        # seconds a primary stops before a promise or lease runs out
FILES_FRESH = 300                 # a set without a PostgreSQL is in step while its files were copied within this time
STAY = '4GB'                      # changes kept for a secondary that is away; after that it gets a new copy
Failed = ats_move.MoveError
LOCAL = threading.local()


# ── state ─────────────────────────────────────────────────────────────────
def _path(a):
    return os.path.join(a.ATS_HOME, 'copies.json')


def read(a):
    try:
        with open(_path(a)) as stream:
            value = json.load(stream)
        return value if isinstance(value, dict) else {}
    except FileNotFoundError:
        return {}


@contextlib.contextmanager
def edit(a):
    with open(_path(a) + '.lock', 'a') as lock:
        os.chmod(lock.name, 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = read(a)
        before = json.dumps(state, sort_keys=True)
        yield state
        if json.dumps(state, sort_keys=True) != before:
            ats_tunnels._atomic(_path(a), json.dumps(state, indent=1), 0o600)


def _set(a, ident, **values):
    with edit(a) as state:
        if ident not in state:
            raise Failed('This set of copies is not known on this server any more', 'notfound')
        rec = state[ident]
        if values.get('in_step', rec.get('in_step')) != rec.get('in_step'):
            rec['says'] = rec.get('says', 0) + 1              # what the judge has to hear (_lease)
        rec.update(values)
        if values.get('told') == 'known':                     # a new primary: the judge takes a copy as out of step until it hears otherwise
            rec['told'] = rec.get('says', 0)
        return dict(rec)


def _get(a, ident, role=None):
    rec = read(a).get(ident) if isinstance(ident, str) else None
    if rec is None:
        raise Failed('This set of copies is not known on this server', 'notfound')
    if role and rec['role'] != role:
        raise Failed(f"This server is the {rec['role']} of {rec['names'][0]}")
    return rec


@contextlib.contextmanager
def turn(a, ident, wait=0):
    """One thing at a time with a set: a round of files, changing places, a new copy."""
    folder = os.path.join(a.ATS_HOME, 'moves')
    os.makedirs(folder, mode=0o700, exist_ok=True)
    with open(os.path.join(folder, f'{ident}.lock'), 'a') as lock:
        end = time.monotonic() + wait
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= end:
                    raise Failed('Something else is being done with these copies right now', 'busy') from None
                with open(lock.name + '.want', 'w'):          # a round that waits for the other server ends at once (rounds)
                    pass
                time.sleep(.2)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(lock.name + '.want')
        yield


def _wanted(a, ident):
    """Somebody waits for the set's turn right now."""
    try:
        return time.time() - os.stat(os.path.join(a.ATS_HOME, 'moves', f'{ident}.lock.want')).st_mtime < 3
    except OSError:
        return False


def of(a, name, kind='names'):
    """The set a service (or, with kind 'databases', a database) belongs to, or None."""
    for rec in read(a).values():
        if name in (rec['names'] if kind == 'names' else [d['name'] for d in rec['databases']]):
            return rec
    return None


def engine_of(a, database_id):
    """The PostgreSQL that holds this database when it is a set's own, for ats_databases.on(); None for the ordinary one."""
    for rec in read(a).values():
        if rec.get('engine') and any(d['id'] == database_id for d in rec['databases']):
            return rec['engine']
    return None


def engines(a):
    return [rec['engine'] for rec in read(a).values() if rec.get('engine')]


def placed(a, rec):
    """ats_databases.on() for a move that is about a set (ats_move.py)."""
    found = read(a).get(rec.get('copy') or rec['id']) or {}
    return ats_databases.on(found.get('engine'))


def asleep(a, name, kind='names'):
    """The set that keeps a service or database switched off here: this server is not its primary."""
    rec = of(a, name, kind)
    return rec if rec and rec['role'] != 'primary' else None


def why(rec, name):
    return (f"This server keeps the live copy of {name}; the site itself runs on {rec['peer']['name']}. Work on it there, or change places in the Monitor "
            '(Settings > Load balancing).')


KEPT = {'services.delete': 'It cannot be deleted', 'databases.delete': 'It cannot be deleted', 'databases.rename': 'It cannot be renamed', 'databases.link': 'Its links cannot be changed',
        'databases.unlink': 'Its links cannot be changed', 'balance.stop': 'Its shared tunnel is needed', 'balance.leave': 'Its shared tunnel is needed', 'move.offer': 'It cannot be moved'}


def guard(a, op, args):
    """Refuse what would leave the copy on the other server without its other half."""
    for kind, name in (('databases', args.get('name')), ('names', args.get('service'))) if op.startswith('databases.') else (('names', args.get('name')),):
        rec = of(a, name, kind) if isinstance(name, str) and op in KEPT else None
        if rec and rec.get('peer'):
            raise a.ServiceOpError(f"{name} has a live copy on {rec['peer']['name']}. {KEPT[op]} while it does: stop the live copy first (Monitor: Settings > Load balancing).", 'conflict')


def permit(ident):
    return os.path.join(os.environ.get('ATS_COPIES_RUN') or '/run/ats-copies', ident)


def allowed(rec):
    return os.path.exists(permit(rec['id']))


def _permit(rec, given):
    _permit_file(permit(rec['id']), given)


def may_start(a, name):
    """Called before anything starts a service of a set."""
    rec = of(a, name)
    if rec and rec['role'] == 'primary' and not allowed(rec):
        raise a.ServiceOpError(f"{name} waits until this server knows that {(rec.get('peer') or {}).get('name')} did not take over while it was away. Neither that server nor the Monitor "
                               'can be reached yet.', 'busy')


# ── the line to the other server ────────────────────────────────────────────
def link_dir():
    return os.environ.get('ATS_LINK_DIR') or '/var/lib/ats-link'


def link_run():
    return os.environ.get('ATS_LINK_RUN') or '/run/ats-link'


def link_lib():
    return os.environ.get('ATS_LINK_LIB') or '/usr/local/lib/ats-link'


def _link_unit():
    return f"""[Unit]
Description=Encrypted line to the servers that hold copies of sites managed by ATS
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User={LINK_USER}
RuntimeDirectory=ats-link
RuntimeDirectoryMode=0755
RuntimeDirectoryPreserve=yes
ExecStart=/usr/bin/python3 -sEB {link_lib()}/ats_link.py {link_dir()} {link_run()}
Restart=always
RestartSec=2
MemoryMax=512M
TasksMax=512
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ReadWritePaths={link_run()}
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
RestrictNamespaces=true
RestrictSUIDSGID=true
CapabilityBoundingSet=

[Install]
WantedBy=multi-user.target
"""


def private_addresses():
    """This machine's addresses that only machines near it (or in the same private network, like Tailscale) can reach."""
    import ipaddress
    out, shared_space = [], ipaddress.ip_network('100.64.0.0/10')
    try:
        listed = json.loads(subprocess.run(['ip', '-j', '-4', 'addr', 'show', 'up'], capture_output=True, text=True, timeout=10).stdout or '[]')
    except (OSError, ValueError, subprocess.SubprocessError):
        return []
    for card in listed:
        if re.match(r'lo|docker|br-|veth|virbr|cni|flannel', card.get('ifname', '')):
            continue
        for x in card.get('addr_info', []):
            value = ipaddress.ip_address(x['local'])
            if (value.is_private or value in shared_space) and not value.is_loopback and not value.is_link_local:
                out.append(str(value))
    return out[:8]


def readdress(a):
    """Now and then: a home network gives this machine another address, and the line listens there. The Monitor tells the other server."""
    path, now = os.path.join(link_dir(), 'link.json'), private_addresses()
    if now and os.path.exists(path):
        with open(path) as stream:
            listen = json.load(stream).get('listen')
        if listen != ['127.0.0.1'] + now:
            _link_file(a, lambda c: c.update(listen=['127.0.0.1'] + now))


def _addresses():
    with contextlib.suppress(OSError, ValueError, KeyError), open(os.path.join(link_dir(), 'link.json')) as stream:
        conf = json.load(stream)
        return [f"{x}:{conf['port']}" for x in conf['listen'] if x != '127.0.0.1']
    return []


def _link_file(a, change):
    """Rewrite link.json; the running service reads it again within a second."""
    path = os.path.join(link_dir(), 'link.json')
    with open(os.path.join(link_dir(), 'lock'), 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            with open(path) as stream:
                conf = json.load(stream)
        except FileNotFoundError:
            conf = {'port': LINK_PORT, 'listen': [], 'peers': {}, 'pg': {}, 'out': {}}
        before = json.dumps(conf, sort_keys=True)
        change(conf)
        if json.dumps(conf, sort_keys=True) != before:
            _for_link(path, json.dumps(conf, indent=1))
        return conf


def _for_link(path, text):
    """A file that only root changes and the link's user reads."""
    runtime.atomic(path + '.new', text)
    shutil.chown(path + '.new', group=pwd.getpwnam(LINK_USER).pw_gid)
    os.chmod(path + '.new', 0o640)
    os.replace(path + '.new', path)


def install_link(a):
    """The service, its key and its program, all as this ATS version has them. Returns link.json."""
    try:
        pwd.getpwnam(LINK_USER)
    except KeyError:
        a.run_root(['useradd', '--system', '--user-group', '--no-create-home', '--home-dir', '/nonexistent', '--shell', '/usr/sbin/nologin', LINK_USER])
    for folder in (link_dir(), link_lib()):
        os.makedirs(folder, mode=0o755, exist_ok=True)
    if not os.path.exists(os.path.join(link_dir(), 'cert.pem')):
        import tempfile
        with tempfile.TemporaryDirectory() as scratch:
            made = subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '36500', '-subj', '/CN=ats-link',
                                   '-keyout', scratch + '/key.pem', '-out', scratch + '/cert.pem'], capture_output=True, text=True, timeout=60)
            if made.returncode:
                raise Failed('The key for the line between the servers could not be made: ' + made.stderr.strip()[-200:], 'failed')
            for leaf in ('key.pem', 'cert.pem'):
                with open(os.path.join(scratch, leaf)) as stream:
                    _for_link(os.path.join(link_dir(), leaf), stream.read())
    addresses = private_addresses()
    conf = _link_file(a, lambda c: c.update(listen=['127.0.0.1'] + [x for x in addresses if x != '127.0.0.1']))
    with open(ats_link.__file__) as stream:
        text = stream.read()
    target, same = os.path.join(link_lib(), 'ats_link.py'), False
    with contextlib.suppress(OSError), open(target) as stream:
        same = stream.read() == text
    if not same:
        runtime.atomic(target, text, 0o644)
    changed = ats_databases._write_unit(a, LINK_UNIT, _link_unit()) or not same
    a.run_root(['systemctl', 'enable', LINK_UNIT])
    if changed or not a.check_systemd_active(LINK_UNIT):
        a.run_root(['systemctl', 'restart', LINK_UNIT])
    return conf


def link(a, args):
    """What the other server has to know to reach this one: nothing in it is secret."""
    conf = install_link(a)
    with open(os.path.join(link_dir(), 'cert.pem')) as stream:
        cert = stream.read()
    return {'cert': cert, 'addresses': [f"{x}:{conf['port']}" for x in private_addresses()], 'host': (a._ats_load_config_file().get('link') or {}).get('host')}


def peer(a, args):
    """The other server's certificate and addresses, brought by the Monitor, which both servers trust already."""
    who = ats_move._peer(args.get('peer'))
    cert, addresses, host = args.get('cert'), args.get('addresses') or [], args.get('host')
    if not isinstance(cert, str) or len(cert) > 4000 or cert.count('BEGIN CERTIFICATE') != 1:
        raise ValueError('Invalid certificate')
    try:
        ats_link.fingerprint(cert)
    except ValueError:
        raise ValueError('Invalid certificate') from None
    if not isinstance(addresses, list) or len(addresses) > 8 or not all(isinstance(x, str) and re.fullmatch(r'\d{1,3}(\.\d{1,3}){3}:\d{2,5}', x) for x in addresses):
        raise ValueError('Invalid addresses')
    host = a._check_domain_format(host) if host else None
    install_link(a)
    _link_file(a, lambda c: c['peers'].update({who['id']: {'name': who['name'], 'cert': cert, 'addresses': addresses, 'host': host}}))
    a.audit_log('COPY_PEER', 'SYSTEM', {'peer': who['name'], 'addresses': len(addresses), 'host': host})
    return {'peer': who['id']}


def link_host(a, args):
    """An address for this server's end of the line, through a Cloudflare tunnel of its own, for when the two cannot reach each
    other directly. Whoever finds it gets no further than a handshake that asks for the other server's certificate."""
    conf = install_link(a)
    host = 'link-%s.%s' % (_node()['id'][:8], a.MAIN_DOMAIN)
    cfg = a._ats_load_config_file()
    known = cfg.get('link') or {}
    if known.get('host') == host and any(t['id'] == known.get('tunnel') for t in ats_tunnels.tunnels(a, cfg)):
        return {'host': host}
    account = ats_balance._account_for(a, cfg, host)
    if account is None:
        raise Failed(f'No Cloudflare account added on this server can manage {host}. Add the one that holds the domain in Settings > This server > Tunnels.')
    made = ats_tunnels.run(a, 'tunnels.create', {'name': 'ats-link-' + _node()['id'][:8], 'account': account['id']})
    try:
        with runtime.global_lock(a):
            ats_tunnels.manager(a, made['id']).add_route(host, f"tcp://localhost:{conf['port']}")
    except BaseException:
        with contextlib.suppress(Exception):
            ats_tunnels.run(a, 'tunnels.delete', {'id': made['id'], 'confirm': made['name']})
        raise
    cfg = a._ats_load_config_file()
    cfg['link'] = {'host': host, 'tunnel': made['id']}
    a._ats_save_config_file(cfg)
    a.audit_log('COPY_LINK_HOST', 'SYSTEM', {'host': host})
    return {'host': host}


def _node():
    import ats_cluster
    node = ats_cluster.Store().node()
    if not node:
        raise Failed('This server has not joined a Monitor')
    return node


class Line:
    """Questions to the other server over the link: one JSON line there, one back. Kept open between questions, one per thread."""
    def __init__(self, peer_id):
        self.path = os.path.join(link_run(), f'peer-{peer_id[:8]}.sock')

    def __call__(self, ident, what, args, timeout):
        import ats_agent
        body = json.dumps({'id': ident, 'what': what, 'args': args}).encode() + b'\n'
        lines = LOCAL.__dict__.setdefault('lines', {})
        for again in (True, False):
            kept = lines.pop(self.path, None)
            round_ = getattr(LOCAL, 'round', None) or {}
            if round_.get('stop'):
                raise Failed('This round makes room for something more urgent', 'busy')
            sock, answers = kept or self.open(timeout)
            round_['sock'] = sock
            try:
                sock.settimeout(timeout)
                sock.sendall(body)
                raw = answers.readline()
                if not raw.endswith(b'\n'):
                    raise OSError('the line was cut')
                break
            except OSError as error:
                answers.close()
                sock.close()
                if not (kept and again):                      # one that lay idle may have been cut long ago: once more on a new one
                    raise ats_agent.AgentError(f'no answer over the line to the other server ({error})') from None
        lines[self.path] = sock, answers
        answer = json.loads(raw)
        if not answer.get('ok'):
            raise Failed(str(answer.get('error'))[:900], answer.get('code') or 'failed')
        return answer.get('data')

    def open(self, timeout):
        import ats_agent
        sock = socket.socket(socket.AF_UNIX)
        sock.settimeout(timeout)
        try:
            sock.connect(self.path)
        except OSError:
            sock.close()
            raise ats_agent.AgentError('the line between the servers is not running here') from None
        return sock, sock.makefile('rb')


def way(peer_id):
    """How the other server was last reached: {way, ok, error, at}."""
    with contextlib.suppress(OSError, ValueError), open(os.path.join(link_run(), 'state.json')) as stream:
        return json.load(stream).get(peer_id) or {}
    return {}


def reach(a, args):
    """Can this server talk to the other one?"""
    ident = args.get('peer')
    if not isinstance(ident, str) or not ats_move.SERVER_RE.fullmatch(ident):
        raise ValueError('Name the other server')
    began = time.monotonic()
    for attempt in range(4):
        try:
            Line(ident)('', 'hello', {}, 25)
            return {'ok': True, 'way': way(ident).get('way'), 'ms': round((time.monotonic() - began) * 1000)}
        except Exception as error:
            text = way(ident).get('error') or str(error)
            time.sleep(1)                                     # a link.json written a moment ago is read within a second
            began = time.monotonic()
    return {'ok': False, 'error': text[:300]}


class Answers(socketserver.ThreadingUnixStreamServer):
    """In the daemon: questions the link passes on from the other server. The link says which server it is, by its certificate."""
    daemon_threads, allow_reuse_address = True, True

    def __init__(self, a, path):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)
        self.a = a
        super().__init__(path, Question)
        shutil.chown(path, group=pwd.getpwnam(LINK_USER).pw_gid)
        os.chmod(path, 0o660)

    def handle_error(self, request, address):
        self.a.logger.debug('A question over the link ended early')


class Question(socketserver.StreamRequestHandler):
    def handle(self):
        a, ident = self.server.a, json.loads(self.rfile.readline(4096))['peer']
        while True:
            raw = self.rfile.readline(4 * 1024 ** 2)
            if not raw.endswith(b'\n'):
                return
            try:
                asked = json.loads(raw)
                answer = {'ok': True, 'data': answer_to(a, ident, asked['id'], asked['what'], asked['args'])}
            except (Failed, ats_databases.DatabaseError, a.ServiceOpError) as error:
                answer = {'ok': False, 'error': a.redact_repo_url(str(error))[:900], 'code': error.code}
            except (ValueError, KeyError, TypeError) as error:
                answer = {'ok': False, 'error': str(error)[:300], 'code': 'invalid'}
            except Exception as error:
                a.logger.exception('A question over the link failed')
                answer = {'ok': False, 'error': f'It failed on the other server ({type(error).__name__})', 'code': 'failed'}
            self.wfile.write(json.dumps(answer).encode() + b'\n')
            self.wfile.flush()


def answer_to(a, peer_id, ident, what, args):
    if what == 'hello':
        return {}
    if what == 'beat':
        return heard(a, peer_id, ident, args)
    if what == 'change':
        return _let_change(a, peer_id, ident, args)
    if what == 'joined':
        return _joined(a, peer_id, ident)
    args = dict(args, id=ident, what=what, **{'from': peer_id})
    if what == 'still':
        rec = ats_move._get(a, ident, 'from')
        if rec['peer']['id'] != peer_id or not rec.get('copy') or args.get('name') not in rec['names'] or not ats_still.is_compose(a, args['name']):
            raise Failed('That server has no part in this set', 'notfound')
        return ats_still.answer(a, rec, args['name'], args.get('turn'))
    if what == 'work':
        if args.get('do') not in ats_move.WORK:
            raise ValueError('Unknown work')
        threading.Thread(target=_quietly, args=(a, ats_move.work, args), daemon=True).start()
        return {}
    return ats_move.ask(a, args)


def _quietly(a, work, args):
    try:
        work(a, args)
    except Exception as error:                                # noted in the move already, where the other server reads it
        a.logger.warning('Copies: %s: %s', args.get('do'), a.redact_repo_url(str(error))[:300])


def source(a, ident):
    """What ats_move.ask() may answer about for a set of which this server is the primary."""
    rec = read(a).get(ident)
    if rec and rec['role'] == 'primary' and rec.get('peer') and rec['state'] == 'on':
        return {'id': ident, 'side': 'from', 'names': rec['names'], 'databases': [d['name'] for d in rec['databases']], 'peer': rec['peer'], 'state': 'copied', 'work': {}, 'made_tunnel': [], 'copy': ident}
    return None


# ── PostgreSQL of a set ─────────────────────────────────────────────────────
def _new_engine(a, ident):
    import ats_api
    main = ats_databases._ready(a)
    short = ident[:8]
    port = ats_databases._free_port(a, max([FIRST_PORT] + [e['port'] + 1 for e in engines(a)]))
    folder = os.path.join(runtime.safe_path(ats_api.settings(a)['storage_root']), 'ats-postgres', f"{short}-{main['version']}")
    return {'port': port, 'data': folder, 'bin': main['bin'], 'version': main['version'], 'unit': f'ats-postgres-{short}', 'permit': permit(ident) + '.db',
            'socket': f'{ats_databases.main_socket_dir()}-{short}'}


def _app(server_id):
    return 'ats_' + server_id[:8]


def _copy_conf(a, rec):
    """ats-copy.conf: who waits for whom. Read again without a restart, except when the two change places."""
    lines = ['# Written by ATS. This instance belongs to a set of copies (docs/live-copies.md).', 'wal_sender_timeout = 8s', 'wal_receiver_timeout = 8s', 'wal_receiver_status_interval = 1s',
             'wal_retrieve_retry_interval = 2s', f'max_slot_wal_keep_size = {STAY}', "cluster_name = 'ats copies'", 'synchronous_commit = on', "recovery_target_timeline = 'latest'"]
    other = rec.get('peer')
    lines.append("synchronous_standby_names = '%s'" % (f'"{_app(other["id"])}"' if other and rec['role'] == 'primary' and rec.get('sync') else ''))
    if other:
        lines += [f"primary_conninfo = 'host={link_run()}/{rec['id']} port=5432 user=ats_copy password={rec['password']} application_name={_app(_node()['id'])} sslmode=disable connect_timeout=15'",
                  f"primary_slot_name = '{_app(_node()['id'])}'"]
    return '\n'.join(lines) + '\n'


def _configure(a, rec):
    """Write what this server's role says. A running instance reads it at once."""
    ats_databases.write_config(rec['engine'], {'ats-copy.conf': _copy_conf(a, rec)})
    if a.check_systemd_active(rec['engine']['unit']):
        with ats_databases.on(rec['engine']), ats_databases.admin(a) as c:
            c.query('SELECT pg_reload_conf()')


def _standby(e, yes):
    path = os.path.join(e['data'], 'standby.signal')
    if yes:
        runtime.atomic(path, '')
        shutil.chown(path, user=ats_databases.OS_USER, group=ats_databases.OS_USER)
    else:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)


def _engine_up(a, rec):
    """Start the set's PostgreSQL when it is not running. Returns whether it had to."""
    e = rec['engine']
    if not e or a.check_systemd_active(e['unit']):
        return False
    _permit_file(e['permit'], True)
    os.makedirs(e['socket'], mode=0o755, exist_ok=True)       # systemd makes it too; its owner has to be right either way
    shutil.chown(e['socket'], user=ats_databases.OS_USER, group=ats_databases.OS_USER)
    ats_databases._write_unit(a, e['unit'], ats_databases._postgres_unit(a, e))
    a.run_root(['systemctl', 'start', e['unit']], timeout=320)
    with ats_databases.on(e):
        ats_databases._wait(a)
    return True


def _engine_down(a, rec):
    e = rec['engine']
    if e:
        ats_rewind.quiet(a, e)
        _permit_file(e['permit'], False)
        if os.path.exists(a._unit_path(e['unit'])):           # before the first copy there is none, and systemd refuses to stop what it does not know
            a.run_root(['systemctl', 'stop', e['unit']], timeout=130)
        if a.check_systemd_active(e['unit']):
            raise Failed("The set's PostgreSQL did not stop", 'failed')


def _final(a, e):
    """Where the changes of a stopped instance end, or None when it was not stopped in an orderly way."""
    out = subprocess.run([os.path.join(e['bin'], 'pg_controldata'), '-D', e['data']], capture_output=True, text=True, timeout=30, env={'LC_ALL': 'C', 'PATH': '/usr/bin:/bin'}).stdout
    state, at = re.search(r'cluster state: +(.+)', out), re.search(r'Latest checkpoint location: +([0-9A-F]+/[0-9A-F]+)', out)
    return at.group(1) if at and state and state.group(1).startswith('shut down') else None


def lsn(text):
    high, low = text.split('/')
    return (int(high, 16) << 32) + int(low, 16)


def _slot(a, rec):
    """The primary keeps the changes its secondary has not fetched yet."""
    name = _app(rec['peer']['id'])
    with ats_databases.on(rec['engine']), ats_databases.admin(a) as c:
        c.query("SELECT 1 FROM pg_advisory_lock(hashtext('ats_slot'))")           # until this connection ends: a take-over and the daemon may both be here
        c.query('SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE slot_name <> $1::name AND slot_name <> $2::name AND NOT active', [name, ats_rewind.SLOT])
        lost = c.query("SELECT 1 FROM pg_replication_slots WHERE slot_name = $1::name AND wal_status = 'lost'", [name]).rows
        if lost:
            c.query('SELECT pg_drop_replication_slot($1::name)', [name])
        if lost or not c.query('SELECT 1 FROM pg_replication_slots WHERE slot_name = $1::name', [name]).rows:
            c.query('SELECT pg_create_physical_replication_slot($1::name, true)', [name])


def _permit_file(path, given):
    if given:
        os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
        with open(path, 'w'):
            pass
    else:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)


def _gate(a, rec):
    """systemd starts nothing of a set by itself after a boot: the unit waits for the permit."""
    changed = False
    for name in rec['names']:
        path = os.path.join(a._unit_path(name) + '.d', 'ats-copy.conf')
        text = f'# Written by ATS: a copy of this site is on another server (docs/live-copies.md)\n[Unit]\nConditionPathExists={permit(rec["id"])}\n'
        with contextlib.suppress(OSError), open(path) as stream:
            if stream.read() == text:
                continue
        os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
        runtime.atomic(path, text, 0o644)
        changed = True
    if changed:
        a.run_root(['systemctl', 'daemon-reload'])


def _ungate(a, names):
    for name in names:
        folder = a._unit_path(name) + '.d'
        with contextlib.suppress(OSError):
            os.unlink(os.path.join(folder, 'ats-copy.conf'))
        with contextlib.suppress(OSError):
            os.rmdir(folder)
    a.run_root(['systemctl', 'daemon-reload'])


def _line_for(a, rec):
    """Tell the link which sockets belong to this set."""
    e = rec['engine']

    def change(conf):
        if e:
            conf['pg'][rec['id']] = {'peer': rec['peer']['id'], 'socket': os.path.join(e['socket'], f".s.PGSQL.{e['port']}")}
            conf['out'][rec['id']] = rec['peer']['id']
        else:
            conf['pg'].pop(rec['id'], None)
            conf['out'].pop(rec['id'], None)
    _link_file(a, change)
    if e:                                                     # the link reads it within a second, and makes this socket then
        end = time.monotonic() + 15
        while not os.path.exists(os.path.join(link_run(), rec['id'], '.s.PGSQL.5432')):
            if time.monotonic() > end:
                raise Failed(f'The line between the servers does not run here. Its log: journalctl -u {LINK_UNIT}', 'failed')
            time.sleep(.2)


# ── making a copy: the primary's part ───────────────────────────────────────
def _facts(a):
    e = ats_databases.engine(a)
    return {'version': e.get('version'), 'machine': platform.machine()}


def check(a, args):
    """What a live copy of a service means, on the server it runs on. Changes nothing."""
    name = a.validate_service_name(args.get('name', ''))
    mine = of(a, name)
    if mine and not mine.get('peer') and mine['role'] == 'primary':
        found = ats_move.check(a, {'name': name}, alone=True)
        found.update(set=mine['id'], epoch=mine['epoch'])
    else:
        found = ats_move.check(a, {'name': name})
        if mine:
            found['problems'].append(f"{name} has a live copy already.")
    found['notes'] = [n.replace(ats_move.WITH_IT, '') for n in found['notes']]           # nothing is deleted here
    for x in found['names']:
        if ats_still.is_compose(a, x):
            found['problems'] += ats_still.problems(a, x)
            found['notes'].append(f'{x} is a Docker Compose app. Its data follows about once a minute as a whole copy of one moment, and its containers stand still for that moment, usually less than a second. '
                                  'Changing places on purpose loses nothing. If this server fails, what the app saved since the last copy is missing, also in a database inside it: "safe" does not change that.')
    found.update(_facts(a), files=[], compose=[x for x in found['names'] if ats_still.is_compose(a, x)])
    for x in found['names']:
        value = ats_datamap.records(a).get(x) or {}
        if value.get('kind') == 'files' and x not in found['compose']:
            found['files'].append(x)
    if found['files']:
        found['notes'].append(f"{', '.join(found['files'])} keeps data in SQLite or files. That part follows once a minute, so the copy can be up to a minute behind. "
                              'Only a PostgreSQL database made by ATS follows at once.')
    if found['databases'] and not found.get('set'):
        found['notes'].append(f"{', '.join(found['databases'])} gets a PostgreSQL of its own. The site is away for the moment that takes, usually a few seconds.")
    return found


def room(a, args):
    """What stands in the way on the server that would get the copy."""
    about = args.get('about')
    found = ats_move.room(a, {'about': about})
    mine = _facts(a)
    if 'compose' in (about.get('runtimes') or []):
        if about.get('machine') != mine['machine']:
            found['problems'].append(f"The two servers have different processors ({about.get('machine')} and {mine['machine']}). The data of a Compose app may only open on the same kind; moving the site works.")
        import ats_api
        free, size = a._free_bytes(ats_api.settings(a)['storage_root']), about.get('size')
        if isinstance(size, int) and free is not None and size * 3 + ats_still.SPARE > free:
            found['problems'].append(f'A live copy of a Compose app needs room for its data twice: about {(size * 3 + ats_still.SPARE) / 1024 ** 3:.1f} GB here, and {free / 1024 ** 3:.1f} GB is free.')
    if about.get('databases') and mine['version'] and (about.get('version'), about.get('machine')) != (mine['version'], mine['machine']):
        if about.get('version') != mine['version']:
            found['problems'].append(f"The databases are on PostgreSQL {about.get('version')} there and {mine['version']} here. A live copy needs the same version on both.")
        else:
            found['problems'].append(f"The two servers have different processors ({about.get('machine')} and {mine['machine']}). A live copy of a database needs the same kind; moving the site works.")
    return found


def offer(a, args):
    """The Monitor says that another server may keep a live copy of these services."""
    ident, names = ats_move._args(a, args)
    other, mode = ats_move._peer(args.get('to')), args.get('mode') or 'safe'
    if mode not in ('safe', 'fast'):
        raise ValueError('mode must be safe or fast')
    known = read(a).get(ident)
    if known and (known['names'] != names or known['role'] != 'primary' or (known.get('peer') and known['peer']['id'] != other['id'])):
        raise Failed('That set of copies is about something else')
    if not known or not known.get('peer'):
        found = check(a, {'name': names[0]})
        if found['names'] != names:
            raise Failed('These services have to stay together: ' + ', '.join(found['names']))
        if found['problems']:
            raise Failed(' '.join(found['problems']))
    with ats_move.edit(a) as moves:
        if any(set(names) & set(r['names']) and i != ident and r['state'] not in ('open', 'deleted') for i, r in moves.items()):
            raise Failed('One of these services is being moved')
        moves[ident] = {'id': ident, 'side': 'from', 'names': names, 'peer': other, 'state': 'offered', 'work': {}, 'at': time.time(), 'databases': [], 'made_tunnel': [], 'copy': ident}
    with edit(a) as state:
        base = {'id': ident, 'names': names, 'databases': [], 'engine': None, 'role': 'primary', 'epoch': 1, 'state': 'making', 'sync': False, 'in_step': False, 'password': secrets.token_urlsafe(24)}
        state[ident] = {**base, **(known or {}), 'peer': other, 'mode': mode, 'state': 'on' if known and known.get('peer') and known['state'] == 'on' else 'making'}
    _permit(read(a)[ident], True)
    a.audit_log('COPY_OFFERED', names[0], {'to': other['name'], 'mode': mode})
    return _public(a, read(a)[ident])


def own_engine(a, moving, args):
    """Give the set's databases a PostgreSQL of their own. The site stops for the time it takes to write them out and load them.
    Run again after a cut, it goes on or starts over; the ordinary PostgreSQL keeps the databases until the new one has them."""
    ident = moving['id']
    rec = _get(a, ident, 'primary')
    _gate(a, rec)
    listed = {d['id']: d for x in rec['names'] for d, _ in ats_move._databases(a, x)}
    if listed and not rec['engine']:
        _move_in(a, rec, list(listed.values()))
        rec = _get(a, ident)
    if rec['engine']:
        _settle_in(a, rec)
        _configure(a, rec)
        _slot(a, rec)
    _line_for(a, rec)


def _move_in(a, rec, databases):
    if rec.get('building'):                                   # an attempt that was cut off: nobody has used what it made
        _engine_down(a, {'engine': rec['building']})
        shutil.rmtree(rec['building']['data'], ignore_errors=True)
    e = _new_engine(a, rec['id'])
    _set(a, rec['id'], building=e)
    runtime.step(a, 'files', lambda: ats_databases.initdb(e), 'Creating the data folder')
    fresh = dict(rec, engine=e, peer=None)
    ats_databases.write_config(e, {'ats-copy.conf': _copy_conf(a, fresh)})
    _engine_up(a, fresh)
    with ats_databases.on(e), ats_databases.admin(a) as c:
        ats_databases._run(c, 'REVOKE CONNECT ON DATABASE postgres, template1 FROM PUBLIC', 'CREATE ROLE ats_maintenance NOLOGIN',
                           f"CREATE ROLE ats_copy LOGIN REPLICATION PASSWORD {pg.literal(pg.scram_verifier(rec['password']))}")
    names, plain = rec['names'], {'names': rec['names'], 'databases': [d['name'] for d in databases]}
    with ats_databases._lock(a):
        try:
            for name in names:
                with a.service_lock(name):
                    a._systemctl('stop', name)
            ats_move._close_databases(a, plain, True)         # nobody else writes to them either
            about = ats_move.describe(a, names)
            for d in about['databases']:
                row = runtime.step(a, 'backup', lambda: ats_databases.dump(a, d['record'], 'before live copy'))
                ats_databases._retain(a, d['record'], 'before live copy', 'local', 1)
                with ats_databases.on(e):
                    ats_databases.arrive(a, d, row['path'])
        except BaseException:
            with contextlib.suppress(Exception):
                ats_move._close_databases(a, plain, False)
            for name in names:
                with contextlib.suppress(Exception), a.service_lock(name):
                    a._systemctl('start', name)
            raise
        # From here the new one is theirs. What is left only tidies up, and _settle_in does it again after a cut.
        old = ats_databases._main(a)['port']
        _set(a, rec['id'], engine=e, building=None, databases=[{'id': d['id'], 'name': d['name']} for d in databases], settling=old)


def _settle_in(a, rec):
    """The services learn the new port, and the ordinary PostgreSQL lets go of its old copy."""
    old = rec.get('settling')
    if not old:
        return
    e = rec['engine']
    _engine_up(a, rec)
    for name in rec['names']:
        import ats_api
        env = ats_api.read_env(a, runtime.row(a, name))
        change = {}
        for held in ats_databases.links_of(a, name):
            if not held['web'] and held['variable'] in env:
                change[held['variable']] = ats_move._here_url(env[held['variable']], {'engine': {'port': old}}, e['port'], None)
        if any(env[k] != v for k, v in change.items()):
            ats_databases._set_env(a, name, change)
        if not a.check_systemd_active(name):
            with a.service_lock(name):
                a._systemctl_and_verify('start', name)
    with ats_databases._lock(a):
        ats_databases.write_state(a)
        for d in rec['databases']:
            with ats_databases.on(None):
                ats_databases._drop(a, ats_databases.find(a, d['id']))
    _set(a, rec['id'], settling=None)


def _joined(a, peer_id, ident):
    """The secondary has everything: the set is on."""
    rec = _get(a, ident, 'primary')
    if (rec.get('peer') or {}).get('id') != peer_id:
        raise Failed('That server has no part in this set', 'notfound')
    _set(a, ident, state='on')
    with ats_move.edit(a) as moves:
        moves.pop(ident, None)
    a.audit_log('COPY_ON', rec['names'][0], {'peer': rec['peer']['name']})
    return {'epoch': rec['epoch'], 'mode': rec['mode']}


# ── making a copy: the secondary's part ─────────────────────────────────────
def _asker(a, rec, patience=60):
    return ats_move.Asker(a, rec['id'], Line(rec['peer']['id']), patience)


def create(a, args):
    """Bring a live copy of the services here (a job). Run again with the same id after a failure, it goes on."""
    ident, names = ats_move._args(a, args)
    other, mode = ats_move._peer(args.get('from')), args.get('mode') or 'safe'
    mine = read(a).get(ident)
    if mine and mine['state'] == 'on' and mine['role'] == 'secondary':
        return _public(a, mine)
    if mine and (mine['role'] != 'secondary' or mine['names'] != names or mine['peer']['id'] != other['id']):
        raise Failed('That set of copies is about something else')
    if not mine:
        problems = room(a, {'about': args.get('about')})['problems']
        if problems:
            raise Failed(' '.join(problems))
    with turn(a, ident), ats_move.awake(*names):
        with edit(a) as state:
            state[ident] = {**{'id': ident, 'names': names, 'databases': [], 'engine': None, 'role': 'secondary', 'epoch': 1, 'sync': False, 'in_step': False, 'password': None},
                            **(mine or {}), 'peer': other, 'mode': mode, 'state': 'making', 'error': None}
        rec, say = read(a)[ident], lambda text: runtime.log(a, text)
        ask = _asker(a, rec, 600)
        try:
            runtime.step(a, 'move_tunnel', lambda: ask.work('tunnel'))
            runtime.step(a, 'copy_engine', lambda: ask.work('engine'))
            told = ask('set')
            if told['databases'] and not rec['engine']:
                rec = _set(a, ident, engine=_new_engine(a, ident), databases=told['databases'], password=told['password'])
            _gate_later(a, rec)
            _line_for(a, rec)
            with ats_databases.on(rec['engine']):
                about = ask('describe', features=sorted(ats_apps.FEATURES))
                _settings(a, ask, rec, about)
                if rec['engine']:
                    runtime.step(a, 'move_databases', lambda: _seed(a, rec))
                runtime.step(a, 'move_copy', lambda: _files(a, ask, rec, say))
                _pin(a, rec, about)
            ask('joined')
            _set(a, ident, state='on', files_at=time.time())
        except BaseException as error:
            text = a.redact_repo_url(str(error) or type(error).__name__)[:900]
            with contextlib.suppress(Failed):
                _set(a, ident, error=text)
            a.audit_log('COPY_FAILED', names[0], {'from': other['name'], 'error': text[:300]})
            raise
    a.audit_log('COPY_MADE', names[0], {'from': other['name'], 'mode': mode})
    return _public(a, _get(a, ident))


def _gate_later(a, rec):
    _permit(rec, False)
    _gate(a, rec)


def _about_path(a, ident):
    return os.path.join(a.ATS_HOME, 'moves', f'{ident}.about.json')


def _settings(a, ask, rec, about):
    """Code, settings, the tunnel's key and ATS's records of the databases, as the primary has them now. Only what changed is done."""
    path = _about_path(a, rec['id'])
    try:
        with open(path) as stream:
            before = json.load(stream)
    except (OSError, ValueError):
        before = {}
    keys = {name: ask('credentials', name=name) for name in rec['names']}
    changed = []
    for service in about['services']:
        name = service['name']
        now = {'service': service, 'key': keys[name]['credentials'], 'engine': about['engine']}
        if (before.get('services') or {}).get(name) != now:
            ats_move._take_service(a, ask, _get(a, rec['id']), about, service, _set)
            a.run_root(['systemctl', 'disable', name])
            a._systemctl('stop', name)
            changed.append(name)
        before.setdefault('services', {})[name] = now
    for name in rec['names']:
        ats_background.take(a, name, (about.get('jobs') or {}).get(name) or [])
    for d in about['databases']:
        if (before.get('databases') or {}).get(d['record']['id']) != d:
            with ats_databases._lock(a):
                logins, _ = ats_databases.described(a, d)
                ats_databases.keep_records(a, d['record'], d['secrets'], logins)
                before.setdefault('databases', {})[d['record']['id']] = d
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    ats_tunnels._atomic(path, json.dumps(before), 0o600)
    return changed


def _files(a, ask, rec, say=None):
    crossed = 0
    for name in rec['names']:
        whole = ats_still.is_compose(a, name)
        if whole:
            crossed += ats_still.take(a, ask, rec['id'], name, say)
        for area in ('app',) if whole else ('data', 'app'):
            here = ats_move.copy_files(a, ask, rec['id'], name, area, False, say, live=True)
            crossed += here
        s = runtime.row(a, name)
        if here and s['runtime'] in ats_apps.CONTAINERS:                 # files git does not have can be part of the image
            runtime.dependencies(a, s)
    return crossed


def _seed(a, rec):
    """A whole new copy of the primary's PostgreSQL, which goes on working meanwhile."""
    e = rec['engine']
    _engine_down(a, rec)
    if os.path.lexists(e['data']):
        shutil.rmtree(e['data'])
    os.makedirs(os.path.dirname(e['data']), mode=0o755, exist_ok=True)
    os.mkdir(e['data'], 0o700)
    shutil.chown(e['data'], user=ats_databases.OS_USER, group=ats_databases.OS_USER)
    import tempfile
    with tempfile.TemporaryDirectory(prefix='ats-copy-') as scratch:
        secret = os.path.join(scratch, 'pgpass')
        with os.fdopen(os.open(secret, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as stream:
            stream.write(f"*:*:*:ats_copy:{rec['password']}\n")
        for path in (scratch, secret):
            shutil.chown(path, user=ats_databases.OS_USER, group=ats_databases.OS_USER)
        ats_databases._as_postgres(['env', 'PGPASSFILE=' + secret, 'PGCONNECT_TIMEOUT=30', os.path.join(e['bin'], 'pg_basebackup'), '-h', os.path.join(link_run(), rec['id']), '-p', '5432',
                                    '-U', 'ats_copy', '-D', e['data'], '-X', 'stream', '-S', _app(_node()['id']), '--checkpoint=fast', '--no-password'], timeout=12 * 3600)
    ats_databases.write_config(e, {'ats-copy.conf': _copy_conf(a, rec)})
    _standby(e, True)
    _engine_up(a, rec)
    end = time.monotonic() + 60
    while not _streaming(a, rec):
        if time.monotonic() > end:
            raise Failed(f"The database copy does not follow the primary. Its log: journalctl -u {e['unit']}", 'failed')
        time.sleep(.5)
    _set(a, rec['id'], reseed=False)


def _streaming(a, rec):
    """On the secondary: does its PostgreSQL receive changes right now?"""
    with contextlib.suppress(ats_databases.DatabaseError, pg.PgError, pg.PgTimeout, pg.PgUnavailable), ats_databases.on(rec['engine']), ats_databases.admin(a, timeout=5) as c:
        return bool(c.query("SELECT 1 FROM pg_stat_wal_receiver WHERE status = 'streaming'").rows)
    return False


# ── SQLite files of a running site ──────────────────────────────────────────
LITE = {}                         # {(path, size, mtime): is it SQLite}


def lite(entries, root):
    """Mark the SQLite files in a listing as 's', with what says that they changed, and their side files as 'x' (not copied: the
    snapshot has what is in them). A file copied while it is written would be a broken database."""
    by = {e[0]: e for e in entries}
    for path, entry in by.items():
        if entry[1] != 'f' or entry[2] < 512:
            continue
        key = (root, path, entry[2], entry[3])
        if key not in LITE:
            if len(LITE) > 200000:
                LITE.clear()
            try:
                with open(os.path.join(root, path), 'rb') as stream:
                    LITE[key] = stream.read(16) == ats_datamap.MAGIC
            except OSError:
                LITE[key] = False
        if LITE[key]:
            beside = [by.get(path + x) for x in ('-wal', '-journal')]
            entry[1] = 's'
            entry[3:5] = [max([entry[3]] + [b[3] for b in beside if b]), sum(b[2] for b in beside if b)]
            for x in ('-wal', '-shm', '-journal'):
                if by.get(path + x):
                    by[path + x][1] = 'x'
    return list(by.values())


def snapshot(a, rec, args):
    """One SQLite file as it is at this moment, whole, while the site goes on writing."""
    import hashlib
    import sqlite3
    path = ats_move._source(a, rec, args.get('area'), args.get('name'), args.get('path'))
    folder = os.path.join(a.ATS_HOME, 'moves', rec['id'] + '.lite')
    os.makedirs(folder, mode=0o700, exist_ok=True)
    key = hashlib.sha256(path.encode()).hexdigest()[:24]
    target = os.path.join(folder, key)
    with contextlib.suppress(FileNotFoundError):
        os.unlink(target)
    try:
        with contextlib.closing(sqlite3.connect(f'file:{_uri(path)}?mode=ro', uri=True, timeout=20)) as source_, contextlib.closing(sqlite3.connect(target)) as copy:
            source_.backup(copy)                              # one read transaction: nothing that is half written
            copy.execute('PRAGMA journal_mode=DELETE')
    except sqlite3.Error as error:
        raise Failed(f'{args.get("path")} could not be read: {error}', 'failed') from None
    os.chmod(target, 0o600)
    return {'key': key, 'size': os.path.getsize(target), 'sha256': ats_move._digest(target)}


def _uri(path):
    from urllib.parse import quote
    return quote(path)


# ── changing places ─────────────────────────────────────────────────────────
def switch(a, args):
    """This server, the secondary, becomes the primary (a job): a move whose data is already here."""
    rec = _get(a, args.get('id'), 'secondary')
    if rec['state'] != 'on':
        raise Failed('This copy is not complete yet')
    move = args.get('move')
    if not isinstance(move, str) or not ats_move.ID_RE.fullmatch(move) or move == rec['id']:
        raise ValueError('Invalid move')
    with turn(a, rec['id'], 300):
        ask = _asker(a, rec, 20)
        if rec['engine'] and not _streaming(a, rec):
            raise Failed(f"The database here does not follow {rec['peer']['name']} at the moment, so it may miss something. Wait until the copy is in step")
        if rec.get('reseed'):
            raise Failed('The data here is being copied anew. Wait until the copy is in step')
        runtime.step(a, 'copy_round', lambda: _round(a, rec, ask))
        ask('change', move=move)
        try:
            return ats_move.take(a, {'id': move, 'names': rec['names'], 'from': rec['peer'], 'copy': rec['id']}, Line(rec['peer']['id']))
        finally:
            _after_switch(a, rec['id'], move)


def _after_switch(a, ident, move):
    """A change that failed leaves the copy as it was, except that a database that was opened for writing has to be copied anew."""
    found = ats_move.read(a).get(move)
    if found and found['state'] == 'failed':
        with ats_move.edit(a) as moves:
            moves.pop(move, None)
        rec = _get(a, ident)
        _permit(rec, False)
        for name in rec['names']:
            if ats_still.is_compose(a, name) and not a.check_systemd_active(name):
                ats_still.back(a, ident, name)
        if rec['engine'] and rec.get('promoted'):
            _set(a, ident, reseed=True, promoted=False)


def _let_change(a, peer_id, ident, args):
    """On the primary: the secondary asks to change places. ats_move does the rest under this new id."""
    rec, move = _get(a, ident, 'primary'), args.get('move')
    if rec['peer']['id'] != peer_id or rec['state'] != 'on' or not isinstance(move, str) or not ats_move.ID_RE.fullmatch(move):
        raise Failed('That server has no part in this set', 'notfound')
    with ats_move.edit(a) as moves:
        for i, r in list(moves.items()):
            if set(r['names']) & set(rec['names']) and i != move:
                if r['state'] in ('holding', 'held', 'resuming'):
                    raise Failed('The two servers are changing places already', 'busy')
                del moves[i]
        moves.setdefault(move, {'id': move, 'side': 'from', 'names': rec['names'], 'peer': rec['peer'], 'state': 'offered', 'work': {}, 'at': time.time(),
                                'databases': [d['name'] for d in rec['databases']], 'made_tunnel': [], 'copy': ident})
    return {}


def close(a, moving, closed):
    """In place of ats_move._close_databases for a set. Closed: its PostgreSQL stops in an orderly way, which includes that the
    secondary has received every change; where they end is written down."""
    rec = _get(a, moving['copy'])
    if not rec['engine']:
        return
    if closed:
        _engine_down(a, rec)
        with ats_move.edit(a) as moves:
            if moving['id'] in moves:
                moves[moving['id']]['final'] = _final(a, rec['engine'])
    else:
        _engine_up(a, rec)


def promote(a, moving, final):
    """Open the copy here for writing, once it has everything up to where the other one ended."""
    rec = _get(a, moving['copy'])
    if not rec['engine']:
        return
    if not final:
        raise Failed('The database on the other server did not stop in an orderly way', 'failed')
    with ats_databases.on(rec['engine']), ats_databases.admin(a, timeout=120) as c:
        if c.query('SELECT pg_is_in_recovery()::text').rows[0][0] == 'true':
            end = time.monotonic() + 20
            while True:
                here = c.query('SELECT pg_last_wal_receive_lsn()::text').rows[0][0]
                if here and lsn(here) > lsn(final):
                    break
                if time.monotonic() > end:
                    raise Failed(f'This copy has the changes up to {here}, but the other server wrote up to {final}', 'failed')
                time.sleep(.2)
            _set(a, rec['id'], promoted=True)                 # written down first: after a cut it is no longer a plain copy
            if c.query('SELECT pg_promote(true, 60)::text').rows[0][0] != 'true':
                raise Failed('PostgreSQL did not open for writing', 'failed')


def lease_services(a, moving, given):
    """The units of the set may start here (for the trial, and for good)."""
    _permit(_get(a, moving['copy']), given)


def arrived(a, moving):
    """The other server let go: this one is the primary. Safe to repeat."""
    rec = _get(a, moving['copy'])
    if rec['role'] == 'primary':
        return
    _become_primary(a, rec, rec['epoch'] + 1)


def _become_primary(a, rec, epoch, **more):
    ats_background.renew(a, rec['names'])                    # before this server may run any of them
    rec = _set(a, rec['id'], role='primary', epoch=epoch, sync=False, in_step=False, told='known', promoted=False, reseed=False, state='on', error=None, since=time.time(), **more)
    _permit(rec, True)
    if rec['engine']:
        _engine_up(a, rec)
        _configure(a, rec)
        _slot(a, rec)
    with contextlib.suppress(OSError):
        os.unlink(_about_path(a, rec['id']))
    a.audit_log('COPY_PRIMARY', rec['names'][0], {'epoch': epoch, 'before': rec['peer']['name']})


def left(a, moving):
    """The other half, on the server that let go: it is the secondary now. Safe to repeat."""
    rec = _get(a, moving['copy'])
    if rec['role'] == 'secondary':
        return
    _become_secondary(a, rec, rec['epoch'] + 1)


def _become_secondary(a, rec, epoch, **more):
    rec = _set(a, rec['id'], role='secondary', epoch=epoch, sync=False, in_step=False, owes=None, since=time.time(), files_at=None, **more)
    _permit(rec, False)
    for leaf in (_about_path(a, rec['id']), *(ats_move._known_path(a, rec['id'], n, area) for n in rec['names'] for area in ('data', 'app'))):
        with contextlib.suppress(OSError):
            os.unlink(leaf)
    if rec['engine'] and not rec.get('reseed'):
        _engine_down(a, rec)
        ats_databases.write_config(rec['engine'], {'ats-copy.conf': _copy_conf(a, rec)})
        _standby(rec['engine'], True)
    a.audit_log('COPY_SECONDARY', rec['names'][0], {'epoch': epoch, 'primary': rec['peer']['name']})


# ── taking over without the other server ────────────────────────────────────
def takeover(a, args):
    """The primary is gone and a person says so (or, later, the judge). What the primary did not pass on in time is not here."""
    rec = _get(a, args.get('id'), 'secondary')
    if args.get('confirm') not in rec['names']:
        raise ValueError('Type the name of the service to confirm')
    if rec['state'] != 'on' or rec.get('reseed'):
        raise Failed('This copy is not complete, so it cannot take over')
    with turn(a, rec['id'], 30):
        if _beat(a, rec):
            raise Failed(f"{rec['peer']['name']} answers, so it is not gone. Change places instead: then nothing can be lost")
        for name in rec['names']:
            if ats_balance.connections(a, name):
                raise Failed(f"{name} is being served by {rec['peer']['name']} right now, so that server is not gone")
        _new_keys(a, rec)
        _take_over(a, rec, rec['epoch'] + 1)
    return _public(a, _get(a, rec['id']))


def _new_keys(a, rec):
    """Close the way to the old primary: with a new key for the tunnel it gets no visitors any more, whatever it does."""
    for name in rec['names']:
        ats_balance.own(a, name)
        ats_balance.rekey(a, {'name': name})


def _take_over(a, rec, epoch):
    at = None
    if rec['engine']:
        _engine_up(a, rec)
        with ats_databases.on(rec['engine']), ats_databases.admin(a, timeout=120) as c:
            if c.query('SELECT pg_is_in_recovery()::text').rows[0][0] == 'true':
                at = c.query('SELECT coalesce(pg_last_wal_receive_lsn(), pg_last_wal_replay_lsn())::text').rows[0][0]
                _set(a, rec['id'], promoted=True)
                if c.query('SELECT pg_promote(true, 60)::text').rows[0][0] != 'true':
                    raise Failed('PostgreSQL did not open for writing', 'failed')
    with ats_move.edit(a) as moves:
        for i, r in list(moves.items()):
            if set(r['names']) & set(rec['names']):
                del moves[i]
    for name in rec['names']:
        if ats_still.is_compose(a, name):
            ats_still.ready(a, name)
    # `alone`: the old primary did not agree to this, so when it is back, what it holds is set aside.
    _become_primary(a, rec, epoch, taken={'at': time.time(), 'lsn': at, 'epoch': epoch})
    _start_services(a, _get(a, rec['id']))
    _publish(a, rec)


def _start_services(a, rec):
    """Run and show the primary's services. One that does not start is reported by its own checks."""
    failed = []
    for name in rec['names']:
        try:
            a.run_root(['systemctl', 'enable', name])
            if not a.check_systemd_active(name):
                with a.service_lock(name):
                    a._systemctl_and_verify('start', name)
            if ats_balance.shared(a).get(name):
                with ats_balance.edit(a) as state:            # the health check shows it as soon as it answers
                    t = ats_balance.shared(a)[name]
                    state[name] = dict(state.get(name) or ats_balance.fresh(t['id'], t['role'], True), open=True, paused=False, held=False, reason='', since=time.time(), hard=0, soft=0)
                ats_balance.apply(a, ats_balance.shared(a)[name], {'held': False}, wait=True)
        except Exception as error:
            failed.append(f'{name}: {a.redact_repo_url(str(error))[:300]}')
            a.logger.error('Copies: %s', failed[-1])
    _set(a, rec['id'], error='Could not be started: ' + '; '.join(failed) if failed else None)


def _publish(a, rec):
    """Outside access to the databases as it was on the other server, when this one has an address for databases."""
    with contextlib.suppress(Exception):
        for d in rec['databases']:
            if d.get('public') and ats_databases.engine(a).get('host'):
                with ats_databases._lock(a), ats_databases.on(rec['engine']):
                    ats_databases.set_public(a, {'name': d['name'], 'on': True})
        ats_databases.write_state(a)


def _step_down(a, rec, epoch):
    """The other server took over while this one was away. This one follows from now on; what it holds is set aside."""
    a.logger.warning('Copies: %s took over %s; this server is the secondary now', rec['peer']['name'], rec['names'][0])
    _permit(rec, False)
    for name in rec['names']:
        with contextlib.suppress(Exception):
            ats_balance.pause(a, {'name': name})
        a.run_root(['systemctl', 'disable', name])
        with a.service_lock(name):
            a._systemctl('stop', name)
    _engine_down(a, rec)
    _become_secondary(a, rec, epoch, reseed=True, aside='wanted')


def _set_aside(a, rec):
    """Before the first new copy after _step_down: the data this server had as primary stays, under another name, until somebody
    deletes it. Writes the new primary never had can only be there."""
    stamp = time.strftime('%Y%m%d-%H%M%S')
    kept = []
    e = rec['engine']
    places = [runtime.paths(a, runtime.row(a, n))[1] for n in rec['names']] + ([e['data']] if e else [])
    for path in places:
        if os.path.isdir(path) and not os.path.islink(path):
            target = f'{path}.aside-{stamp}'
            os.rename(path, target)
            kept.append(target)
    for old in (rec.get('kept') or {}).get('paths', []):      # only the last one is kept
        if re.search(r'\.aside-\d{8}-\d{6}$', old):
            shutil.rmtree(old, ignore_errors=True)
    return _set(a, rec['id'], aside=None, kept={'at': time.time(), 'paths': kept})


def delete_aside(a, args):
    rec = _get(a, args.get('id'))
    if args.get('confirm') not in rec['names']:
        raise ValueError('Type the name of the service to confirm')
    for path in (rec.get('kept') or {}).get('paths', []):
        if re.search(r'\.aside-\d{8}-\d{6}$', path):
            shutil.rmtree(path, ignore_errors=True)
    rec = _set(a, rec['id'], kept=None)
    a.audit_log('COPY_ASIDE_DELETED', rec['names'][0], {})
    return _public(a, rec)


# ── looking after a set ─────────────────────────────────────────────────────
SEEN = {}                         # in the daemon: {set id: what the other server said last}
MAY = {}                          # in the daemon of a primary: {set id: until when it may go on}, from the secondary's promise or the judge's lease
PROMISED = {}                     # in the daemon of a secondary: {set id: until when it does not ask to take over}
CLAIM, CLAIMING = threading.Lock(), set()
OWN = collections.defaultdict(threading.RLock)      # changing what this server is for a set, in the daemon: one at a time
ROUNDS = {}                       # the rounds that go on now: {set id: {sock, stop}}
ASKING = set()                    # sets whose question to the judge is on its way
WAKE = threading.Event()          # there is something the judge has to hear now
BEGAN = time.monotonic()
FLOW = {}                         # in the daemon: {set id: how the stream was at the last look}


def heard(a, peer_id, ident, args):
    """The other server says how it is, and hears how this one is."""
    rec = read(a).get(ident)
    if not rec or (rec.get('peer') or {}).get('id') != peer_id:
        return {'role': 'none', 'epoch': 0}
    SEEN[ident] = dict(args, at=time.time(), heard=time.monotonic())
    answer = _mine(rec)
    if rec.get('auto') and rec['role'] == 'secondary' and args.get('role') == 'primary' and args.get('epoch') == rec['epoch']:
        with CLAIM:
            if ident not in CLAIMING:
                PROMISED[ident] = time.monotonic() + PROMISE  # written down before it is said
                answer['promise'] = PROMISE
    return answer


def _mine(rec):
    return {'role': rec['role'], 'epoch': rec['epoch'], 'state': rec['state'], 'in_step': rec['in_step'], 'sync': rec['sync'], 'mode': rec.get('mode'), 'files_at': rec.get('files_at'),
            'taken': rec.get('taken')}


def _beat(a, rec, timeout=6):
    began = time.monotonic()
    try:
        answer = Line(rec['peer']['id'])(rec['id'], 'beat', _mine(rec), timeout)
    except Exception:
        return None
    SEEN[rec['id']] = dict(answer, at=time.time(), heard=time.monotonic())
    if answer.get('promise') and answer.get('role') == 'secondary' and answer.get('epoch') == rec['epoch']:
        MAY[rec['id']] = max(MAY.get(rec['id'], 0), began + answer['promise'] - MARGIN)
    return answer


def _who(a, rec):
    """The Monitor's record of who is primary: {'primary', 'epoch'}, or None when it cannot be reached or does not know the set."""
    import ats_agent
    import ats_cluster
    try:
        answer = ats_agent.move_request(ats_cluster.Store(), rec['id'], 'copy.who', {}, 10)
        return answer if isinstance(answer, dict) and answer.get('primary') else None
    except (ats_agent.AgentError, ats_agent.Refused, OSError):
        return None


def _moving(a, ident):
    """The change of places that is going on with this set, if any."""
    return next((r for r in ats_move.read(a).values() if r.get('copy') == ident and not (r['side'] == 'from' and r['state'] in ('offered', 'released'))), None)


def tick(a):
    """Every two seconds, for every set: hear the other server, keep PostgreSQL in its role, and decide who waits for whom."""
    for ident, rec in read(a).items():
        try:
            if rec['state'] == 'making' and rec['role'] == 'secondary':
                continue
            answer = _beat(a, rec) if rec.get('peer') and rec['state'] == 'on' else None
            with OWN[ident]:
                rec = _get(a, ident)
                if rec['role'] == 'primary':
                    _tick_primary(a, rec, answer)
                elif not _moving(a, ident):
                    _tick_secondary(a, rec, answer)
                _note(a, _get(a, ident))
            _owed(a, rec)
        except Exception as error:
            a.logger.error('Copies of %s: %s', rec['names'][0], a.redact_repo_url(str(error))[:300])


def _tick_primary(a, rec, answer):
    if answer and answer['role'] == 'primary' and answer['epoch'] > rec['epoch']:
        return _step_down(a, rec, answer['epoch'])
    if not allowed(rec):
        if rec.get('auto') and rec.get('peer') and rec['state'] == 'on':
            if not _may(rec):
                WAKE.set()
                return
        elif rec.get('peer') and rec['state'] == 'on' and not (answer and answer['role'] == 'secondary'):
            word = _who(a, rec)
            if word is None:
                return
            if word['epoch'] > rec['epoch'] and word['primary'] != _node()['id']:
                return _step_down(a, rec, word['epoch'])
        _permit(rec, True)
        _engine_up(a, rec)
        _start_services(a, rec)
        return
    if _moving(a, rec['id']) or rec['state'] != 'on':
        return
    if rec['engine']:
        _engine_up(a, rec)
        if rec.get('peer'):
            _step(a, rec)
    elif rec.get('peer'):
        fresh = bool(_free(rec) and answer and answer.get('files_at') and time.time() - answer['files_at'] < FILES_FRESH)
        if fresh != rec['in_step']:
            _set(a, rec['id'], in_step=fresh)


def _may(rec):
    """The secondary promised, or the judge granted, that nobody else takes over right now."""
    return time.monotonic() < MAY.get(rec['id'], 0)


def _free(rec):
    """Being in step binds a primary that switches by itself, so it starts only while there is a promise or a lease."""
    return not rec.get('auto') or _may(rec)


def _step_aside(a, rec):
    """Neither the other server nor the judge has been heard for a while, so the other one may be taking over right now. This one
    stops, and goes on as soon as one of the two says that nothing changed."""
    a.logger.warning('Copies: %s stops here, because neither %s nor the judge can be reached', rec['names'][0], rec['peer']['name'])
    _permit(rec, False)
    for name in rec['names']:
        with contextlib.suppress(Exception), a.service_lock(name):
            a._systemctl('stop', name)
    _engine_down(a, rec)
    a.audit_log('COPY_STEPPED_ASIDE', rec['names'][0], {'epoch': rec['epoch']})


def _bound(rec):
    """Whether this primary needs a promise or a lease to go on: yes, unless the judge has heard that the copy is not in step, for then it
    lets nobody take over."""
    return bool(rec.get('auto') and rec.get('peer')) and (rec['in_step'] or rec.get('told') != rec.get('says', 0))


def keep_out(a):
    """Every second, whatever else is going on: a primary that may not go on stops, and a round that is in the way ends."""
    for ident, rec in read(a).items():
        going = ROUNDS.get(ident)
        if going and _wanted(a, ident):
            going['stop'] = True
            with contextlib.suppress(OSError, KeyError):
                going['sock'].shutdown(socket.SHUT_RDWR)      # it may be waiting for a server that is gone
        if not rec.get('auto'):
            MAY.pop(ident, None)
        if rec['role'] != 'primary' or rec['state'] != 'on' or not _bound(rec) or not allowed(rec) or _moving(a, ident):
            continue
        if ident not in MAY:                                  # switched on just now, or ATS started anew
            MAY[ident] = _noted(ident) or time.monotonic() + PROMISE
        if not _may(rec):
            with OWN[ident]:
                rec = _get(a, ident)
                if rec['role'] == 'primary' and _bound(rec) and not _may(rec):
                    _step_aside(a, rec)


def _noted(ident):
    with contextlib.suppress(OSError, ValueError), open(permit(ident) + '.json') as stream:
        return json.load(stream).get('may')
    return None


def judge(a):
    """Every few seconds, for the sets that switch by themselves: the primary keeps its lease, the secondary looks whether it is needed."""
    WAKE.clear()

    def one(rec):
        try:
            (_lease if rec['role'] == 'primary' else _claim)(a, rec)
        except Exception as error:
            a.logger.error('The judge of %s: %s', rec['names'][0], a.redact_repo_url(str(error))[:300])
        finally:
            ASKING.discard(rec['id'])
    for ident, rec in read(a).items():
        if rec.get('auto') and rec['state'] == 'on' and rec.get('peer') and ident not in ASKING and not _moving(a, ident):
            ASKING.add(ident)
            threading.Thread(target=one, args=(rec,), daemon=True).start()      # no set waits for another


def _lease(a, rec):
    began, says = time.monotonic(), rec.get('says', 0)
    answer = ats_judge.ask(a, rec, _node()['id'], {'do': 'lease', 'epoch': rec['epoch'], 'in_step': rec['in_step'], 'says': says})
    if not answer:
        return
    if answer.get('granted'):
        MAY[rec['id']] = max(MAY.get(rec['id'], 0), began + answer['seconds'] - MARGIN)
        if says != rec.get('told'):
            _set(a, rec['id'], told=says)
    elif answer.get('epoch', 0) > rec['epoch'] and answer.get('primary') != _node()['id']:
        with OWN[rec['id']]:
            _step_down(a, _get(a, rec['id'], 'primary'), answer['epoch'])


def _claim(a, rec):
    """The primary is not heard any more, and this server's own promise to it has run out: ask whether to take over."""
    ident, now, other = rec['id'], time.monotonic(), SEEN.get(rec['id']) or {}
    given = other.get('role') == 'secondary' and other.get('epoch', 0) > rec['epoch']      # the judge chose this server, and its answer was lost
    if rec.get('reseed') or not given and now - max(other.get('heard', 0), BEGAN) < PROMISE:
        return
    with CLAIM:                                               # from here on it promises nothing
        if now < PROMISED.get(ident, 0):
            return
        CLAIMING.add(ident)
    try:
        answer = ats_judge.ask(a, rec, _node()['id'], {'do': 'claim', 'epoch': rec['epoch']})
        if answer and answer.get('granted'):
            a.logger.warning('Copies: %s is gone, and this server takes over %s', rec['peer']['name'], rec['names'][0])
            with turn(a, ident, 60), OWN[ident]:
                rec = _set(a, ident, owes='keys')
                try:
                    _new_keys(a, rec)
                    rec = _set(a, ident, owes=None)
                except Exception as error:                    # the old primary has stopped by its own clock; the key is a second lock
                    a.logger.error('The tunnel of %s has its old key still: %s', rec['names'][0], str(error)[:300])
                _take_over(a, rec, answer['epoch'])
    finally:
        with CLAIM:
            CLAIMING.discard(ident)


def _owed(a, rec):
    if rec['role'] == 'primary' and rec.get('owes') == 'keys' and time.monotonic() - FLOW.get('keys ' + rec['id'], 0) > 60:
        FLOW['keys ' + rec['id']] = time.monotonic()
        _new_keys(a, rec)
        _set(a, rec['id'], owes=None)


def _step(a, rec):
    """Who waits for whom. The order matters: `in_step` becomes true only when everything written is on both servers and will be, and
    false before the primary stops waiting."""
    now, name = time.monotonic(), _app(rec['peer']['id'])
    flow = FLOW.setdefault(rec['id'], {'seen': now})
    with ats_databases.on(rec['engine']), ats_databases.admin(a, timeout=10) as c:
        row = c.query("SELECT pg_wal_lsn_diff(pg_current_wal_lsn(), flush_lsn)::text, flush_lsn::text, coalesce(extract(epoch FROM flush_lag), 0)::text FROM pg_stat_replication "
                      "WHERE application_name = $1 AND state IN ('streaming', 'catchup')", [name]).rows
        here = c.query('SELECT pg_current_wal_lsn()::text').rows[0][0]
    row = row[0] if row and row[0][1] else None
    flow.update(behind=int(row[0]) if row else None, lag=float(row[2]) if row else None)
    if row:
        flow['seen'] = now
    safe = rec.get('mode') != 'fast'
    if rec['sync'] and (not safe or (not row and now - flow['seen'] >= GONE)):
        rec = _set(a, rec['id'], in_step=False)               # written down before the first write that only this server has
        if _bound(rec):                                       # with the judge too: until it has it, writes wait
            WAKE.set()
            return
        rec = _set(a, rec['id'], sync=False)
        _configure(a, rec)
        flow.pop('mark', None)
        a.audit_log('COPY_OUT_OF_STEP', rec['names'][0], {'peer': rec['peer']['name']})
    elif not row:
        if rec['in_step']:
            _set(a, rec['id'], in_step=False)
        with contextlib.suppress(Exception):
            _slot(a, rec)                                     # it may need a new one after having been away for too long
    elif not safe:
        near = flow['behind'] < NEAR and (rec['in_step'] or _free(rec))
        if rec['in_step'] != near:
            _set(a, rec['id'], in_step=near)
    elif not rec['sync'] and flow['behind'] < NEAR:
        rec = _set(a, rec['id'], sync=True)
        _configure(a, rec)
        flow.update(asked=now, mark=None)
    elif rec['sync'] and not rec['in_step']:
        if not flow.get('mark'):
            if now - flow.setdefault('asked', now) >= SETTLE:
                flow['mark'] = here                           # every write after this one waits; the ones before are what is left to see arrive
        elif lsn(row[1]) >= lsn(flow['mark']) and _free(rec):
            _set(a, rec['id'], in_step=True)
            a.audit_log('COPY_IN_STEP', rec['names'][0], {'peer': rec['peer']['name']})


def _tick_secondary(a, rec, answer):
    if answer and answer['role'] == 'primary' and answer['epoch'] > rec['epoch']:
        _set(a, rec['id'], epoch=answer['epoch'])
    for name in rec['names']:                                 # whatever started it: only the primary runs it
        if a.check_systemd_active(name) and _get(a, rec['id'])['role'] == 'secondary':
            a._systemctl('stop', name)
    if not rec['engine'] or rec.get('reseed') or rec['state'] != 'on':
        return
    if _engine_up(a, rec):
        FLOW.pop(rec['id'], None)
    now, flow = time.monotonic(), FLOW.setdefault(rec['id'], {'seen': time.monotonic()})
    if _streaming(a, rec):
        flow['seen'] = now
    elif not answer:
        flow['seen'] = max(flow['seen'], now - STUCK / 2)     # the line is down: that is not PostgreSQL's fault
    elif now - flow['seen'] > STUCK:
        a.logger.warning('Copies: the database of %s cannot follow any more and is copied anew', rec['names'][0])
        _set(a, rec['id'], reseed=True)


def _note(a, rec):
    """For status(), which runs in another process."""
    flow, other = FLOW.get(rec['id']) or {}, SEEN.get(rec['id']) or {}
    path = permit(rec['id']) + '.json'
    os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
    with open(path + '.new', 'w') as stream:
        json.dump({'at': time.time(), 'may': MAY.get(rec['id']), 'other': other, 'behind': flow.get('behind'), 'lag': flow.get('lag'),
                   'streaming': _streaming(a, rec) if rec['role'] == 'secondary' and rec['engine'] else flow.get('behind') is not None}, stream)
    os.replace(path + '.new', path)


def _round(a, rec, ask=None):
    """What does not stream: settings, code, files, SQLite. On the secondary, with the set's turn."""
    ask = ask or _asker(a, rec, 20)
    with ats_move.awake(*rec['names']):
        about = ask('describe', features=sorted(ats_apps.FEATURES))                               # the other one is the primary and answers: only now is anything here replaced
        if rec.get('aside'):
            rec = _set_aside(a, rec)
        with ats_databases.on(rec['engine']):
            _settings(a, ask, rec, about)
            _files(a, ask, rec)
        public = {d['record']['id']: bool(d['record']['public']) for d in about['databases']}
        _set(a, rec['id'], files_at=time.time(), error=None, databases=[dict(d, public=public.get(d['id'], False)) for d in rec['databases']])
        if rec.get('reseed'):                                # files that were whole again a line above, or a database that now gets there
            _seed(a, rec) if rec['engine'] else _set(a, rec['id'], reseed=False)
        _pin(a, rec, about)


def _pin(a, rec, about):
    """The exact images of the primary's Compose apps, after their data: a registry that does not answer must not hold the data up."""
    for name, images in (about.get('images') or {}).items():
        if name in rec['names']:
            ats_compose.pin(a, name, images)


def rounds(a):
    """Every minute, in a thread of its own: large files must not hold up the beats."""
    for ident, rec in read(a).items():
        if rec['role'] != 'secondary' or rec['state'] != 'on' or _moving(a, ident):
            continue
        flow = FLOW.setdefault('round ' + ident, {'next': 0})
        if time.monotonic() < flow['next']:
            continue
        began = time.monotonic()
        LOCAL.round = ROUNDS[ident] = {'stop': False}
        try:
            with turn(a, ident):
                _round(a, _get(a, ident))
            flow['failed'] = 0
        except Exception as error:
            flow['failed'] = flow.get('failed', 0) + 1
            with contextlib.suppress(Exception):
                _set(a, ident, error=a.redact_repo_url(str(error) or type(error).__name__)[:600])
            if flow['failed'] in (3, 60):
                a.logger.warning('Copies of %s: %s', rec['names'][0], a.redact_repo_url(str(error))[:300])
        finally:
            ROUNDS.pop(ident, None)
            LOCAL.round = None
        took = time.monotonic() - began
        flow['next'] = time.monotonic() + (10 if flow['failed'] or rec.get('reseed') else max(ROUND, took * 5, ats_still.PAUSED.get(ident, 0) * REST))      # large sites less often, so that copying is never most of the work


def serve(a):
    """The daemon's end of the link. Returns the server, or None while there is no link on this machine."""
    if not os.path.exists(os.path.join(link_dir(), 'link.json')) or not os.path.isdir(link_run()):
        return None
    server = Answers(a, os.path.join(link_run(), 'ats.sock'))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


async def worker(a):
    async def every(seconds, work):
        while True:
            try:
                if os.path.exists(_path(a)):
                    await asyncio.to_thread(work, a)
            except Exception:
                a.logger.exception('Looking after live copies failed')
            await asyncio.sleep(seconds)

    async def line():
        server = None
        while True:
            try:
                if server is None or not os.path.exists(os.path.join(link_run(), 'ats.sock')):
                    if server:
                        server.shutdown()
                        server.server_close()
                    server = await asyncio.to_thread(serve, a)
                    if server:
                        await asyncio.to_thread(install_link, a)          # the program and unit of this ATS version
            except Exception:
                a.logger.exception('The line between the servers does not work')
            await asyncio.sleep(2)
    async def judged():
        while True:
            try:
                if os.path.exists(_path(a)):
                    await asyncio.to_thread(judge, a)
            except Exception:
                a.logger.exception('Asking the judge failed')
            await asyncio.to_thread(WAKE.wait, 4)
    await asyncio.gather(line(), every(2, tick), every(2, rounds), every(1, keep_out), every(60, readdress), judged())


# ── what a person can do ────────────────────────────────────────────────────
def mode(a, args):
    rec = _get(a, args.get('id'), 'primary')
    if args.get('mode') not in ('safe', 'fast'):
        raise ValueError('mode must be safe or fast')
    rec = _set(a, rec['id'], mode=args['mode'])               # tick does it, in the right order
    a.audit_log('COPY_MODE', rec['names'][0], {'mode': args['mode']})
    return _public(a, rec)


def auto(a, args):
    """Whether the secondary takes over by itself, and where the backup judge is (None: only the Monitor decides). Says whether this
    server can use the backup."""
    rec, on, backup = _get(a, args.get('id')), args.get('auto'), args.get('backup')
    if not isinstance(on, bool):
        raise ValueError('auto must be true or false')
    if backup is not None and not (isinstance(backup, dict) and re.fullmatch(r'[0-9a-f]{32}', str(backup.get('account'))) and re.fullmatch(r'[0-9a-f-]{36}', str(backup.get('database')))):
        raise ValueError('Invalid backup judge')
    backup = {k: backup[k] for k in ('account', 'database')} if backup else None
    if on != bool(rec.get('auto')):
        rec = _set(a, rec['id'], told=None)                   # the judge has not heard yet
        a.audit_log('COPY_AUTO', rec['names'][0], {'on': on, 'backup': bool(backup)})
    _set(a, rec['id'], auto=on, backup=backup)
    return {'id': rec['id'], 'auto': on, 'problem': ats_judge.check(a, backup) if backup else None}


def alone(a, args):
    """The primary came back and can ask nobody. A person says that the other server did not take over."""
    rec = _get(a, args.get('id'), 'primary')
    if args.get('confirm') not in rec['names']:
        raise ValueError('Type the name of the service to confirm')
    if allowed(rec):
        return _public(a, rec)
    rec = _set(a, rec['id'], in_step=False, told='known')     # that person's word stands in for the judge's
    _permit(rec, True)
    _engine_up(a, rec)
    _start_services(a, rec)
    a.audit_log('COPY_STARTED_ALONE', rec['names'][0], {})
    return _public(a, _get(a, rec['id']))


def stop(a, args):
    """End a live copy. On the secondary everything of it goes; the primary goes on as before."""
    ident = args.get('id')
    if ident not in read(a):
        return {'id': ident, 'state': 'stopped'}
    rec = _get(a, ident)
    if _moving(a, ident):
        raise Failed('The two servers are changing places right now', 'busy')
    with turn(a, ident, 60):
        if rec['role'] == 'secondary':
            _remove_copy(a, rec)
        else:
            if rec.get('building'):
                _engine_down(a, {'engine': rec['building']})
                shutil.rmtree(rec['building']['data'], ignore_errors=True)
            name = rec['names'][0]
            other = rec.get('peer')
            rec = _set(a, ident, peer=None, sync=False, in_step=False, state='on', building=None, auto=False, backup=None)
            if rec['engine']:
                _engine_up(a, rec)
                _configure(a, rec)
                if other:
                    with contextlib.suppress(pg.PgError), ats_databases.on(rec['engine']), ats_databases.admin(a) as c:
                        c.query('SELECT pg_terminate_backend(active_pid) FROM pg_replication_slots WHERE active AND slot_name <> $1::name', [ats_rewind.SLOT])
                        time.sleep(.5)
                        c.query('SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE slot_name <> $1::name', [ats_rewind.SLOT])
            _link_file(a, lambda c: (c['pg'].pop(ident, None), c['out'].pop(ident, None)))
            for x in rec['names']:
                ats_still.clear(a, ident, x)
                t = ats_balance.shared(a).get(x)
                if t and t.get('role') == 'owner':
                    ats_balance.rekey(a, {'name': x})         # the files the other server had open nothing any more
                    ats_balance.stop(a, {'name': x})
            with ats_move.edit(a) as moves:
                moves.pop(ident, None)
            if not rec['engine']:
                _ungate(a, rec['names'])
                with edit(a) as state:
                    state.pop(ident, None)
            a.audit_log('COPY_STOPPED', name, {'peer': (other or {}).get('name')})
    return {'id': ident, 'state': 'stopped'}


def _remove_copy(a, rec):
    """Delete the secondary's copy. Its databases are not dropped one by one: the whole instance is a copy."""
    ident, e = rec['id'], rec['engine']
    with ats_move.awake(*rec['names']):
        _set(a, ident, state='stopping')                      # the daemon leaves it alone from now on; it may just be starting PostgreSQL again
        for last in (False, False, True):
            try:
                _engine_down(a, rec)
            except Failed:
                if last:
                    raise
            time.sleep(1)
            if not e or not a.check_systemd_active(e['unit']):
                break
        for name in rec['names']:
            if a.db.query('SELECT 1 FROM services WHERE name=?', (name,), fetch_one=True):
                ats_still.clear(a, ident, name)
                with ats_databases.records(a) as c:           # its user is in the instance that goes
                    c.execute('DELETE FROM managed_secrets WHERE service=? AND database_id IN (%s)' % ','.join('?' * len(rec['databases'])), (name, *(d['id'] for d in rec['databases'])))
                runtime.delete(a, {'name': name, 'confirm': name, 'backup_first': False})
            t = ats_balance.shared(a).get(name)
            if t and t.get('role') == 'member':
                ats_balance.leave(a, {'name': name})
        with ats_databases.records(a) as c:
            for d in rec['databases']:
                c.execute('DELETE FROM managed_secrets WHERE database_id=?', (d['id'],))
                c.execute('DELETE FROM managed_databases WHERE id=?', (d['id'],))
        ats_databases.write_state(a)
        if e:
            ats_rewind.forget(a, e)
            shutil.rmtree(e['data'], ignore_errors=True)
            with contextlib.suppress(FileNotFoundError):
                os.unlink(a._unit_path(e['unit']))
        _ungate(a, rec['names'])
        _link_file(a, lambda c: (c['pg'].pop(ident, None), c['out'].pop(ident, None)))
        folder = os.path.join(a.ATS_HOME, 'moves')
        for leaf in os.listdir(folder) if os.path.isdir(folder) else ():
            if leaf.startswith(ident + '.') and not leaf.endswith('.lock'):
                path = os.path.join(folder, leaf)
                shutil.rmtree(path) if os.path.isdir(path) else os.unlink(path)
        with edit(a) as state:
            state.pop(ident, None)
    a.audit_log('COPY_REMOVED', rec['names'][0], {'primary': rec['peer']['name']})


def forget(a, names):
    """The site and its databases are deleted here (after a move): the PostgreSQL they had for themselves is empty and goes too."""
    for ident, rec in read(a).items():
        if set(rec['names']) & set(names) and not rec.get('peer'):
            if rec['engine']:
                _engine_down(a, rec)
                ats_rewind.forget(a, rec['engine'])
                shutil.rmtree(rec['engine']['data'], ignore_errors=True)
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(a._unit_path(rec['engine']['unit']))
            _ungate(a, rec['names'])
            with edit(a) as state:
                state.pop(ident, None)


def _composed(a, name):
    try:
        return ats_still.is_compose(a, name)
    except Exception:                                         # it is not on this server yet
        return False


def _public(a, rec):
    still = {n: ats_still.shown(a, rec['id'], n) for n in rec['names'] if _composed(a, n)}
    out = {k: rec.get(k) for k in ('id', 'names', 'role', 'epoch', 'mode', 'peer', 'state', 'in_step', 'sync', 'files_at', 'error', 'since', 'taken', 'kept', 'auto')}
    out.update(backup=(rec.get('backup') or {}).get('database'), boot=boot(), accounts=[x['account_id'] for x in ats_tunnels.accounts(a._ats_load_config_file())], databases=[d['name'] for d in rec['databases']], waiting=rec['role'] == 'primary' and not allowed(rec), reseed=bool(rec.get('reseed')),
               port=(rec['engine'] or {}).get('port'), still=still)
    with contextlib.suppress(OSError, ValueError), open(permit(rec['id']) + '.json') as stream:
        out['now'] = json.load(stream)
    if rec['role'] == 'primary':                              # what follows only once a minute
        kinds = ats_datamap.records(a)
        out['files'] = [n for n in rec['names'] if (kinds.get(n) or {}).get('kind') == 'files' and n not in still]
    if rec.get('peer'):
        out.update(line=way(rec['peer']['id']), addresses=_addresses())
    return out


def status(a, args):
    return {'sets': [_public(a, rec) for rec in read(a).values()], 'server': _node()['id'] if read(a) else None}


def boot():
    """The same on everything that runs on this machine, containers included: shows whether the Monitor runs here too."""
    with contextlib.suppress(OSError), open('/proc/sys/kernel/random/boot_id') as stream:
        return stream.read().strip()
    return None


def run(a, op, args):
    handlers = {'copy.check': check, 'copy.room.check': room, 'copy.link': link, 'copy.peer': peer, 'copy.reach.check': reach, 'copy.host': link_host, 'copy.offer': offer, 'copy.create': create,
                'copy.switch': switch, 'copy.takeover': takeover, 'copy.mode': mode, 'copy.stop': stop, 'copy.status': status, 'copy.alone': alone, 'copy.aside.delete': delete_aside, 'copy.auto': auto}
    try:
        return handlers[op](a, args)
    except (Failed, ats_databases.DatabaseError, ats_tunnels.TunnelError) as error:
        raise a.ServiceOpError(str(error), error.code) from None
    except pg.PgError as error:
        raise a.ServiceOpError('PostgreSQL: ' + str(error)[:300]) from None
    except (pg.PgUnavailable, pg.PgTimeout) as error:
        raise a.ServiceOpError(str(error)[:300]) from None
