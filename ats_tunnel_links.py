"""Which tunnel keeps this server reachable, what a tunnel change would take offline, and moving routes between tunnels.

A joined server talks to its Monitor over an outbound HTTPS connection (ats_agent.py), which needs no tunnel of its own on the
server. Two things do ride on a tunnel, and resetting that tunnel cuts them for as long as cloudflared takes to come back:

* this server's own address (ats_address.py): the Monitor's second way in while the outbound connection is down;
* on the server that runs the Monitor, the Monitor's own hostname (a route to its local port, 9998 by default). Every server's
  outbound connection goes to that hostname, so resetting that tunnel briefly cuts every server off from the Monitor.

Every new site, port or domain change restarts the tunnel that serves the app (its sites stay up, see ats_steady). Keeping these "server link" routes on a tunnel of
their own (the server tunnel, `server_tunnel` in ATS's config.yml) means app work never restarts it.

Moving routes (tunnels.routes.move) is done so that nothing goes dark: every route is added to the new tunnel first, its DNS
record is pointed at the new tunnel, and only when the new tunnel answers for it is the route removed from the old one. A route
whose DNS record ATS cannot change stays in the old tunnel too, because the record still points there. The answer carries the
arguments that move them back.
"""
import glob
import os
import re
import shlex
import ssl
import time
import urllib.error
import urllib.request

import yaml

import ats_steady
import ats_tunnels as tunnels
from ats_tunnels import TunnelError

MONITOR_PORT = int(os.environ.get('ATS_MONITOR_PORT', '9998'))
SCAN_CONFIG_DIRS = ('/etc/cloudflared', '/root/.cloudflared', '/home/*/.cloudflared', '/usr/local/etc/cloudflared')
SCAN_UNIT_DIRS = ('/etc/systemd/system', '/lib/systemd/system', '/usr/lib/systemd/system')
HOST_RE = re.compile(r'(?=.{1,253}$)([a-z0-9*]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}')


# ── the server tunnel ──────────────────────────────────────────────────────
def server_tunnel_id(a, cfg=None):
    """The tunnel that carries this server's own address: the one chosen in Tunnels, else the default tunnel."""
    cfg = a._ats_load_config_file() if cfg is None else cfg
    listed = tunnels.tunnels(a, cfg)
    wanted = cfg.get('server_tunnel')
    if any(t['id'] == wanted and not t.get('shared') for t in listed):
        return wanted
    return tunnels.default_id(a, cfg, listed)


def server_manager(a):
    return tunnels.manager(a, server_tunnel_id(a))


def address_tunnel(a, address):
    """The tunnel whose config routes this server's address now, else the server tunnel."""
    import ats_address
    for t, service in tunnels.routed_by(a, address):
        if _ours(service, ats_address.PORT):
            return t['id']
    try:
        return server_tunnel_id(a)
    except Exception:
        return None


def _ours(service, port):
    return str(service or '').rstrip('/') in (f'http://localhost:{port}', f'http://127.0.0.1:{port}')


def link_routes(a):
    """[(hostname, what, tunnel id)] for the routes that keep this server (and, on its host, the Monitor) reachable."""
    import ats_address
    import ats_cluster
    address = ats_address.current(ats_cluster.Store())
    found = []
    for t in tunnels.tunnels(a):
        for rule in tunnels.routes_of(t['config']):
            host = str(rule.get('hostname') or '').lower()
            if not host:
                continue
            if address and host == address.lower() and _ours(rule.get('service'), ats_address.PORT):
                found.append((host, 'server', t['id']))
            elif _ours(rule.get('service'), MONITOR_PORT):
                found.append((host, 'monitor', t['id']))
    return found


def carries(a, tunnel_id):
    """What of the server link one tunnel carries: {'server': [hosts], 'monitor': [hosts]}."""
    out = {'server': [], 'monitor': []}
    for host, what, ident in link_routes(a):
        if ident == tunnel_id:
            out[what].append(host)
    return out


def impact(a, tunnel_id):
    """What goes offline while this tunnel is down: its services' addresses, other routes, and any part of the server link."""
    cfg = a._ats_load_config_file()
    t = tunnels.get(a, tunnel_id, cfg)
    default = tunnels.default_id(a, cfg)
    services = [s for s in tunnels.services_on(a, t['id'], default) if not str(s['name']).endswith('(ATS)')]
    link = carries(a, t['id'])
    known = {s['domain'] for s in services} | set(link['server']) | set(link['monitor'])
    others = [r.get('hostname') for r in tunnels.routes_of(t['config']) if r.get('hostname') and r.get('hostname') not in known]
    return {'id': t['id'], 'name': t['name'], 'services': [{'name': s['name'], 'domain': s['domain']} for s in services],
            'server_address': link['server'], 'monitor': link['monitor'], 'other_routes': others,
            'cuts_server_link': bool(link['server'] or link['monitor'])}


def guard(a, t, what, args):
    """Refuse to stop, restart or delete the tunnel that carries the server link without `confirm_server_link: true`."""
    if args.get('confirm_server_link') is True:
        return
    found = impact(a, t['id'])
    parts = []
    if found['monitor']:
        parts.append('the Monitor itself (%s): every server loses its connection to the Monitor until the tunnel is back'
                     % ', '.join(found['monitor']))
    if found['server_address']:
        parts.append("this server's own address (%s), the Monitor's second way in" % ', '.join(found['server_address']))
    if parts:
        raise TunnelError('%s carries %s. Move those routes to a tunnel of their own first (Tunnels > Server link), or '
                          'confirm that you want to %s it anyway.' % (t['name'], ' and '.join(parts), what),
                          'conflict')


def set_server_tunnel(a, args):
    """Make one tunnel the server tunnel and move the server-link routes onto it (new route working before the old one goes)."""
    cfg = a._ats_load_config_file()
    target = tunnels.get(a, args.get('id'), cfg)
    tunnels.not_shared(target, 'Choose another tunnel for the server link')
    before = server_tunnel_id(a, cfg)
    moves = {}
    for host, what, ident in link_routes(a):
        if ident != target['id'] and (what == 'server' or args.get('include_monitor', True)):
            moves.setdefault(ident, []).append(host)
    results = [move(a, {'from': ident, 'to': target['id'], 'hostnames': hosts, 'check': args.get('check', True)})
               for ident, hosts in moves.items()]
    left = [h for r in results for h in r['kept']]
    cfg = a._ats_load_config_file()
    cfg['server_tunnel'] = target['id']
    a._ats_save_config_file(cfg)
    a.audit_log('TUNNEL_SERVER_LINK', 'SYSTEM', {'tunnel': target['id'], 'previous': before, 'moved': [h for r in results for h in r['moved']]})
    return {'server_tunnel': target['id'], 'previous': before, 'moved': [h for r in results for h in r['moved']], 'kept': left,
            'warnings': [w for r in results for w in r['warnings']],
            'undo': {'id': before} if before and before != target['id'] else None}


# ── moving routes between tunnels ──────────────────────────────────────────
def _probe(host, seconds):
    """True when Cloudflare answers for `host` through a running tunnel (anything but its "tunnel not connected" errors)."""
    if os.environ.get('ATS_TUNNEL_PROBE') == 'off':
        return True
    deadline = time.time() + seconds
    while True:
        try:
            request = urllib.request.Request('https://%s/' % host, method='HEAD', headers={'User-Agent': 'ats-tunnel-check'})
            with urllib.request.urlopen(request, timeout=10, context=ssl.create_default_context()):
                return True
        except urllib.error.HTTPError as error:
            if error.code not in (502, 503, 530):        # 530/1033 and 502 are what Cloudflare shows while no tunnel answers
                return True
        except (urllib.error.URLError, OSError, ValueError):
            pass
        if time.time() >= deadline:
            return False
        time.sleep(3)


def _host(rule):
    return str((rule or {}).get('hostname') or '').strip().lower() if isinstance(rule, dict) else ''


def _edit(cf, change):
    """change(ingress) -> bool, written and the tunnel restarted once; a failure puts the old file back (CloudflareManager._change)."""
    with cf.locked():
        cf._change(change)


def move(a, args):
    """Move hostnames from one tunnel to another on this server. Returns what moved, what stayed (and why) and how to undo it.

    Safe to run again with the same arguments after it was cut off at any point: a hostname already only on the new tunnel counts
    as moved, one on both carries on from pointing its DNS record."""
    cfg = a._ats_load_config_file()
    source, target = tunnels.get(a, args.get('from'), cfg), tunnels.get(a, args.get('to'), cfg)
    if source['id'] == target['id']:
        raise TunnelError('Choose two different tunnels')
    for t in (source, target):
        tunnels.not_shared(t, 'Change its routes there')
    hosts = args.get('hostnames')
    if not isinstance(hosts, list) or not hosts or len(hosts) > 200 or not all(isinstance(h, str) and HOST_RE.fullmatch(h.strip().lower()) for h in hosts):
        raise TunnelError('hostnames must be a list of the hostnames to move')
    hosts = list(dict.fromkeys(h.strip().lower() for h in hosts))
    check = args.get('check', True) is not False
    import ats_databases
    gateway = ats_databases.tunnel_user(a)
    if gateway and gateway[0].lower() in hosts:
        raise TunnelError('%s is the address of the databases. Change it in Databases instead.' % gateway[0], 'conflict')
    old_cf, new_cf = tunnels.manager(a, source['id']), tunnels.manager(a, target['id'])
    old_rules = {_host(r): r for r in tunnels.routes_of(old_cf.config_path) if _host(r)}
    new_hosts = {_host(r) for r in tunnels.routes_of(new_cf.config_path) if _host(r)}
    done_before = [h for h in hosts if h not in old_rules and h in new_hosts]          # an earlier run got this far
    missing = [h for h in hosts if h not in old_rules and h not in new_hosts]
    if missing:
        raise TunnelError('%s has no route for %s' % (source['name'], ', '.join(missing)), 'notfound')
    todo = [h for h in hosts if h in old_rules]
    fresh = [h for h in todo if h not in new_hosts]
    clash = [h for h in todo if h in new_hosts and dict(next(r for r in tunnels.routes_of(new_cf.config_path) if _host(r) == h)).get('service')
             != old_rules[h].get('service')]
    if clash:
        raise TunnelError('%s already routes %s somewhere else' % (target['name'], ', '.join(clash)), 'conflict')

    # 1. Into the new tunnel, before its catch-all, with one restart.
    if fresh:
        tunnels._log(a, '▸ Adding %d route(s) to %s...' % (len(fresh), target['name']))

        def add(ingress):
            at = next((i for i, r in enumerate(ingress) if isinstance(r, dict) and not r.get('hostname')), len(ingress))
            ingress[at:at] = [dict(old_rules[h]) for h in fresh]
            return True
        try:
            _edit(new_cf, add)
        except Exception as error:
            raise TunnelError('%s did not take the new routes (%s); nothing was moved.'
                              % (target['name'], (str(error).splitlines() or [type(error).__name__])[0][:200]), 'failed')

    moved, kept, warnings = list(done_before), [], []
    # 2. Point each DNS record at the new tunnel, and check that the new tunnel answers for it.
    tunnels._log(a, '▸ Pointing the DNS records at %s...' % target['name'])
    for host in todo:
        try:
            outcome = new_cf.ensure_dns(host, move=True)
        except Exception as error:
            kept.append(host)
            warnings.append('%s stays on %s: its DNS record could not be changed (%s).'
                            % (host, source['name'], (str(error).splitlines() or [''])[0][:160]))
            continue
        if outcome in (None, 'unmanaged'):
            kept.append(host)
            warnings.append('%s stays on %s: ATS cannot change its DNS record (%s), so it still points there. Point it at %s '
                            'yourself in Cloudflare, then move it again.'
                            % (host, source['name'], 'no Cloudflare token for it' if outcome is None else "its domain is not in the new tunnel's account",
                               target['name']))
            continue
        if check and not _probe(host, 45):
            kept.append(host)
            warnings.append('%s did not answer through %s, so it stays on %s.' % (host, target['name'], source['name']))
            try:
                old_cf.ensure_dns(host, move=True)
            except Exception:
                warnings.append('The DNS record of %s still points at %s: point it back at %s in Cloudflare.' % (host, target['name'], source['name']))
            continue
        moved.append(host)

    # 3. Out of the new tunnel again for what stays, out of the old one for what moved.
    gone = set(moved) - set(done_before)
    try:
        if kept:
            _edit(new_cf, lambda ingress: _drop(ingress, set(kept)))
        if gone:
            tunnels._log(a, '▸ Removing the moved routes from %s...' % source['name'])
            _edit(old_cf, lambda ingress: _drop(ingress, gone))
    except Exception as error:
        warnings.append('The routes were moved, but a tunnel config could not be tidied (%s). Run the move again to finish it.'
                        % (str(error).splitlines() or [''])[0][:160])

    # 4. Services now belong to the new tunnel.
    for row in a.db.query('SELECT name,domain FROM services', fetch_all=True) or []:
        if str(row['domain']).lower() in moved:
            a.db.query('UPDATE services SET tunnel=? WHERE name=?', (target['id'], row['name']))
    a.audit_log('TUNNEL_ROUTES_MOVED', 'SYSTEM', {'from': source['id'], 'to': target['id'], 'moved': moved, 'kept': kept})
    return {'from': source['id'], 'to': target['id'], 'moved': moved, 'kept': kept, 'warnings': warnings,
            'undo': {'from': target['id'], 'to': source['id'], 'hostnames': moved} if moved else None}


def _drop(ingress, hosts):
    left = [r for r in ingress if _host(r) not in hosts]
    changed = len(left) != len(ingress)
    ingress[:] = left
    return changed


# ── tunnels on this server that are not in the list yet ────────────────────
def _unit_files():
    dirs = os.environ.get('ATS_TUNNEL_SCAN_UNITS')
    found = []
    for directory in (dirs.split(':') if dirs else SCAN_UNIT_DIRS):
        found += sorted(glob.glob(os.path.join(directory, '*.service')))
    return found


def _config_files():
    dirs = os.environ.get('ATS_TUNNEL_SCAN_CONFIGS')
    found = []
    for pattern in (dirs.split(':') if dirs else SCAN_CONFIG_DIRS):
        for directory in glob.glob(pattern):
            found += sorted(glob.glob(os.path.join(directory, '*.yml')) + glob.glob(os.path.join(directory, '*.yaml')))
    return found


def _exec_start(path):
    try:
        with open(path) as stream:
            text = stream.read(65536)
    except OSError:
        return None
    for line in text.splitlines():
        if line.strip().startswith('ExecStart=') and 'cloudflared' in line:
            try:
                return shlex.split(line.split('=', 1)[1].lstrip('-@+!'))
            except ValueError:
                return None
    return None


def discover(a):
    """Tunnels that run (or could run) on this server but are not in the list: [{config, service, tunnel, routes, remote, active}]."""
    listed = tunnels.tunnels(a)
    known_configs = {os.path.realpath(t['config']) for t in listed}
    known_ids = {t['id'] for t in listed}
    known_units = {t['service'] for t in listed}
    found, seen = [], set()
    for unit_path in _unit_files():
        argv = _exec_start(unit_path)
        if not argv:
            continue
        unit = os.path.basename(unit_path)[:-len('.service')]
        if unit in known_units or ats_steady.MARK in unit:
            continue
        config = None
        for i, word in enumerate(argv):
            if word == '--config' and i + 1 < len(argv):
                config = argv[i + 1]
            elif word.startswith('--config='):
                config = word.split('=', 1)[1]
        remote = '--token' in argv or any(w.startswith('--token=') for w in argv) or 'TUNNEL_TOKEN' in ' '.join(argv)
        if not config and not remote:
            config = os.path.join(tunnels.tunnel_dir(), 'config.yml')
        if config and os.path.realpath(config) in known_configs:
            continue
        key = tunnels.read_tunnel_id(config) if config else None
        if key and (key.lower() if tunnels.UUID_RE.fullmatch(key) else key) in known_ids:
            continue
        seen.add(os.path.realpath(config) if config else unit)
        found.append({'service': unit, 'config': config, 'tunnel': key, 'remote': remote,
                      'routes': [r.get('hostname') for r in tunnels.routes_of(config) if r.get('hostname')] if config else [],
                      'active': bool(a.check_systemd_active(unit))})
    for config in _config_files():
        real = os.path.realpath(config)
        key = tunnels.read_tunnel_id(config)
        if not key or real in known_configs or real in seen or (key.lower() if tunnels.UUID_RE.fullmatch(key) else key) in known_ids:
            continue
        seen.add(real)
        found.append({'service': None, 'config': config, 'tunnel': key, 'remote': False,
                      'routes': [r.get('hostname') for r in tunnels.routes_of(config) if r.get('hostname')], 'active': False})
    return found




LINK_OPS = {'tunnels.impact', 'tunnels.server', 'tunnels.routes.move', 'tunnels.discover'}


def run(a, op, args):
    try:
        if op == 'tunnels.impact':
            return impact(a, args.get('id'))
        if op == 'tunnels.discover':
            return {'found': discover(a)}
        import ats_manage_runtime as runtime
        with runtime.global_lock(a):
            return (set_server_tunnel if op == 'tunnels.server' else move)(a, args)
    except TunnelError as error:
        raise a.ServiceOpError(str(error), error.code) from None
