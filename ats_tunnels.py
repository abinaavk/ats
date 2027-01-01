"""Cloudflare accounts and tunnels for this ATS server: add accounts, create as many tunnels as you like, pick one per service.

Before this module a server had exactly one tunnel: the config file and systemd unit named in Settings (cloudflare_config,
cloudflared_service). That still works unchanged. The registry below lives in ATS's own root-only config.yml:

    cloudflare_accounts:   [{id, label, account_id, account_name, token, zones, added_at}]
    tunnels:               [{id, name, account, config, service, created_by_ats}]
    default_tunnel:        <tunnel id>

* Until something is changed here, the existing config file appears as one tunnel named "default" (not created by ATS, no
  account), and services keep using it. The first change writes the registry, with that tunnel in it.
* A tunnel created here is a locally managed Cloudflare tunnel, made through the Cloudflare API with an API token, so no
  `cloudflared tunnel login` or browser is needed. ATS writes its credentials file (root only, 0600), a config file with just
  a catch-all rule, and a systemd unit `cloudflared-ats-<first 8 of the ID>.service`, then starts it.
* Each service records the tunnel it is served by (services.tunnel). A service with none uses the default tunnel. Changing
  the default first pins those services to the old one, so no service ever moves without being asked to.
* Tokens are never returned by any operation, logged or put on a command line; only their last four characters are shown.
  A token needs Account > Cloudflare Tunnel > Edit, plus Zone > Zone > Read and Zone > DNS > Edit to create DNS records.
  Different tunnels can belong to different Cloudflare accounts; a tunnel's DNS records are made with its own account's token,
  in that account's zones (Cloudflare only routes a tunnel hostname from a zone in the tunnel's own account).
* A tunnel ATS did not create (the old one, or one adopted with tunnels.adopt) is never deleted in Cloudflare or on disk:
  deleting it here only forgets it.
"""
import base64
import json
import os
import re
import secrets
import shutil
import subprocess
import time

import yaml

import ats_dns

NAME_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}')          # a tunnel name: also its name in Cloudflare
LABEL_RE = re.compile(r'[^\x00-\x1f\x7f]{1,60}')
ACCOUNT_RE = re.compile(r'[0-9a-f]{32}')
LOCAL_ID_RE = re.compile(r'[0-9a-f]{8}')
KEY_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}')             # a tunnel's key: its UUID, or the name in an older config
UNIT_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}')
UUID_RE = ats_dns.UUID_RE
TUNNEL_NEED = 'Account > Cloudflare Tunnel > Edit for the account (and Zone > Zone > Read, Zone > DNS > Edit for DNS records)'
ACTIONS = ('start', 'stop', 'restart')
OPS = {'cloudflare.accounts.list', 'cloudflare.accounts.check', 'cloudflare.accounts.add', 'cloudflare.accounts.update',
       'cloudflare.accounts.remove', 'cloudflare.accounts.refresh', 'tunnels.list', 'tunnels.get', 'tunnels.create',
       'tunnels.adopt', 'tunnels.rename', 'tunnels.default', 'tunnels.action', 'tunnels.delete', 'tunnels.setup', 'tunnels.account',
       'tunnels.impact', 'tunnels.server', 'tunnels.routes.move', 'tunnels.discover'}


class TunnelError(Exception):
    def __init__(self, message, code='validation'):
        super().__init__(message)
        self.code = code


# ── where things live ─────────────────────────────────────────────────────
def tunnel_dir():
    return os.environ.get('ATS_TUNNEL_DIR') or '/etc/cloudflared'


def unit_dir(a):
    return os.path.dirname(a._unit_path('x')) if hasattr(a, '_unit_path') else '/etc/systemd/system'


def cloudflared_binary():
    chosen = os.environ.get('ATS_CLOUDFLARED_BIN')
    if chosen:
        return chosen if os.path.isfile(chosen) and os.access(chosen, os.X_OK) else None
    found = shutil.which('cloudflared')
    return os.path.realpath(found) if found else None


def _log(a, message, level='info'):
    getattr(a, 'api_log', lambda *x: None)(message, level)


def _step(a, name):
    titles = {'cloudflare': 'Talking to Cloudflare', 'files': 'Writing the tunnel files', 'start': 'Starting the tunnel',
              'stop': 'Stopping the tunnel', 'dns': 'Removing its DNS records'}
    _log(a, '▸ ' + titles.get(name, name) + '...')


# ── registry ──────────────────────────────────────────────────────────────
def read_tunnel_id(path):
    try:
        with open(path) as stream:
            config = yaml.safe_load(stream)
    except (OSError, yaml.YAMLError):
        return None
    value = str(config.get('tunnel') or '') if isinstance(config, dict) else ''
    if not UUID_RE.fullmatch(value):                       # `tunnel: my-name`: its credentials file tells which one that is
        value = ats_dns.tunnel_uuid(config) or value
    return value if KEY_RE.fullmatch(value) else None


def _legacy(a, cfg):
    """The tunnel from Settings, as it was before the registry existed. None when its config file does not exist."""
    path = cfg.get('cloudflare_config') or getattr(a, 'CLOUDFLARE_CONFIG', None)
    if not path or not os.path.exists(path):
        return None
    key = read_tunnel_id(path) or 'default'
    return {'id': key.lower() if UUID_RE.fullmatch(key) else key, 'name': 'default', 'account': None, 'config': path,
            'service': cfg.get('cloudflared_service') or getattr(a, 'CLOUDFLARED_SERVICE', 'cloudflared'), 'created_by_ats': False}


def not_shared(t, what):
    """A load-balanced site's tunnel is run by ats_balance.py: changing it by hand would fight the health checks or cut a server off."""
    if t.get('shared'):
        raise TunnelError('%s is the shared tunnel of the load-balanced site %s. %s in Monitor > Settings > Load balancing.'
                          % (t['name'], t.get('balanced'), what), 'conflict')


def accounts(cfg):
    return [dict(x) for x in cfg.get('cloudflare_accounts') or [] if isinstance(x, dict) and LOCAL_ID_RE.fullmatch(str(x.get('id', '')))]


def tunnels(a, cfg=None):
    cfg = a._ats_load_config_file() if cfg is None else cfg
    if isinstance(cfg.get('tunnels'), list):
        return [dict(t) for t in cfg['tunnels'] if isinstance(t, dict) and KEY_RE.fullmatch(str(t.get('id', '')))]
    legacy = _legacy(a, cfg)
    return [legacy] if legacy else []


def default_id(a, cfg=None, listed=None):
    cfg = a._ats_load_config_file() if cfg is None else cfg
    listed = tunnels(a, cfg) if listed is None else listed
    wanted = cfg.get('default_tunnel')
    # A load-balanced site's own tunnel (ats_balance.py) is never the one new services use.
    listed = [t for t in listed if not t.get('shared')]
    if any(t['id'] == wanted for t in listed):
        return wanted
    return listed[0]['id'] if listed else None


def get(a, ident=None, cfg=None):
    cfg = a._ats_load_config_file() if cfg is None else cfg
    listed = tunnels(a, cfg)
    if not listed:
        raise TunnelError('This server has no Cloudflare tunnel yet. Set one up in Tunnels (Monitor: Settings > This server > Tunnels, '
                          'or run sudo python3 app.py and choose T).', 'not_configured')
    ident = ident or default_id(a, cfg, listed)
    found = next((t for t in listed if t['id'] == ident or t['name'] == ident), None)
    if found is None:
        raise TunnelError('There is no tunnel %r on this server' % str(ident)[:64], 'notfound')
    return found


def _save(a, cfg, accounts_list=None, tunnels_list=None, default=None):
    """Write the registry and keep Settings' single-tunnel fields pointing at the default tunnel, so everything that still
    reads them (diagnostics, server setup) sees the default one."""
    if accounts_list is not None:
        cfg['cloudflare_accounts'] = accounts_list
    if tunnels_list is not None:
        cfg['tunnels'] = tunnels_list
    listed = tunnels(a, cfg)
    chosen = default if default is not None else default_id(a, cfg, listed)
    if chosen:
        cfg['default_tunnel'] = chosen
        main = next(t for t in listed if t['id'] == chosen)
        cfg['cloudflare_config'], cfg['cloudflared_service'] = main['config'], main['service']
    else:
        cfg.pop('default_tunnel', None)
    a._ats_save_config_file(cfg)
    if chosen:
        a.CLOUDFLARE_CONFIG, a.CLOUDFLARED_SERVICE = main['config'], main['service']
        a.cloudflare = a.CloudflareManager(main['config'], main['service'], main)


def materialized(a, cfg):
    """The registry as it is about to be changed: the old single tunnel is written into it the first time."""
    return accounts(cfg), tunnels(a, cfg)


# ── managers (route editing, restarts, DNS) for one tunnel ────────────────
def manager(a, ident=None):
    t = get(a, ident)
    current = getattr(a, 'cloudflare', None)
    if current is not None and getattr(current, 'config_path', None) == t['config']:
        current.tunnel = t                     # the default tunnel's manager stays the same object everything else uses
        if getattr(current, 'service_name', None) is None and t['service'] != getattr(a, 'CLOUDFLARED_SERVICE', None):
            current.service_name = t['service']
        return current
    return a.CloudflareManager(t['config'], t['service'], t)


def for_service(a, s):
    """The manager for the tunnel that serves service row `s` (its own, or the default one when it has none)."""
    ident = (s or {}).get('tunnel') if hasattr(s, 'get') else None
    if not ident:
        try:
            return manager(a)
        except TunnelError:
            return a.cloudflare               # no registry and no config file: the old behaviour (and its errors) unchanged
    return manager(a, ident)


def dns_credentials(a, cf):
    """(token, account_id) for DNS records of the tunnel `cf` manages: its account's token, or (None, None) for the DNS token
    from Settings."""
    cfg = a._ats_load_config_file()
    t = cf.tunnel or next((x for x in tunnels(a, cfg) if x['config'] == cf.config_path), None)
    if t and t.get('account'):
        account = next((x for x in accounts(cfg) if x['id'] == t['account']), None)
        if account and account.get('token'):
            return account['token'], account.get('account_id')
    return None, None


def target_of(t):
    key = read_tunnel_id(t['config']) or t['id']
    return key.lower() + '.cfargotunnel.com' if UUID_RE.fullmatch(key) else None


def other_targets(a, config_path):
    return {x for x in (target_of(t) for t in tunnels(a) if t['config'] != config_path) if x}


def routes_of(path):
    try:
        with open(path) as stream:
            config = yaml.safe_load(stream) or {}
    except (OSError, yaml.YAMLError):
        return []
    return [r for r in config.get('ingress') or [] if isinstance(r, dict)] if isinstance(config, dict) else []


def routed_by(a, domain, exclude=None):
    """[(tunnel, service)] for each other tunnel on this server whose config routes `domain`."""
    wanted = (domain or '').strip().lower()
    found = []
    for t in tunnels(a):
        if exclude and t['id'] == exclude:
            continue
        for rule in routes_of(t['config']):
            if str(rule.get('hostname') or '').strip().lower() == wanted:
                found.append((t, str(rule.get('service') or '')))
    return found


def ensure_hostname_free(a, domain, tunnel_id, port=None):
    """Refuse a hostname another tunnel on this server already serves: two tunnels for one name means one of them never gets it."""
    for t, service in routed_by(a, domain, exclude=tunnel_id):
        raise ValueError(f"{domain} is already routed by the tunnel {t['name']} on this server (to {service or 'an unnamed service'}). "
                         "Remove it there first, or move that service to this tunnel.")


def leftover_routes(a, s, own_config):
    """Managers of other tunnels here that still send this service's hostname to its port: a service that changed tunnels keeps
    its old route while the DNS record still points at the old tunnel."""
    import ats_gate
    wanted = {'http://localhost:%s' % s['port'], 'http://127.0.0.1:%s' % s['port']}
    return [manager(a, t['id']) for t, target in routed_by(a, s['domain'])
            if os.path.realpath(t['config']) != os.path.realpath(own_config) and (target in wanted or ats_gate.leads_here(a, target))]


def services_on(a, ident, default):
    rows = [dict(r) for r in a.db.query('SELECT name,domain,tunnel FROM services ORDER BY name', fetch_all=True) or []]
    import ats_databases
    gateway = ats_databases.tunnel_user(a)               # the databases' address is served by a tunnel too, like a service
    if gateway:
        rows.append({'name': 'databases (ATS)', 'domain': gateway[0], 'tunnel': gateway[1]})
    import ats_address
    import ats_cluster
    address = ats_address.current(ats_cluster.Store())   # and so is this server's own
    if address:
        import ats_tunnel_links
        rows.append({'name': 'this server (ATS)', 'domain': address, 'tunnel': ats_tunnel_links.address_tunnel(a, address)})
    return [r for r in rows if (r['tunnel'] or default) == ident]


# ── Cloudflare API ────────────────────────────────────────────────────────
def _api(token):
    return ats_dns.Client(token, None, need=TUNNEL_NEED)


def _call(client, *args, **kwargs):
    try:
        return client.call(*args, **kwargs)
    except ats_dns.DnsError as error:
        raise TunnelError(str(error), 'failed') from None


def _public_account(a, account, listed):
    token = account.get('token') or ''
    return {'id': account['id'], 'label': account.get('label') or account.get('account_name') or account['id'],
            'account_id': account.get('account_id'), 'account_name': account.get('account_name'),
            'token_hint': ('…' + token[-4:]) if token else '', 'zones': list(account.get('zones') or [])[:200],
            'added_at': account.get('added_at'), 'tunnels': sum(1 for t in listed if t.get('account') == account['id'])}


def check_token(token, account_id=None):
    """The Cloudflare accounts a token can manage tunnels in: [{id, name}]."""
    try:
        token = ats_dns.validate_token(token)
    except ValueError as error:
        raise TunnelError(str(error)) from None
    client = _api(token)
    found, refused, answered = {}, None, False
    # A token limited to tunnels and DNS may not be allowed to list accounts (or gets an empty list), though it works in one:
    # the domains it can see name their account too.
    for path, pick in (('/accounts', lambda x: x), ('/zones', lambda x: x.get('account'))):
        try:
            for page in range(1, 6):
                body = client.call('GET', path, {'per_page': 50, 'page': page})
                answered = True
                for item in body.get('result') or []:
                    account = pick(item) if isinstance(item, dict) else None
                    if isinstance(account, dict) and ACCOUNT_RE.fullmatch(str(account.get('id', ''))):
                        found.setdefault(str(account['id']), str(account.get('name') or '')[:100])
                if page >= int((body.get('result_info') or {}).get('total_pages') or 1):
                    break
        except ats_dns.DnsRefused as error:
            refused = refused or error
        except ats_dns.DnsError as error:
            raise TunnelError(str(error), 'failed') from None
        if found:
            break
    if not found and isinstance(account_id, str) and ACCOUNT_RE.fullmatch(account_id):
        return token, [{'id': account_id, 'name': ''}]     # the caller proves it by listing that account's tunnels
    if not found:
        if refused and refused.invalid and not answered:
            raise TunnelError(str(refused), 'failed')             # the token itself is wrong: an account ID would not help
        # 'denied' asks for the account ID (Monitor and command line): a token refused for both lists may still be good for the
        # tunnels of one account.
        raise TunnelError(('The token works but does not show which Cloudflare account it belongs to. Create it with ' + TUNNEL_NEED if answered else str(refused).rstrip('.')) +
                          ', or give the account ID as well (the 32 characters after dash.cloudflare.com/ in your browser).', 'denied')
    return token, [{'id': key, 'name': name} for key, name in found.items()]


def _zones(client, account_id):
    names = []
    for page in range(1, 11):
        body = client.call('GET', '/zones', {'per_page': 50, 'page': page, 'account.id': account_id})
        names += [str(z['name']).lower() for z in body.get('result') or [] if isinstance(z, dict) and z.get('name')]
        if page >= int((body.get('result_info') or {}).get('total_pages') or 1):
            break
    return sorted(set(names))


def _probe(token, account_id):
    """Prove the token can list this account's tunnels; read its zones when it may. Returns (zones, warning)."""
    client = _api(token)
    _call(client, 'GET', '/accounts/%s/cfd_tunnel' % account_id, {'per_page': 1, 'is_deleted': 'false'})
    try:
        return _zones(client, account_id), None
    except ats_dns.DnsError as error:
        return [], ('The token cannot list this account\'s domains (%s), so ATS will not create DNS records for its tunnels. '
                    'Add Zone > Zone > Read and Zone > DNS > Edit to the token to have them made for you.' % str(error)[:160])


def cloud_status(token, account_id, tunnel_id):
    body = _call(_api(token), 'GET', '/accounts/%s/cfd_tunnel/%s' % (account_id, tunnel_id))
    result = body.get('result') or {}
    connections = [c for c in result.get('connections') or [] if isinstance(c, dict)]
    # Cloudflare still answers for a tunnel deleted in its dashboard; only this field tells.
    status = 'deleted' if result.get('deleted_at') else str(result.get('status') or 'unknown')[:20]
    return {'status': status, 'name': str(result.get('name') or '')[:64],
            'connections': len(connections), 'locations': sorted({str(c.get('colo_name') or '')[:16] for c in connections if c.get('colo_name')})}


# ── views ─────────────────────────────────────────────────────────────────
def view(a, t, cfg, default, with_status=False):
    acct = next((x for x in accounts(cfg) if x['id'] == t.get('account')), None)
    routes = routes_of(t['config'])
    services = {s['domain']: s['name'] for s in services_on(a, t['id'], default)}
    out = {'id': t['id'], 'name': t['name'], 'default': t['id'] == default, 'config': t['config'], 'service': t['service'],
           'created_by_ats': bool(t.get('created_by_ats')), 'config_exists': os.path.isfile(t['config']),
           'active': bool(a.check_systemd_active(t['service'])), 'shared': bool(t.get('shared')), 'balanced': t.get('balanced'),
           'account': {'id': acct['id'], 'label': acct.get('label') or acct.get('account_name')} if acct else None,
           'account_missing': bool(t.get('account')) and acct is None,
           'routes': [{'hostname': r.get('hostname'), 'service': r.get('service'), 'owner': services.get(r.get('hostname'))} for r in routes if r.get('hostname')],
           'services': sorted(services.values())}
    import ats_tunnel_links
    link = ats_tunnel_links.carries(a, t['id'])
    out['server_link'] = {'server_tunnel': t['id'] == ats_tunnel_links.server_tunnel_id(a, cfg), 'server_address': link['server'],
                          'monitor': link['monitor']}
    for route in out['routes']:
        if route['hostname'] in link['monitor']:
            route['owner'] = 'the Monitor (this server)'
    if with_status and acct and acct.get('token') and UUID_RE.fullmatch(t['id']):
        try:
            out['cloud'] = cloud_status(acct['token'], acct['account_id'], t['id'])
        except TunnelError as error:
            out['cloud'] = {'error': str(error)[:240]}
    return out


def listing(a, with_status=False):
    cfg = a._ats_load_config_file()
    listed = tunnels(a, cfg)
    default = default_id(a, cfg, listed)
    import ats_tunnel_links
    try:
        found = ats_tunnel_links.discover(a)
    except Exception as error:                            # an odd file somewhere must not hide the tunnels that are listed
        a.logger.warning('Looking for other tunnels failed: %s', error)
        found = []
    return {'tunnels': [view(a, t, cfg, default, with_status) for t in listed], 'default': default, 'found': found,
            'server_tunnel': ats_tunnel_links.server_tunnel_id(a, cfg) if listed else None,
            'accounts': [_public_account(a, x, listed) for x in accounts(cfg)],
            'cloudflared': bool(cloudflared_binary()), 'setup_needed': not listed,
            'legacy_dns_token': bool(cfg.get('cloudflare_api_token'))}


# ── files a created tunnel needs ──────────────────────────────────────────
def _atomic(path, text, mode):
    directory = os.path.dirname(path)
    os.makedirs(directory, mode=0o755, exist_ok=True)
    temporary = os.path.join(directory, '.ats-%s' % secrets.token_hex(6))
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, 'w') as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def unit_text(name, binary, config):
    return f"""[Unit]
Description=Cloudflare Tunnel {name} (managed by ATS)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=notify
ExecStart={binary} --no-autoupdate --config {config} tunnel run
Restart=always
RestartSec=5s
TimeoutStartSec=45s
TimeoutStopSec=35s
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
"""


def _validate_config(path):
    binary = cloudflared_binary()
    if not binary:
        return
    result = subprocess.run([binary, 'tunnel', '--config', path, 'ingress', 'validate'], capture_output=True, text=True, timeout=30,
                            stdin=subprocess.DEVNULL)
    if result.returncode:
        lines = [x for x in (result.stderr or result.stdout or '').splitlines() if x.strip()]
        raise TunnelError('cloudflared rejected the new tunnel config: ' + (lines[-1][:240] if lines else 'validation failed'), 'failed')


def _wait_active(a, unit, seconds=20):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if a.check_systemd_active(unit):
            return True
        time.sleep(0.5)
    return bool(a.check_systemd_active(unit))


# ── operations ────────────────────────────────────────────────────────────
def _label(value, fallback):
    value = (value if isinstance(value, str) else '').strip() or fallback
    if not LABEL_RE.fullmatch(value):
        raise TunnelError('A label is 1 to 60 printable characters')
    return value


def _own_label(name):
    """The label an account gets when none is typed: its name in Cloudflare, which can be longer than a label may be."""
    return re.sub(r'[\x00-\x1f\x7f]', '', str(name or '')).strip()[:60].strip() or 'Cloudflare account'


def _name(value):
    value = value.strip() if isinstance(value, str) else ''
    if not NAME_RE.fullmatch(value):
        raise TunnelError('A tunnel name is 1 to 64 letters, digits, dots, dashes or underscores, starting with a letter or digit')
    return value


def add_account(a, args):
    wanted = args.get('account_id')
    token, found = check_token(args.get('token'), wanted)
    if wanted:
        chosen = next((x for x in found if x['id'] == wanted), None)
        if chosen is None:
            raise TunnelError('That token cannot see the chosen account', 'validation')
    elif len(found) == 1:
        chosen = found[0]
    else:
        raise TunnelError('This token can see %d Cloudflare accounts; choose one (account_id): %s'
                          % (len(found), ', '.join('%s (%s)' % (x['name'], x['id']) for x in found[:10])), 'validation')
    zones, warning = _probe(token, chosen['id'])
    cfg = a._ats_load_config_file()
    listed_accounts, listed = materialized(a, cfg)
    existing = next((x for x in listed_accounts if x.get('account_id') == chosen['id']), None)
    if existing:
        existing.update(token=token, account_name=chosen['name'] or existing.get('account_name'), zones=zones, label=_label(args.get('label'), existing.get('label') or _own_label(chosen['name'])))
        record = existing
    else:
        record = {'id': secrets.token_hex(4), 'label': _label(args.get('label'), _own_label(chosen['name'])),
                  'account_id': chosen['id'], 'account_name': chosen['name'], 'token': token, 'zones': zones, 'added_at': int(time.time())}
        while any(x['id'] == record['id'] for x in listed_accounts):
            record['id'] = secrets.token_hex(4)
        listed_accounts.append(record)
    _save(a, cfg, listed_accounts, listed)
    a.audit_log('CLOUDFLARE_ACCOUNT_SAVED', 'SYSTEM', {'account': record['id'], 'zones': len(zones), 'replaced': bool(existing)})
    return dict(_public_account(a, record, listed), warnings=[warning] if warning else [])


def update_account(a, args):
    cfg = a._ats_load_config_file()
    listed_accounts, listed = materialized(a, cfg)
    record = next((x for x in listed_accounts if x['id'] == args.get('id')), None)
    if record is None:
        raise TunnelError('There is no such Cloudflare account here', 'notfound')
    warnings = []
    if 'token' in args:
        token, found = check_token(args.get('token'), record['account_id'])
        if not any(x['id'] == record['account_id'] for x in found):
            raise TunnelError('That token cannot see this account (%s)' % record.get('account_name'), 'validation')
        record['zones'], warning = _probe(token, record['account_id'])
        record['token'] = token
        warnings += [warning] if warning else []
    if 'label' in args:
        record['label'] = _label(args.get('label'), record.get('label'))
    _save(a, cfg, listed_accounts, listed)
    a.audit_log('CLOUDFLARE_ACCOUNT_UPDATED', 'SYSTEM', {'account': record['id'], 'fields': sorted(set(args) - {'id'})})
    return dict(_public_account(a, record, listed), warnings=warnings)


def refresh_account(a, args):
    cfg = a._ats_load_config_file()
    listed_accounts, listed = materialized(a, cfg)
    record = next((x for x in listed_accounts if x['id'] == args.get('id')), None)
    if record is None:
        raise TunnelError('There is no such Cloudflare account here', 'notfound')
    record['zones'], warning = _probe(record['token'], record['account_id'])
    _save(a, cfg, listed_accounts, listed)
    return dict(_public_account(a, record, listed), warnings=[warning] if warning else [])


def remove_account(a, args):
    cfg = a._ats_load_config_file()
    listed_accounts, listed = materialized(a, cfg)
    record = next((x for x in listed_accounts if x['id'] == args.get('id')), None)
    if record is None:
        raise TunnelError('There is no such Cloudflare account here', 'notfound')
    using = [t['name'] for t in listed if t.get('account') == record['id']]
    if using and args.get('force') is not True:
        raise TunnelError('These tunnels belong to this account: %s. They keep running without it, but ATS can no longer make DNS '
                          'records for them, show their status or delete them in Cloudflare. Remove it anyway with force.' % ', '.join(using), 'conflict')
    for t in listed:
        if t.get('account') == record['id']:
            t['account'] = None
    listed_accounts = [x for x in listed_accounts if x['id'] != record['id']]
    _save(a, cfg, listed_accounts, listed)
    a.audit_log('CLOUDFLARE_ACCOUNT_REMOVED', 'SYSTEM', {'account': record['id'], 'tunnels': len(using)})
    return {'removed': record['id'], 'tunnels_without_account': using}


def create(a, args):
    """Create a tunnel in Cloudflare and run it on this server. Every step is undone if a later one fails."""
    name = _name(args.get('name'))
    binary = cloudflared_binary()
    if not binary:
        raise TunnelError('cloudflared is not installed on this server. Install it first (Monitor: Tunnels > Install cloudflared, or from '
                          'https://pkg.cloudflare.com), then try again.', 'unsupported')
    cfg = a._ats_load_config_file()
    listed_accounts, listed = materialized(a, cfg)
    if any(t['name'].lower() == name.lower() for t in listed):
        raise TunnelError('This server already has a tunnel named %s' % name, 'conflict')
    account = next((x for x in listed_accounts if x['id'] == args.get('account')), None)
    if account is None:
        raise TunnelError('Choose one of the Cloudflare accounts added here (add one with its API token first)', 'validation')
    make_default = args.get('default')
    if make_default is not None and not isinstance(make_default, bool):
        raise TunnelError('default must be true or false')
    secret = base64.b64encode(secrets.token_bytes(32)).decode()
    client = _api(account['token'])
    _log(a, '▸ Creating the tunnel %s in Cloudflare...' % name)
    body = _call(client, 'POST', '/accounts/%s/cfd_tunnel' % account['account_id'],
                 body={'name': name, 'config_src': 'local', 'tunnel_secret': secret})
    tunnel_id = str((body.get('result') or {}).get('id') or '').lower()
    if not UUID_RE.fullmatch(tunnel_id):
        raise TunnelError('Cloudflare did not return a tunnel ID', 'failed')
    short = tunnel_id[:8]
    credentials = os.path.join(tunnel_dir(), tunnel_id + '.json')
    config = os.path.join(tunnel_dir(), 'ats-%s.yml' % short)
    unit = 'cloudflared-ats-%s' % short
    unit_path = os.path.join(unit_dir(a), unit + '.service')
    made = []
    try:
        _step(a, 'files')
        for path in (credentials, config, unit_path):
            if os.path.lexists(path):
                raise TunnelError('%s already exists; ATS will not overwrite it' % path, 'conflict')
        _atomic(credentials, json.dumps({'AccountTag': account['account_id'], 'TunnelSecret': secret, 'TunnelID': tunnel_id}), 0o600)
        made.append(credentials)
        _atomic(config, yaml.safe_dump({'tunnel': tunnel_id, 'credentials-file': credentials,
                                        'ingress': [{'service': 'http_status:404'}]}, sort_keys=False), 0o600)
        made.append(config)
        _validate_config(config)
        _atomic(unit_path, unit_text(name, binary, config), 0o644)
        made.append(unit_path)
        _log(a, '▸ Starting %s...' % unit)
        a.run_root(['systemctl', 'daemon-reload'])
        a.run_root(['systemctl', 'enable', '--now', unit])
        if not _wait_active(a, unit):
            raise TunnelError('%s did not start. Its log: journalctl -u %s' % (unit, unit), 'failed')
        entry = {'id': tunnel_id, 'name': name, 'account': account['id'], 'config': config, 'service': unit, 'created_by_ats': True}
        listed.append(entry)
        default = tunnel_id if (make_default or len(listed) == 1) else None
        if default and len(listed) > 1:
            _pin_services(a, default_id(a, cfg, listed[:-1]))
        _save(a, cfg, listed_accounts, listed, default)
    except BaseException as error:
        _log(a, 'Undoing the tunnel: %s' % str(error)[:200], 'warn')
        if unit_path in made:
            for command in (['systemctl', 'disable', '--now', unit], ['systemctl', 'daemon-reload']):
                try:
                    a.run_root(command)
                except Exception:
                    pass
        for path in reversed(made):
            try:
                os.unlink(path)
            except OSError:
                pass
        try:
            client.call('DELETE', '/accounts/%s/cfd_tunnel/%s' % (account['account_id'], tunnel_id))
        except Exception:
            _log(a, 'The tunnel %s could not be removed from Cloudflare again; delete it in the Cloudflare dashboard.' % name, 'warn')
        raise
    a.audit_log('TUNNEL_CREATED', 'SYSTEM', {'tunnel': tunnel_id, 'name': name, 'account': account['id']})
    fresh = a._ats_load_config_file()
    return view(a, entry, fresh, default_id(a, fresh))


def adopt(a, args):
    """Add a tunnel that already runs on this server (its config file and systemd unit) without changing it."""
    path = args.get('config')
    if not isinstance(path, str) or not path.startswith('/') or '\0' in path or '\n' in path:
        raise TunnelError('Give the absolute path of the tunnel\'s config file')
    path = os.path.normpath(path)
    key = read_tunnel_id(path)
    if not key:
        raise TunnelError("%s is not a tunnel config with a 'tunnel: <id>' line" % path)
    unit = args.get('service')
    if not isinstance(unit, str) or not UNIT_RE.fullmatch(unit.removesuffix('.service')):
        raise TunnelError('Give the systemd unit that runs this tunnel (for example cloudflared)')
    unit = unit.removesuffix('.service')
    cfg = a._ats_load_config_file()
    listed_accounts, listed = materialized(a, cfg)
    key = key.lower() if UUID_RE.fullmatch(key) else key
    name = _name(args.get('name') or ('default' if not listed else key[:8]))
    for t in listed:
        if t['id'] == key or os.path.normpath(t['config']) == path:
            raise TunnelError('That tunnel is already set up here, as %s' % t['name'], 'conflict')
        if t['name'].lower() == name.lower():
            raise TunnelError('This server already has a tunnel named %s' % name, 'conflict')
    account = args.get('account')
    if account and not any(x['id'] == account for x in listed_accounts):
        raise TunnelError('Choose one of the Cloudflare accounts added here', 'validation')
    entry = {'id': key, 'name': name, 'account': account or None, 'config': path, 'service': unit, 'created_by_ats': False}
    listed.append(entry)
    default = key if (args.get('default') is True or len(listed) == 1) else None
    if default and len(listed) > 1:
        _pin_services(a, default_id(a, cfg, listed[:-1]))
    _save(a, cfg, listed_accounts, listed, default)
    a.audit_log('TUNNEL_ADOPTED', 'SYSTEM', {'tunnel': key, 'name': name})
    fresh = a._ats_load_config_file()
    return view(a, entry, fresh, default_id(a, fresh))


def rename(a, args):
    cfg = a._ats_load_config_file()
    listed_accounts, listed = materialized(a, cfg)
    t = next((x for x in listed if x['id'] == args.get('id')), None)
    if t is None:
        raise TunnelError('There is no such tunnel here', 'notfound')
    name = _name(args.get('name'))
    if any(x is not t and x['name'].lower() == name.lower() for x in listed):
        raise TunnelError('This server already has a tunnel named %s' % name, 'conflict')
    account = next((x for x in listed_accounts if x['id'] == t.get('account')), None)
    renamed_in_cloudflare = False
    if account and UUID_RE.fullmatch(t['id']) and args.get('cloudflare', True) is not False:
        _call(_api(account['token']), 'PATCH', '/accounts/%s/cfd_tunnel/%s' % (account['account_id'], t['id']), body={'name': name})
        renamed_in_cloudflare = True
    old, t['name'] = t['name'], name
    _save(a, cfg, listed_accounts, listed)
    a.audit_log('TUNNEL_RENAMED', 'SYSTEM', {'tunnel': t['id'], 'from': old, 'to': name})
    fresh = a._ats_load_config_file()
    return dict(view(a, t, fresh, default_id(a, fresh)), renamed_in_cloudflare=renamed_in_cloudflare)


def set_account(a, args):
    """Say which Cloudflare account a tunnel belongs to (one added by hand or from before accounts existed has none), or take it
    off with account null. The account has to hold the tunnel: its token then makes the DNS records and reads the status."""
    cfg = a._ats_load_config_file()
    listed_accounts, listed = materialized(a, cfg)
    t = next((x for x in listed if x['id'] == args.get('id')), None)
    if t is None:
        raise TunnelError('There is no such tunnel here', 'notfound')
    warnings, account = [], None
    not_shared(t, 'Its Cloudflare account belongs to the site\'s main server. Change its servers')
    if args.get('account') is None:
        if t.get('created_by_ats'):
            raise TunnelError('ATS created this tunnel in its account, so it stays linked to it. Remove the account itself instead.', 'conflict')
    else:
        account = next((x for x in listed_accounts if x['id'] == args['account']), None)
        if account is None:
            raise TunnelError('Choose one of the Cloudflare accounts added here')
        if not UUID_RE.fullmatch(t['id']):
            raise TunnelError("ATS cannot tell this tunnel's ID: its config names the tunnel and has no credentials file it can read", 'conflict')
        try:
            if cloud_status(account['token'], account['account_id'], t['id'])['status'] == 'deleted':
                raise TunnelError('it was deleted there', 'conflict')
        except TunnelError as error:
            raise TunnelError('This tunnel was not found in %s: %s' % (account.get('label') or 'that account', error), 'conflict') from None
        if not account.get('zones'):
            warnings.append("This account's token cannot see any domain, so ATS will not make DNS records for this tunnel's services. "
                            'Add Zone > Zone > Read and Zone > DNS > Edit to the token to have them made for you.')
    t['account'] = account['id'] if account else None
    _save(a, cfg, listed_accounts, listed)
    a.audit_log('TUNNEL_ACCOUNT', 'SYSTEM', {'tunnel': t['id'], 'account': t['account']})
    fresh = a._ats_load_config_file()
    return dict(view(a, t, fresh, default_id(a, fresh), True), warnings=warnings)


def _pin_services(a, previous_default):
    """Services that follow the default tunnel are written down as using `previous_default`, so changing the default never moves them."""
    if previous_default:
        a.db.query('UPDATE services SET tunnel=? WHERE tunnel IS NULL OR tunnel=?', (previous_default, ''))


def set_default(a, args):
    cfg = a._ats_load_config_file()
    listed_accounts, listed = materialized(a, cfg)
    t = next((x for x in listed if x['id'] == args.get('id')), None)
    if t is None:
        raise TunnelError('There is no such tunnel here', 'notfound')
    not_shared(t, 'It only serves that site; choose another tunnel as the default. Change its servers')
    previous = default_id(a, cfg, listed)
    if previous != t['id']:
        _pin_services(a, previous)
    _save(a, cfg, listed_accounts, listed, t['id'])
    a.audit_log('TUNNEL_DEFAULT', 'SYSTEM', {'tunnel': t['id'], 'previous': previous})
    fresh = a._ats_load_config_file()
    return view(a, t, fresh, t['id'])


def action(a, args):
    t = get(a, args.get('id'))
    act = args.get('action')
    if act not in ACTIONS:
        raise TunnelError('action must be start, stop or restart')
    if act != 'restart':
        not_shared(t, 'Take this server out of rotation or put it back')
    if act != 'start':
        import ats_tunnel_links
        ats_tunnel_links.guard(a, t, act, args)
    if act == 'restart':
        a.restart_cloudflared_resilient(service_name=t['service'])
    elif act == 'start':
        a.run_root(['systemctl', 'enable', '--now', t['service']])
        _wait_active(a, t['service'], 15)
    else:
        a.run_root(['systemctl', 'stop', t['service']])
    a.audit_log('TUNNEL_' + act.upper(), 'SYSTEM', {'tunnel': t['id']})
    return {'id': t['id'], 'active': bool(a.check_systemd_active(t['service']))}


def delete(a, args):
    cfg = a._ats_load_config_file()
    listed_accounts, listed = materialized(a, cfg)
    t = next((x for x in listed if x['id'] == args.get('id')), None)
    if t is None:
        raise TunnelError('There is no such tunnel here', 'notfound')
    if args.get('confirm') != t['name']:
        raise TunnelError('Type the tunnel\'s name (%s) to confirm' % t['name'])
    not_shared(t, 'Stop load balancing it first')
    default = default_id(a, cfg, listed)
    using = [s['name'] for s in services_on(a, t['id'], default)]
    if using:
        raise TunnelError('These services are served by %s: %s. Move them to another tunnel (or delete them) first.'
                          % (t['name'], ', '.join(using)), 'conflict')
    if t['id'] == default and len(listed) > 1:
        raise TunnelError('%s is the default tunnel. Make another tunnel the default first.' % t['name'], 'conflict')
    import ats_tunnel_links
    ats_tunnel_links.guard(a, t, 'delete', args)
    warnings = []
    account = next((x for x in listed_accounts if x['id'] == t.get('account')), None)
    if t.get('created_by_ats'):
        _step(a, 'stop')
        unit_path = os.path.join(unit_dir(a), t['service'] + '.service')
        for command in (['systemctl', 'disable', '--now', t['service']],):
            try:
                a.run_root(command)
            except Exception as error:
                warnings.append('Stopping %s: %s' % (t['service'], str(error).splitlines()[0][:160] if str(error) else type(error).__name__))
        if account:
            _step(a, 'dns')
            target = t['id'] + '.cfargotunnel.com'
            client = ats_dns.Client(account['token'], t['config'], zone_filter=account['account_id'])
            for rule in routes_of(t['config']):
                host = rule.get('hostname')
                if not host:
                    continue
                try:
                    state, message = client.remove(host)
                    if state == 'kept':
                        warnings.append(message)
                except ats_dns.DnsError as error:
                    warnings.append('DNS record for %s not removed (%s)' % (host, str(error)[:160]))
            _step(a, 'cloudflare')
            api = _api(account['token'])
            try:
                try:
                    api.call('DELETE', '/accounts/%s/cfd_tunnel/%s/connections' % (account['account_id'], t['id']))
                except ats_dns.DnsError:
                    pass                          # no connections left is fine
                api.call('DELETE', '/accounts/%s/cfd_tunnel/%s' % (account['account_id'], t['id']))
            except ats_dns.DnsError as error:
                warnings.append('The tunnel could not be deleted in Cloudflare (%s); delete it in the Cloudflare dashboard.' % str(error)[:160])
        else:
            warnings.append('This tunnel has no Cloudflare account here, so it is still listed in Cloudflare; delete it in the dashboard.')
        _step(a, 'files')
        for path in (unit_path, t['config'], t['config'] + '.bak', os.path.join(os.path.dirname(t['config']), t['id'] + '.json')):
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
        try:
            a.run_root(['systemctl', 'daemon-reload'])
        except Exception:
            pass
    else:
        warnings.append('ATS did not create this tunnel, so it was only removed from this list: its config file, systemd unit and '
                        'Cloudflare tunnel are unchanged.')
    listed = [x for x in listed if x['id'] != t['id']]
    _save(a, cfg, listed_accounts, listed, listed[0]['id'] if t['id'] == default and listed else None)
    cfg = a._ats_load_config_file()
    if cfg.get('server_tunnel') == t['id']:
        cfg.pop('server_tunnel')
        a._ats_save_config_file(cfg)
    a.audit_log('TUNNEL_DELETED', 'SYSTEM', {'tunnel': t['id'], 'created_by_ats': bool(t.get('created_by_ats'))})
    return {'deleted': t['id'], 'name': t['name'], 'warnings': warnings}


def setup(a, args):
    """First run in one step: add the account (when a token is given) and create the first tunnel."""
    if tunnels(a):
        raise TunnelError('This server already has a tunnel; add more in Tunnels', 'conflict')
    account = args.get('account')
    warnings = []
    if not account:
        added = add_account(a, {k: args[k] for k in ('token', 'account_id', 'label') if k in args})
        account, warnings = added['id'], added.get('warnings', [])
    made = create(a, {'name': args.get('name') or 'ats', 'account': account, 'default': True})
    return dict(made, warnings=warnings)


def run(a, op, args):
    import ats_tunnel_links
    if op in ats_tunnel_links.LINK_OPS:
        return ats_tunnel_links.run(a, op, args)
    try:
        if op == 'tunnels.list':
            return listing(a, args.get('status') is True)
        if op == 'tunnels.get':
            cfg = a._ats_load_config_file()
            return view(a, get(a, args.get('id'), cfg), cfg, default_id(a, cfg), True)
        if op == 'cloudflare.accounts.list':
            return {'accounts': listing(a)['accounts']}
        if op == 'cloudflare.accounts.check':
            return {'accounts': check_token(args.get('token'), args.get('account_id'))[1]}
        handlers = {'cloudflare.accounts.add': add_account, 'cloudflare.accounts.update': update_account,
                    'cloudflare.accounts.remove': remove_account, 'cloudflare.accounts.refresh': refresh_account,
                    'tunnels.create': create, 'tunnels.adopt': adopt, 'tunnels.rename': rename, 'tunnels.default': set_default,
                    'tunnels.action': action, 'tunnels.delete': delete, 'tunnels.setup': setup,
                    'tunnels.account': set_account}
        import ats_manage_runtime as runtime
        with runtime.global_lock(a):
            return handlers[op](a, args)
    except TunnelError as error:
        raise a.ServiceOpError(str(error), error.code) from None


# ── first run (interactive ATS) ───────────────────────────────────────────
def ensure_cloudflared(a, ask, say):
    """Before creating a tunnel on the command line: offer to install cloudflared when it is missing. True when it is there."""
    if cloudflared_binary():
        return True
    say('  cloudflared, the program that runs a tunnel, is not installed on this server.')
    if (ask("  Install it now from Cloudflare's package repository? [Y/n]: ").strip().lower() or 'y') not in ('y', 'yes'):
        return False
    import ats_manage_runtime
    ats_manage_runtime.install_dependency(a, {'name': 'cloudflared'})
    return bool(cloudflared_binary())


def ask_token(ask, say):
    """(token, accounts it can manage). A token that does not show its account needs the account ID typed as well."""
    import getpass
    say('  Create a token at https://dash.cloudflare.com/profile/api-tokens with ' + TUNNEL_NEED + '.')
    token = getpass.getpass('  Cloudflare API token (hidden): ').strip()
    try:
        return token, check_token(token)[1]
    except TunnelError as error:
        if error.code != 'denied':
            raise
        say('  The token does not show which account it belongs to.')
        return token, check_token(token, ask('  Cloudflare account ID (32 characters, in your dashboard\'s address): ').strip().lower())[1]


def first_run_prompt(a, ask=input, say=print):
    """Ask once, on an interactive start, when this server has no tunnel: create one now, use one that is already here, or later."""
    cfg = a._ats_load_config_file()
    if tunnels(a, cfg) or cfg.get('tunnel_setup_later'):
        return None
    say('\n  This server has no Cloudflare tunnel yet. ATS serves your apps through one.')
    say('    [1] Create a tunnel now (you paste a Cloudflare API token)')
    say('    [2] Use a tunnel config that is already on this server')
    say('    [3] Later (from the Monitor: Settings > This server > Tunnels, or option T here)')
    choice = ask('  Choose 1, 2 or 3 [3]: ').strip() or '3'
    if choice == '3':
        cfg['tunnel_setup_later'] = True
        a._ats_save_config_file(cfg)
        return None
    try:
        if choice == '1':
            if not ensure_cloudflared(a, ask, say):
                raise TunnelError('cloudflared is not installed')
            token, found = ask_token(ask, say)
            account_id = found[0]['id']
            if len(found) > 1:
                for i, x in enumerate(found, 1):
                    say('    [%d] %s' % (i, x['name']))
                pick = ask('  Which account? [1]: ').strip() or '1'
                account_id = found[int(pick) - 1]['id'] if pick.isdigit() and 1 <= int(pick) <= len(found) else account_id
            name = ask('  Tunnel name [ats]: ').strip() or 'ats'
            made = run(a, 'tunnels.setup', {'token': token, 'account_id': account_id, 'name': name})
            say('  Tunnel %s is running (%s).' % (made['name'], made['service']))
            return made
        if choice == '2':
            path = ask('  Tunnel config path [/etc/cloudflared/config.yml]: ').strip() or '/etc/cloudflared/config.yml'
            unit = ask('  systemd unit that runs it [cloudflared]: ').strip() or 'cloudflared'
            made = run(a, 'tunnels.adopt', {'config': path, 'service': unit, 'name': 'default'})
            say('  Using tunnel %s from %s.' % (made['name'], path))
            return made
    except Exception as error:
        say('  The tunnel was not set up: %s' % str(error).splitlines()[0][:240])
        say('  You can do it later from the Monitor (Settings > This server > Tunnels) or with option T here.')
    return None


def menu(a, ask=input, say=print):
    """Option T of the interactive ATS: the same operations as the Monitor's Tunnels page."""
    def pick(items, what, show):
        if not items:
            say('  No %s yet.' % what)
            return None
        for i, item in enumerate(items, 1):
            say('    [%d] %s' % (i, show(item)))
        choice = ask('  Which %s? ' % what).strip()
        return items[int(choice) - 1] if choice.isdigit() and 1 <= int(choice) <= len(items) else None

    while True:
        data = listing(a)
        say('\n  ── Cloudflare tunnels ──')
        if not data['tunnels']:
            say('  None yet. Add a Cloudflare account, then create a tunnel (or use one already on this server).')
        for t in data['tunnels']:
            say('  %s %-20s %-8s %-28s %s%s' % ('●' if t['active'] else '○', t['name'], 'default' if t['default'] else '',
                                              t['service'], (t['account'] or {}).get('label') or 'no account',
                                              '  · %d service(s)' % len(t['services']) if t['services'] else ''))
        say('  Accounts: ' + (', '.join('%s (token %s)' % (x['label'], x['token_hint']) for x in data['accounts']) or 'none'))
        say('    [1] Add a Cloudflare account   [2] Create a tunnel        [3] Use a tunnel already on this server')
        say('    [4] Make a tunnel the default  [5] Start / stop / restart [6] Rename a tunnel')
        say('    [7] Delete a tunnel            [8] Remove an account      [9] Set a tunnel\'s account')
        say('    [0] Back')
        choice = ask('  Choose: ').strip()
        try:
            if choice in ('0', ''):
                return
            if choice == '1':
                token, found = ask_token(ask, say)
                chosen = found[0] if len(found) == 1 else pick(found, 'account', lambda x: x['name'] or x['id'])
                if chosen:
                    label = ask('  Label [%s]: ' % (chosen['name'] or 'Cloudflare account')).strip() or chosen['name'] or 'Cloudflare account'
                    added = run(a, 'cloudflare.accounts.add', {'token': token, 'account_id': chosen['id'], 'label': label})
                    say('  Added %s.' % added['label'])
                    for warning in added.get('warnings', []):
                        say('  Note: ' + warning)
            elif choice == '2':
                account = pick(data['accounts'], 'account', lambda x: x['label'])
                if account and ensure_cloudflared(a, ask, say):
                    name = ask('  Tunnel name: ').strip()
                    default = ask('  Make it the default for new services? (y/N): ').strip().lower() == 'y'
                    made = run(a, 'tunnels.create', {'name': name, 'account': account['id'], 'default': default})
                    say('  Tunnel %s is running as %s.' % (made['name'], made['service']))
            elif choice == '3':
                path = ask('  Tunnel config path [/etc/cloudflared/config.yml]: ').strip() or '/etc/cloudflared/config.yml'
                unit = ask('  systemd unit that runs it [cloudflared]: ').strip() or 'cloudflared'
                name = ask('  Name for it here: ').strip() or None
                account = pick(data['accounts'], 'account (Enter for none)', lambda x: x['label']) if data['accounts'] else None
                made = run(a, 'tunnels.adopt', {'config': path, 'service': unit, 'name': name, 'account': (account or {}).get('id')})
                say('  Added %s.' % made['name'])
            elif choice == '4':
                t = pick(data['tunnels'], 'tunnel', lambda x: x['name'])
                if t:
                    run(a, 'tunnels.default', {'id': t['id']})
                    say('  New services now use %s. Existing services stay on their tunnel.' % t['name'])
            elif choice == '5':
                t = pick(data['tunnels'], 'tunnel', lambda x: x['name'])
                if t:
                    act = ask('  start, stop or restart? ').strip().lower()
                    result = run(a, 'tunnels.action', {'id': t['id'], 'action': act})
                    say('  %s is %s.' % (t['name'], 'running' if result['active'] else 'stopped'))
            elif choice == '6':
                t = pick(data['tunnels'], 'tunnel', lambda x: x['name'])
                if t:
                    run(a, 'tunnels.rename', {'id': t['id'], 'name': ask('  New name: ').strip()})
                    say('  Renamed.')
            elif choice == '7':
                t = pick(data['tunnels'], 'tunnel', lambda x: x['name'])
                if t:
                    confirm = ask('  Type %s to delete it: ' % t['name']).strip()
                    result = run(a, 'tunnels.delete', {'id': t['id'], 'confirm': confirm})
                    say('  Deleted %s.' % result['name'])
                    for warning in result['warnings']:
                        say('  Note: ' + warning)
            elif choice == '8':
                account = pick(data['accounts'], 'account', lambda x: x['label'])
                if account:
                    force = account['tunnels'] > 0 and ask('  %d tunnel(s) use it. Remove anyway? (y/N): ' % account['tunnels']).strip().lower() == 'y'
                    run(a, 'cloudflare.accounts.remove', {'id': account['id'], 'force': force})
                    say('  Removed.')
            elif choice == '9':
                t = pick(data['tunnels'], 'tunnel', lambda x: x['name'])
                account = pick(data['accounts'], 'account', lambda x: x['label']) if t else None
                if account:
                    result = run(a, 'tunnels.account', {'id': t['id'], 'account': account['id']})
                    say('  %s now belongs to %s.' % (t['name'], account['label']))
                    for warning in result['warnings']:
                        say('  Note: ' + warning)
        except Exception as error:
            say('  ' + (str(error).splitlines() or [type(error).__name__])[0][:300])
