"""Cloudflare DNS records for services: create the tunnel CNAME on deploy, remove it on delete.

Optional. Nothing here runs until a Cloudflare API token is stored (Settings > Cloudflare), and a missing token is never an error.
The token needs Zone > Zone > Read and Zone > DNS > Edit for the zones that hold the service domains.

Safety rules (each one is tested):
  * ATS only creates or deletes a proxied CNAME that points at ITS OWN tunnel (<tunnel-id>.cfargotunnel.com).
  * Any other record at the same name (an A/AAAA record, a CNAME pointing elsewhere) is reported and never changed or deleted.
  * A domain whose zone the token cannot see is "unmanaged": ATS leaves its DNS to you instead of failing the deployment.
  * The token is never logged, returned by an API, or placed on a command line; error text is scrubbed of it.

Standard library only (urllib), so there is nothing to install.
"""
import http.client
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

import yaml

API = os.environ.get('ATS_CLOUDFLARE_API') or 'https://api.cloudflare.com/client/v4'     # overridden only by the test suite
TOKEN_RE = re.compile(r'[A-Za-z0-9_-]{20,128}')
UUID_RE = re.compile(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}')
MARKER = 'Managed by ATS'
TIMEOUT = 20


class DnsError(Exception):
    """A problem worth showing to the operator, already phrased as one."""


class DnsRefused(DnsError):
    """Cloudflare answered, but this token is wrong (`invalid`) or may not do this."""
    @property
    def invalid(self):
        return bool(re.search(r'invalid (api|access) token', str(self), re.I))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):          # the API never redirects; never forward the token somewhere else
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def tunnel_uuid(config):
    """The UUID of the tunnel a cloudflared config runs, or None. `tunnel:` may hold the tunnel's name instead; the credentials
    file (named after the UUID, with it inside) then says which tunnel that is."""
    if not isinstance(config, dict):
        return None
    value = str(config.get('tunnel') or '')
    if UUID_RE.fullmatch(value):
        return value.lower()
    path = config.get('credentials-file')
    if not value or not isinstance(path, str):
        return None
    try:
        with open(path) as stream:
            inside = str((json.load(stream) or {}).get('TunnelID') or '')
        if UUID_RE.fullmatch(inside):
            return inside.lower()
    except (OSError, ValueError, AttributeError):
        pass
    stem = os.path.basename(path).removesuffix('.json')
    return stem.lower() if UUID_RE.fullmatch(stem) else None


def _scrub(text, token):
    text = str(text)
    return text.replace(token, '***') if token else text


class Client:
    NEED = 'Zone > Zone > Read and Zone > DNS > Edit for the domain\'s zone'

    def __init__(self, token, config_path, need=None, zone_filter=None):
        self.token = token
        self.config_path = config_path
        self.need = need or self.NEED
        self.zone_filter = zone_filter          # a Cloudflare account ID: only that account's zones (a tunnel serves only its own account's zones)
        self._zones = None

    # ── HTTP ────────────────────────────────────────────────────────────────
    def call(self, method, path, params=None, body=None):
        url = API.rstrip('/') + path + ('?' + urllib.parse.urlencode(params) if params else '')
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(url, data=data, method=method, headers={
            'Authorization': 'Bearer ' + self.token, 'Content-Type': 'application/json', 'User-Agent': 'ats-dns', 'Accept': 'application/json'})
        status = 200
        try:
            with _opener.open(request, timeout=TIMEOUT) as response:
                raw = response.read(4_000_000)
        except urllib.error.HTTPError as error:
            try:
                status, raw = error.code, error.read(200_000)
            except (OSError, http.client.HTTPException):
                status, raw = error.code, b''
        except (urllib.error.URLError, OSError, TimeoutError, http.client.HTTPException) as error:
            # HTTPException: a reply cut short (IncompleteRead) or not HTTP at all - "cannot reach", never a raw traceback.
            reason = getattr(error, 'reason', error)
            raise DnsError('Cannot reach Cloudflare (' + _scrub(reason, self.token)[:120] + ')') from None
        try:
            result = json.loads(raw.decode('utf-8', 'replace'))
        except ValueError:
            result = None
        if isinstance(result, dict) and result.get('success') is True and 200 <= status < 300:
            return result
        messages = []
        if isinstance(result, dict):
            messages = [str(e.get('message', '')) for e in (result.get('errors') or []) if isinstance(e, dict) and e.get('message')]
        detail = _scrub('; '.join(messages)[:240], self.token)
        if status in (401, 403):
            raise DnsRefused('Cloudflare rejected the API token' + (': ' + detail if detail else '') +
                           '. It needs ' + self.need + '.')
        if status == 429:
            raise DnsError('Cloudflare is rate limiting this token; try again in a minute')
        raise DnsError('Cloudflare returned an error (HTTP %d)%s' % (status, ': ' + detail if detail else ''))

    # ── lookups ─────────────────────────────────────────────────────────────
    def target(self):
        """Where the CNAME must point: this server's own tunnel."""
        try:
            with open(self.config_path) as stream:
                config = yaml.safe_load(stream)
        except (OSError, yaml.YAMLError):
            raise DnsError('The tunnel config could not be read, so ATS cannot tell where the DNS record should point') from None
        tunnel = tunnel_uuid(config)
        if not tunnel:
            raise DnsError("The tunnel config has no 'tunnel: <id>' line with the tunnel's ID, so ATS cannot tell where the DNS record should point")
        return tunnel + '.cfargotunnel.com'

    def zones(self):
        if self._zones is None:
            found, page = [], 1
            while page <= 20:
                params = {'per_page': 50, 'page': page}
                if self.zone_filter:
                    params['account.id'] = self.zone_filter
                result = self.call('GET', '/zones', params)
                found += [{'id': z['id'], 'name': str(z['name']).lower()} for z in result.get('result') or [] if isinstance(z, dict) and z.get('id') and z.get('name')]
                if page >= int((result.get('result_info') or {}).get('total_pages') or 1):
                    break
                page += 1
            self._zones = found
        return self._zones

    def zone_for(self, domain):
        """The most specific zone containing `domain`, or None when the token cannot see one."""
        domain = domain.lower().rstrip('.')
        best = None
        try:
            zones = self.zones()
        except DnsRefused as error:
            # An account's token (zone_filter) may be for tunnels only: it works, it just has no say over DNS.
            if self.zone_filter and not error.invalid:
                return None
            raise
        for zone in zones:
            if domain == zone['name'] or domain.endswith('.' + zone['name']):
                if best is None or len(zone['name']) > len(best['name']):
                    best = zone
        return best

    def records(self, zone, domain):
        result = self.call('GET', '/zones/%s/dns_records' % zone['id'], {'name': domain.lower(), 'per_page': 100})
        return [r for r in result.get('result') or [] if isinstance(r, dict)]

    @staticmethod
    def _ours(record, target):
        return record.get('type') == 'CNAME' and str(record.get('content', '')).lower().rstrip('.') == target

    @staticmethod
    def _blocking(record, target):
        """A record at this name that is not our tunnel CNAME and would make a CNAME impossible or wrong."""
        return record.get('type') in ('A', 'AAAA', 'CNAME') and not Client._ours(record, target)

    # ── operations ──────────────────────────────────────────────────────────
    def ensure(self, domain, replace=()):
        """Make `domain` resolve to the tunnel. Returns 'created', 'fixed', 'moved', 'exists' or 'unmanaged'; raises DnsError on a conflict.
        `replace` holds other tunnel targets of this same ATS server: a CNAME to one of them is repointed (a service moving
        between this server's tunnels), never any other record."""
        zone = self.zone_for(domain)
        if zone is None:
            return 'unmanaged'
        target = self.target()
        existing = self.records(zone, domain)
        replace = {str(t).lower().rstrip('.') for t in replace or ()} - {target}
        movable = [r for r in existing if r.get('type') == 'CNAME' and str(r.get('content', '')).lower().rstrip('.') in replace]
        if movable and not any(self._ours(r, target) for r in existing):
            others = [r for r in existing if self._blocking(r, target) and r not in movable]
            if not others:
                self.call('PATCH', '/zones/%s/dns_records/%s' % (zone['id'], movable[0]['id']), body={'content': target, 'proxied': True, 'comment': MARKER})
                return 'moved'
        for record in existing:
            if self._blocking(record, target):
                raise DnsError('%s already has a %s record pointing at %s. ATS will not overwrite it; remove or change that record in Cloudflare first.'
                               % (domain, record.get('type'), record.get('content')))
        ours = [r for r in existing if self._ours(r, target)]
        if ours:
            if ours[0].get('proxied') is True:
                return 'exists'
            # A tunnel CNAME that is not proxied resolves to nothing public; correcting our own record is safe.
            self.call('PATCH', '/zones/%s/dns_records/%s' % (zone['id'], ours[0]['id']), body={'proxied': True})
            return 'fixed'
        try:
            self.call('POST', '/zones/%s/dns_records' % zone['id'],
                      body={'type': 'CNAME', 'name': domain.lower(), 'content': target, 'proxied': True, 'ttl': 1, 'comment': MARKER})
        except DnsError:
            # Someone created it between the lookup and the create: fine when it is the right record.
            again = self.records(zone, domain)
            if any(self._ours(r, target) for r in again):
                return 'exists'
            raise
        return 'created'

    def remove(self, domain):
        """Delete the tunnel CNAME for `domain`. Returns (state, message): 'removed', 'absent', 'unmanaged' or 'kept' (with why)."""
        zone = self.zone_for(domain)
        if zone is None:
            return 'unmanaged', 'no Cloudflare zone for %s is visible to the token' % domain
        target = self.target()
        existing = self.records(zone, domain)
        ours = [r for r in existing if self._ours(r, target)]
        other = [r for r in existing if r.get('type') in ('A', 'AAAA', 'CNAME') and not self._ours(r, target)]
        for record in ours:
            self.call('DELETE', '/zones/%s/dns_records/%s' % (zone['id'], record['id']))
        if ours:
            return 'removed', ''
        if other:
            return 'kept', '%s has a %s record pointing at %s, not at this tunnel, so it was left alone' % (domain, other[0].get('type'), other[0].get('content'))
        return 'absent', ''

    def check(self, domain):
        """Read-only state of one domain: ok, missing, unproxied, conflict, unmanaged or error (with detail)."""
        try:
            zone = self.zone_for(domain)
            if zone is None:
                return 'unmanaged', 'No Cloudflare zone for this domain is visible to the token'
            target = self.target()
            existing = self.records(zone, domain)
            for record in existing:
                if self._blocking(record, target):
                    return 'conflict', 'Has a %s record pointing at %s' % (record.get('type'), record.get('content'))
            ours = [r for r in existing if self._ours(r, target)]
            if not ours:
                return 'missing', 'No DNS record yet'
            return ('ok', '') if ours[0].get('proxied') is True else ('unproxied', 'The record exists but is not proxied, so it will not reach the tunnel')
        except DnsError as error:
            return 'error', str(error)


def client(config, tunnel_config_path, token=None, account_id=None):
    """A Client when a token is stored, else None (the feature is off). `token` is the tunnel's own Cloudflare account token,
    when the tunnel belongs to an account added in Tunnels; otherwise the DNS token from Settings > Cloudflare is used."""
    if token is None:
        token = (config or {}).get('cloudflare_api_token')
        account_id = None
    if not isinstance(token, str) or not TOKEN_RE.fullmatch(token):
        return None
    return Client(token, tunnel_config_path, zone_filter=account_id)


def validate_token(token):
    if not isinstance(token, str) or not TOKEN_RE.fullmatch(token.strip()):
        raise ValueError('That does not look like a Cloudflare API token (20-128 letters, digits, - or _)')
    return token.strip()
