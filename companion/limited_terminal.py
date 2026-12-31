"""Who may use a terminal without being an administrator.

An administrator turns it on for an account, one server at a time (a grant of kind "terminal", accounts.py). ATS on that server then makes
a powerless user for the account and opens its shells in a sandbox that holds nothing of the server (ats_limited_shell.py there, which
also explains why that is safe to give away). The Monitor only asks for target "limited" and never for another one on behalf of someone
who is not an administrator: a server that cannot make such a shell says so in the terminal, and that is where it ends.
"""
import access
import cluster_support
from cluster_support import TransportError


class Unavailable(ValueError):
    pass


def account_of(account):
    return {'id': account['id'], 'name': account['name']}


def _local():
    """ATS's module, where the Monitor runs beside the ATS it manages (the older setup)."""
    try:
        import ats_limited_shell
        return ats_limited_shell
    except ImportError:
        raise Unavailable('ATS on this server is too old for it: update ATS') from None


def _server(server_id):
    store = cluster_support.registry()
    if not store or not store.node():
        if server_id == access.THIS:
            raise Unavailable('set this server up with "server configure" first')
        raise Unavailable('this Monitor manages no other servers')
    return store, store.server(server_id)


def ask(server_id, action, account):
    """allow or forbid on a server; returns ATS's answer or raises Unavailable with a reason to show."""
    try:
        store, server = _server(server_id)
        if server['local']:
            if cluster_support.CONTROL:
                raise Unavailable(cluster_support.NO_SHELL_HERE)
            module = _local()
            try:
                return module.allow(store, account_of(account)) if action == 'allow' else module.forbid(store, account['id'])
            except module.ShellError as exc:
                raise Unavailable(str(exc)) from None
        if not server['connected'] or not server['secret']:
            raise Unavailable('the server is not connected')
        from remote_terminal import offload
        return offload(cluster_support.remote, server, {'kind': 'term.' + action, 'account': account_of(account), 'actor': access.actor()}, timeout=30)
    except TransportError as exc:
        text = str(exc)
        raise Unavailable('ATS there is too old for it: update ATS on that server' if 'Unsupported' in text or 'Global operation failed' in text or 'no longer exists' in text else text[:300]) from None
    except (OSError, ValueError) as exc:
        raise Unavailable(str(exc)[:300] or 'the server did not answer') from None


def servers(grants):
    return {x['server'] for x in grants if x['kind'] == 'terminal'}


def settle(account, before, after):
    """Make the servers match a change of grants. Returns (the grants that hold, [{server, ok, user, error}] to show). A server that
    cannot make the shell keeps no grant for it; one that cannot be told of a removal is refused by the Monitor all the same."""
    told = []
    for server in sorted(servers(after) - servers(before)):
        try:
            made = ask(server, 'allow', account)
            told.append({'server': server, 'ok': True, 'user': made.get('user'), 'made': bool(made.get('made'))})
        except Unavailable as exc:
            told.append({'server': server, 'ok': False, 'error': str(exc)})
            after = [x for x in after if x['kind'] != 'terminal' or x['server'] != server]
    for server in sorted(servers(before) - servers(after)):
        try:
            ask(server, 'forbid', account)
        except Unavailable:
            pass
    return after, told


def local_command(server_id, account):
    """(argv, environment, unit, module) for a limited shell on the Monitor's own server (older setup)."""
    store, _ = _server(server_id)
    module = _local()
    try:
        argv, env, unit, _user = module.command(store, account_of(account))
    except module.ShellError as exc:
        raise Unavailable(str(exc)) from None
    return argv, env, unit, module
