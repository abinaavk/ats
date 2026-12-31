"""This server's own address: a subdomain such as gaiaserver.example.com.

A server gets one when it joins a Monitor, and it can be changed or removed here at any time (Server Configuration, or
"server address"). The Monitor manages the server over the connection the server keeps open to it; the address is shown there and is
the second way in while that connection is down. Only signed requests from the Monitor are answered on it, nothing else.
"""
import asyncio
import os
import re

import ats_agent
import ats_cluster
import ats_tunnels

PORT = int(os.environ.get('ATS_REMOTE_PORT', '9997'))


class AddressError(ValueError):
    pass


def _node(store):
    node = store.node()
    if not node or node['role'] != 'global':
        raise AddressError('Join a Monitor first: "server join --monitor https://... --code ..."')
    return node


def current(store):
    """The host, or None."""
    return ((store.node() or {}).get('domain') or '').removeprefix('https://') or None


def suggestion(a, store):
    """<server name>.<main domain>, as far as the name can be part of an address."""
    label = re.sub('[^a-z0-9]+', '-', (store.node() or {}).get('name', '').lower()).strip('-')[:63].strip('-')
    main = str(getattr(a, 'MAIN_DOMAIN', '') or '').strip().lower()
    return f'{label}.{main}' if label and '.' in main else None


def change(a, store, host):
    """Give this server the address `host`, or none with None. Returns what is worth telling. A failure leaves the old one in place."""
    node, before = _node(store), current(store)
    notes = []
    if host is not None:
        host = a._check_domain_format(host.strip().removeprefix('https://').rstrip('/'))
        owner = a.domain_in_use(host)
        if owner:
            raise AddressError(f'{host} is already the address of the service {owner}. The server needs one of its own.')
        ours = {f'http://localhost:{PORT}', f'http://127.0.0.1:{PORT}'}
        if any(service.rstrip('/') not in ours for _, service in ats_tunnels.routed_by(a, host)):
            raise AddressError(f'{host} is already used by something else in the tunnel. Choose another address.')
        try:
            import ats_tunnel_links
            if ats_tunnel_links.server_manager(a).add_route(host, PORT) is None:
                notes.append(f'Add the DNS record for {host} yourself (a CNAME to the tunnel): no Cloudflare token is saved here.')
        except AddressError:
            raise
        except Exception as error:
            raise AddressError(f'{host} could not be set up: ' + a.redact_repo_url(str(error)).strip().splitlines()[0][:240]) from None
    with store.db() as db:
        db.execute('UPDATE node SET domain=? WHERE id=?', ('https://' + host if host else None, node['id']))
    if before and before != host:
        try:
            import ats_tunnel_links
            warning = ats_tunnels.manager(a, ats_tunnel_links.address_tunnel(a, before)).remove_route(before)
        except Exception as error:
            warning = f'The old address {before} is still in the tunnel: ' + str(error).strip().splitlines()[0][:160]
        if warning:
            notes.append(warning)
    a.audit_log('SERVER_ADDRESS', 'SYSTEM', {'address': host, 'previous': before})
    return notes


def first(a, store):
    """The address a server gets when it joins. Never a reason for joining to fail: returns one line to print."""
    if current(store):
        return f'Its address is {current(store)}.'
    host = suggestion(a, store)
    if not host:
        return 'It has no address of its own yet. Give it one with: server address --domain NAME.YOUR-DOMAIN'
    try:
        return ' '.join([f'Its address is {host}; change it with: server address --domain ...', *change(a, store, host)])
    except (ValueError, OSError) as error:
        return f'It works without an address of its own. {error} To give it one later: server address --domain NAME.YOUR-DOMAIN'


async def serve(store, port=PORT, pause=5):
    """In the daemon: answer the Monitor's signed requests on the address from the moment there is one."""
    import ats_remote
    while not current(store):
        await asyncio.sleep(pause)
    await asyncio.to_thread(ats_remote.serve, store, port)


def menu(a, store):
    """Server Configuration → Address."""
    now, idea = current(store), suggestion(a, store)
    print(f"  Address: {now or 'none'}")
    said = input(f"  New address ({'none to remove it, ' if now else ''}Enter to keep{'' if now or not idea else f', or for example {idea}'}): ").strip()
    if not said:
        return ['Nothing was changed.']
    notes = change(a, store, None if said.lower() == 'none' else said)
    return [f"The address is now {current(store) or 'none'}.", *notes]


def report(store):
    node = _node(store)
    target = ats_agent.monitor(store)
    return {'server': node['name'], 'address': current(store), 'monitor': target['url'] if target else None}
