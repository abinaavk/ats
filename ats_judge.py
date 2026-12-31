"""Who may run a site with a live copy when the servers cannot agree: asking the judge (docs/two-servers.md).

The judge is the Monitor. While it cannot be reached, a record in a small Cloudflare D1 database decides by the same rules, if that
backup was turned on. The Monitor is the judge only while it holds the record's judge lease, so the two never answer at once:
every statement here that decides something does nothing while that lease is fresh.

Times are the judge's own: a server only learns for how many seconds something holds, and counts them from before it asked.
"""
import contextlib

import ats_dns
import ats_tunnels

LEASE = 15                        # seconds a primary may go on after it last asked
LATER = 10                        # seconds the record waits longer than the Monitor would, so that a living primary gets there first
NOW = "((julianday('now') - 2440587.5) * 86400.0)"
NOBODY = f"NOT EXISTS (SELECT 1 FROM judge WHERE until > {NOW})"
TABLES = '''CREATE TABLE IF NOT EXISTS judge(id INTEGER PRIMARY KEY, until REAL NOT NULL);
INSERT OR IGNORE INTO judge(id, until) VALUES(0, 0);
CREATE TABLE IF NOT EXISTS sets(id TEXT PRIMARY KEY, primary_id TEXT NOT NULL, secondary_id TEXT NOT NULL, epoch INTEGER NOT NULL, auto INTEGER NOT NULL,
                                in_step INTEGER NOT NULL, says INTEGER NOT NULL, lease REAL);'''
# The two changed places between themselves (a higher number, said by one of the two), and the judge had not heard yet
NEWER = '''UPDATE sets SET secondary_id = CASE WHEN primary_id = ? THEN secondary_id ELSE primary_id END, primary_id = ?, epoch = CAST(? AS INTEGER), in_step = 0, says = 0, lease = NULL
           WHERE id = ? AND epoch < ? AND ? IN (primary_id, secondary_id)'''
# What the primary says about being in step counts by its number: an older word that arrives late changes nothing
LEASED = '''UPDATE sets SET in_step = CASE WHEN says <= ? THEN CAST(? AS INTEGER) ELSE in_step END, says = max(says, CAST(? AS INTEGER)), lease = {lease} WHERE id = ? AND epoch = ? AND primary_id = ?'''
CLAIMED = '''UPDATE sets SET secondary_id = primary_id, primary_id = ?, epoch = epoch + 1, in_step = 0, says = 0, lease = NULL
             WHERE id = ? AND epoch = ? AND secondary_id = ? AND auto = 1 AND in_step = 1'''


class Unreachable(Exception):
    pass


def query(a, backup, sql, *params):
    """One statement on the record: its rows."""
    account = next((x for x in ats_tunnels.accounts(a._ats_load_config_file()) if x['account_id'] == backup['account']), None)
    if account is None:
        raise Unreachable('The Cloudflare account that holds the backup judge is not added on this server')
    client = ats_dns.Client(account['token'], None, need='Account > D1 > Edit')
    try:
        # D1 takes parameters as text only
        reply = client.call('POST', f"/accounts/{backup['account']}/d1/database/{backup['database']}/query", body={'sql': sql, 'params': [str(p) for p in params]})
    except ats_dns.DnsError as error:
        raise Unreachable(str(error)[:300]) from None
    results = reply.get('result') or []
    if not results or results[0].get('success') is False:
        raise Unreachable('Cloudflare did not carry out the request')
    return results[0].get('results') or []


def check(a, backup):
    """None when this server can use the record, else why not."""
    try:
        query(a, backup, f'UPDATE judge SET until = until WHERE id = 0 AND {NOBODY}')      # changes nothing, and needs the right to change
        return None
    except Unreachable as error:
        return str(error)


def monitor(ident, args):
    """The Monitor's answer, or None when it cannot be reached or is not the judge right now."""
    import ats_agent
    import ats_cluster
    try:
        answer = ats_agent.move_request(ats_cluster.Store(), ident, 'copy.judge', args, 4, wait=4)     # a lease has to come from somewhere within seconds
    except (ats_agent.AgentError, ats_agent.Refused, OSError):
        return None
    return answer if isinstance(answer, dict) and answer.get('judge') else None


def ask(a, rec, me, args):
    """{'granted', 'seconds', 'primary', 'epoch'} or None: nobody could be asked."""
    answer = monitor(rec['id'], args)
    if answer is None and rec.get('backup'):
        with contextlib.suppress(Unreachable):
            answer = record(a, rec, me, args)
    return answer


def record(a, rec, me, args, ask=None, later=LATER):
    """The same questions, put to the record. While the Monitor is alive there, the answer is only "wait"."""
    ask = ask or (lambda sql, *params: query(a, rec['backup'], sql, *params))
    ident, epoch = rec['id'], int(args['epoch'])
    if args['do'] == 'lease':
        ask(NEWER + f' AND {NOBODY}', me, me, epoch, ident, epoch, me)
        says, value = int(args.get('says') or 0), int(bool(args.get('in_step')))
        rows = ask(LEASED.format(lease=f'{NOW} + {LEASE}') + f' AND {NOBODY} RETURNING in_step', says, value, says, ident, epoch, me)
        if rows:
            return {'granted': True, 'seconds': LEASE}
    else:
        rows = ask(CLAIMED + f' AND coalesce(lease, 0) < {NOW} - {later} AND NOT EXISTS (SELECT 1 FROM judge WHERE until > {NOW} - {later}) RETURNING epoch', me, ident, epoch, me)
        if rows:
            return {'granted': True, 'epoch': rows[0]['epoch']}
    rows = ask(f'SELECT primary_id, epoch, NOT ({NOBODY}) AS monitor FROM sets WHERE id = ?', ident)
    if not rows:
        return None
    here = rows[0]
    if args['do'] == 'claim' and here['primary_id'] == me and here['epoch'] == epoch + 1:
        return {'granted': True, 'epoch': here['epoch']}      # it was given before, and the answer was lost
    if here['epoch'] > epoch and here['primary_id'] != me:
        return {'granted': False, 'primary': here['primary_id'], 'epoch': here['epoch']}
    return None if here['monitor'] else {'granted': False}
