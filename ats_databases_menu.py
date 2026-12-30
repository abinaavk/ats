"""Option B of the interactive ATS: the Databases page of the Monitor, in the terminal."""
import datetime

import ats_databases


def menu(a, ask=input, say=print):
    run = lambda op, **args: ats_databases.run(a, 'databases.' + op, args)
    day = lambda at: datetime.datetime.fromtimestamp(at).strftime('%Y-%m-%d %H:%M') if at else 'never'
    size = lambda n: '?' if n is None else f'{n / 1024 ** 2:.1f} MB'

    def pick(items, what, show):
        if not items:
            say(f'  No {what} yet.')
            return None
        for i, item in enumerate(items, 1):
            say(f'    [{i}] {show(item)}')
        choice = ask(f'  Which {what}? ').strip()
        return items[int(choice) - 1] if choice.isdigit() and 1 <= int(choice) <= len(items) else None

    def once(out):
        shown = out.get('shown_once')
        if shown:
            say('\n  Shown only now. Keep it somewhere safe:')
            say('    Secret:          ' + shown['secret'])
            say('    On this server:  ' + shown['url'])
            if shown['web'] and out['public']:
                say('    From outside:    ' + shown['web'])

    while True:
        data = run('list')
        engine, databases = data['engine'], data['databases']
        say('\n  ── Databases ──')
        if not engine['ready']:
            say('  Not set up on this server yet. ATS will install PostgreSQL and run its own copy of it.')
            if ask('  Set up databases now? (y/N): ').strip().lower() != 'y':
                return
            try:
                run('setup')
                say('  Ready.')
            except Exception as error:
                say('  ' + str(error).splitlines()[0][:300])
                return
            continue
        say(f"  PostgreSQL {engine['version'] or ''} is {'running' if engine['running'] else 'NOT running: ' + str(engine['error'])}. Address for outside access: {engine['host'] or 'not chosen'}")
        for d in databases:
            say(f"  {'◉' if d['public'] else '●'} {d['name']:<24} {size(d['size']):>10}  last backup {day(d['last_backup'])}"
                + (f"  used by {', '.join(s['name'] for s in d['services'])}" if d['services'] else '') + ('  · open to the outside' if d['public'] else ''))
        say('    [1] Create a database     [2] Link to a service      [3] Unlink a service')
        say('    [4] New secret            [5] Outside access on/off  [6] Choose the address')
        say('    [7] Back up now           [8] Restore a backup       [9] Bring a backup back as a new database')
        say('    [10] Delete a database    [11] Where services keep their data   [12] Restart PostgreSQL   [0] Back')
        choice = ask('  Choose: ').strip()
        name = lambda d: d['name']
        try:
            if choice in ('0', ''):
                return
            if choice == '1':
                once(run('create', name=ask('  Name (lowercase letters, digits, - or _): ')))
            elif choice == '2':
                d = pick(databases, 'database', name)
                s = pick(data['services'], 'service', lambda x: f"{x['service']}: {x['label']}") if d else None
                if s:
                    replace = ask(f"  {s['service']} gets DATABASE_URL and restarts. If it already has one, replace it? (y/N): ").strip().lower() == 'y'
                    run('link', name=d['name'], service=s['service'], replace=replace)
                    say(f"  {s['service']} now has DATABASE_URL. Its code has to use it: an app that opens a SQLite file itself goes on doing that.")
            elif choice == '3':
                d = pick([x for x in databases if x['services']], 'database', name)
                s = pick(d['services'], 'service', lambda x: x['name']) if d else None
                if s:
                    run('unlink', name=d['name'], service=s['name'])
                    say('  Unlinked.')
            elif choice == '4':
                d = pick(databases, 'database', name)
                if d:
                    access = 'read' if ask('  [1] Read and write  [2] Read only: ').strip() == '2' else 'write'
                    if ask('  The old secret stops working at once. Go on? (y/N): ').strip().lower() == 'y':
                        once(run('secret', name=d['name'], access=access, action='reset'))
            elif choice == '5':
                d = pick(databases, 'database', lambda x: f"{x['name']} (outside access {'on' if x['public'] else 'off'})")
                if d and (d['public'] or ask(f"  Anyone with the secret will reach {d['name']} from the internet. Turn it on? (y/N): ").strip().lower() == 'y'):
                    out = run('public', name=d['name'], on=not d['public'])
                    say('  ' + (f"Open at {out['web']}" if out['public'] else 'Closed.'))
                    for note in out['warnings']:
                        say('  Note: ' + note)
            elif choice == '6':
                host = ask(f"  Address for all databases [{engine['host'] or engine['suggested_host']}]: ").strip() or engine['host'] or engine['suggested_host']
                for note in run('host', domain=host).get('warnings', []):
                    say('  Note: ' + note)
            elif choice == '7':
                d = pick(databases, 'database', name)
                if d:
                    say('  Made ' + run('backup', name=d['name'], gdrive=engine['drive'])['filename'])
            elif choice in ('8', '9'):
                d = pick(databases, 'database', name) if choice == '8' else None
                if choice == '8' and not d:
                    continue
                b = pick(run('backups', **({'name': d['name']} if d else {}))['backups'][:30], 'backup', lambda x: f"{x['name']}  {day(x['created'])}  {size(x['size'])}  {x['location']}  {x['reason']}")
                if b and d:
                    run('restore', name=d['name'], backup_id=b['id'], confirm=ask(f"  Type {d['name']} to put it back to {day(b['created'])}: ").strip())
                    say('  Restored. How it was just before is in its backups.')
                elif b:
                    made = run('revive', name=ask('  Name for the new database: '), backup_id=b['id'])
                    once(run('secret', name=made['name'], access='write', action='reset'))
            elif choice == '10':
                d = pick(databases, 'database', name)
                if d:
                    out = run('delete', name=d['name'], confirm=ask(f"  Type {d['name']} to delete it: ").strip())
                    say('  Deleted. Its last backup stays: ' + out['last_backup']['filename'])
            elif choice == '11':
                for s in data['services']:
                    say(f"    {s['service']:<28} {s['label']}{'' if s['confirmed'] else ' (found, not confirmed)'}: {s['evidence']}")
                    if s['note']:
                        say('      ' + s['note'])
            elif choice == '12':
                run('engine', action='restart')
                say('  Restarted.')
        except Exception as error:
            say('  ' + (str(error).splitlines() or [type(error).__name__])[0][:300])
