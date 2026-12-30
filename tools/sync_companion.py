"""Copy the files the Monitor's host adapter needs from an ats-monitor checkout into companion/.

    python3 tools/sync_companion.py ../ats-monitor           copy, and record where they came from
    python3 tools/sync_companion.py ../ats-monitor --check   only say whether companion/ is up to date (exit 1 when not)

Follows the imports of remote_host.py, so a new module there is picked up. Never edit companion/ by hand: change ats-monitor.
"""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

COMPANION = Path(__file__).resolve().parent.parent / 'companion'
NOTE = 'Copied from ats-monitor with tools/sync_companion.py. Change it there, never here.'


def needed(source, start='remote_host'):
    """Every module of the checkout that remote_host.py imports, directly or through another one."""
    found, queue = set(), [start]
    while queue:
        name = queue.pop()
        if name in found:
            continue
        found.add(name)
        for node in ast.walk(ast.parse((source / (name + '.py')).read_text())):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module] if isinstance(node, ast.ImportFrom) and node.module else []
            queue += [n for n in names if (source / (n + '.py')).is_file()]
    return sorted(n + '.py' for n in found)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('source', type=Path)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args(argv)
    source = args.source.resolve()
    if not (source / 'remote_host.py').is_file():
        parser.error(f'{source} is not an ats-monitor checkout')
    files = needed(source)
    here = {p.name for p in COMPANION.glob('*.py')} if COMPANION.is_dir() else set()
    if args.check:
        differ = sorted(here ^ set(files)) + [f for f in files if f in here and digest(COMPANION / f) != digest(source / f)]
        print('companion/ is up to date' if not differ else 'companion/ differs from ats-monitor: ' + ', '.join(differ))
        return 1 if differ else 0
    COMPANION.mkdir(exist_ok=True)
    for name in here - set(files):
        (COMPANION / name).unlink()
    for name in files:
        shutil.copyfile(source / name, COMPANION / name)
    commit = subprocess.run(['git', '-C', str(source), 'rev-parse', 'HEAD'], capture_output=True, text=True).stdout.strip()
    (COMPANION / 'SOURCE.json').write_text(json.dumps({'note': NOTE, 'commit': commit, 'files': {f: digest(COMPANION / f) for f in files}}, indent=1) + '\n')
    print(f'{len(files)} files from {commit[:7] or "a checkout without git"}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
