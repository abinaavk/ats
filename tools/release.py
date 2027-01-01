#!/usr/bin/env python3
"""The version CHANGELOG.md names at its top, and the files of its release. Used by .github/workflows/release.yml; see docs/releases.md.

    python3 tools/release.py version           v1.2.3
    python3 tools/release.py notes             what changed in it, as written in CHANGELOG.md
    python3 tools/release.py files FOLDER      <repo>-v1.2.3.tar.gz of the checked-out commit, and SHA256SUMS
    python3 tools/release.py check             exit 1 when CHANGELOG.md cannot be read that way
"""
import hashlib
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
REPO = 'ats-monitor' if (ROOT / 'manage_api.py').is_file() else 'ats'
HEADING = re.compile(r'^## (v\d{1,4}\.\d{1,4}\.\d{1,4})\s*$', re.M)


def newest(text):
    """(version, notes) of the top section. Every version has one section, newest first, with at least one "- " line."""
    parts = HEADING.split(text)[1:]
    found = list(zip(parts[::2], (notes.strip() for notes in parts[1::2])))
    if not found:
        raise ValueError('CHANGELOG.md has no section like "## v1.2.3"')
    numbers = [tuple(map(int, version[1:].split('.'))) for version, _ in found]
    if numbers != sorted(set(numbers), reverse=True):
        raise ValueError('The versions in CHANGELOG.md are not in order, newest first')
    version, notes = found[0]
    if not re.search(r'^- \S', notes, re.M):
        raise ValueError(f'{version} has no line that says what changed')
    return version, notes


def files(version, folder):
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    name = f'{REPO}-{version}.tar.gz'
    links = [line for line in subprocess.run(['git', '-C', str(ROOT), 'ls-files', '-s'], capture_output=True, text=True, check=True).stdout.splitlines() if line.startswith('120000')]
    if links:                                    # the updater and the installer refuse an archive with links
        raise ValueError('A release cannot hold links: ' + links[0].split('\t')[-1])
    subprocess.run(['git', '-C', str(ROOT), 'archive', '--format=tar.gz', f'--prefix={REPO}-{version}/', '-o', str((folder / name).resolve()), 'HEAD'], check=True)
    others = sorted(p for p in folder.iterdir() if p.is_file() and p.name not in (name, 'SHA256SUMS'))
    lines = [f'{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n' for path in [folder / name, *others]]
    (folder / 'SHA256SUMS').write_text(''.join(lines))
    return [folder / name, folder / 'SHA256SUMS', *others]


def main(argv):
    try:
        version, notes = newest((ROOT / 'CHANGELOG.md').read_text())
        if argv == ['version']:
            print(version)
        elif argv == ['notes']:
            print(notes)
        elif argv == ['check']:
            print(f'{REPO} {version}')
        elif len(argv) == 2 and argv[0] == 'files':
            print('\n'.join(map(str, files(version, argv[1]))))
        else:
            sys.exit(__doc__)
    except (ValueError, OSError) as error:
        sys.exit(f'release: {error}')


if __name__ == '__main__':
    main(sys.argv[1:])
