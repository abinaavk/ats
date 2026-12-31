"""Run a test module's tests side by side, each in a process of its own: python3 tests/in_parallel.py test_move [how many at once]
For tests that mostly wait (whole servers starting, time running out)."""
import concurrent.futures
import os
from pathlib import Path
import subprocess
import sys
import unittest

HERE = Path(__file__).resolve().parent


def names(suite):
    for item in suite:
        yield from names(item) if isinstance(item, unittest.TestSuite) else [item.id()]


def run(name):
    r = subprocess.run([sys.executable, '-W', 'ignore', '-m', 'unittest', name], cwd=HERE, env=dict(os.environ, PYTHONPATH=str(HERE.parent)), capture_output=True, text=True, timeout=600)
    return name, r.returncode, r.stdout + r.stderr


def main(module, workers=4):
    sys.path[:0] = [str(HERE), str(HERE.parent)]
    failed = 0
    with concurrent.futures.ThreadPoolExecutor(int(workers)) as pool:
        for done in concurrent.futures.as_completed([pool.submit(run, n) for n in names(unittest.defaultTestLoader.loadTestsFromName(module))]):
            name, code, text = done.result()
            print(('ok    ' if not code else 'FAIL  ') + name + (' (skipped)' if 'skipped=' in text else ''), flush=True)
            for line in text.splitlines():
                if line.startswith('  ') and not code:        # what a test measured
                    print('        ' + line.strip(), flush=True)
            if code:
                failed += 1
                print(text[-6000:], flush=True)
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main(*sys.argv[1:]))
