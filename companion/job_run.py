"""The process of one job (docs/jobs.md). Started by manage_api.start_job, outside the unit of whoever asked for it:

    python3 job_run.py JOB_FOLDER ats -- <ATS_CLI> --api <op>          stdin: the arguments, as JSON
    python3 job_run.py JOB_FOLDER command -- docker pull nginx         its output becomes the result

It waits until the jobs that arrived earlier for the same thing are over, marks that it began, and then becomes the ATS command (the
same process, so it is followed by one PID), or runs the program and writes its result. Standard library only, no threads.
"""
import fcntl
import json
import os
import re
import subprocess
import sys
import time
from contextlib import contextmanager

JOB = re.compile(r'[0-9a-f]{16}')
EVERYTHING = 'system:ats'                  # an update of ATS itself changes the code the others run: it and they never overlap
BUSY_WAIT = 600                            # seconds ATS may wait for a lock that something else than a job holds (ats_turn.py)
OUTPUT = 64 * 1024


def alive(pid, ticks=None):
    """True if pid is a live (non-zombie) process and, when known, the same one we started."""
    try:
        with open(f'/proc/{int(pid)}/stat') as f:
            fields = f.read().rsplit(')', 1)[-1].split()
    except (OSError, ValueError, TypeError):
        return False
    if not fields or fields[0] in ('Z', 'X'):
        return False
    if ticks is not None:
        try:
            return int(fields[19]) == int(ticks)               # another number: the pid was used again
        except (IndexError, ValueError):
            pass
    return True


@contextmanager
def locked(root):
    fd = os.open(os.path.join(root, '.lock'), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)                       # closing releases it


def read(folder):
    try:
        with open(os.path.join(folder, 'meta.json')) as f:
            meta = json.load(f)
        return meta if isinstance(meta, dict) else None
    except (OSError, ValueError):
        return None


def clash(mine, other):
    return mine == other or EVERYTHING in (mine, other)


def ahead(root, meta):
    """The job this one has to wait for, or None: the earliest one before it, for the same thing, that is still alive."""
    best = None
    for entry in os.listdir(root):
        if not JOB.fullmatch(entry) or entry == meta['id']:
            continue
        other = read(os.path.join(root, entry))
        if other and other.get('status') == 'running' and clash(meta.get('lock'), other.get('lock')) and \
                (other.get('order') or 0, entry) < (meta.get('order') or 0, meta['id']) and alive(other.get('pid'), other.get('ticks')):
            if best is None or (other.get('order') or 0) < (best.get('order') or 0):
                best = other
    return best


def say(event):
    os.write(1, (json.dumps(event) + '\n').encode())


def wait_for_turn(folder):
    """True when it is this job's turn, False when it was taken back before that."""
    root, meta = os.path.dirname(folder), None
    while not meta:                        # written right after this process was started
        meta = read(folder)
        if not meta:
            time.sleep(0.02)
    told, pause = None, 0.1
    while True:
        with locked(root):                 # so that it is never taken back and begun at once
            if os.path.exists(os.path.join(folder, 'cancel')):
                return False
            first = ahead(root, meta)
            if first is None:
                open(os.path.join(folder, 'began'), 'w').close()
                return True
        if first['id'] != told:
            told = first['id']
            say({'t': 'log', 'lvl': 'info', 'm': f"Waiting for its turn: {first.get('op')} of {first.get('name')} runs first."})
        time.sleep(pause)
        pause = min(pause * 1.5, 2)


def main(argv):
    folder, kind, command = os.path.abspath(argv[0]), argv[1], argv[3:]
    if not wait_for_turn(folder):
        say({'t': 'result', 'ok': False, 'code': 'cancelled', 'error': 'Cancelled before it started. Nothing was changed.'})
        return 0
    if kind == 'ats':
        os.environ['ATS_JOB_WAIT'] = str(BUSY_WAIT)
        os.execvp(command[0], command)
    done = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out, err = (x.decode('utf-8', 'replace')[-OUTPUT:].strip() for x in (done.stdout, done.stderr))
    say({'t': 'result', 'ok': True, 'data': {'out': out}} if done.returncode == 0 else
        {'t': 'result', 'ok': False, 'code': 'failed', 'error': err or f'{command[0]} ended with {done.returncode}'})
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
