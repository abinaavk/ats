"""Small helpers shared by the Monitor's two local terminals (the host shell and the container shell).

They exist because a terminal is attached to a program the Monitor does not control: that program may stop reading its input,
ignore a hang-up, or leave background jobs behind, and none of that may be allowed to stall the server for everyone else.
"""
import fcntl
import os
import select
import signal
import time


def set_nonblocking(fd):
    """Never let a write to this PTY block the server (all terminals share one event loop)."""
    fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) | os.O_NONBLOCK)


def write_all(fd, data, timeout=2.0):
    """Write `data` to a non-blocking PTY master, waiting at most `timeout` seconds in total.

    A program that is not reading its input (a raw-mode editor, `top`, a busy server) lets the kernel buffer fill; a blocking write
    would then freeze the whole Monitor. Returns the number of bytes accepted, which is less than len(data) when the program did not
    read in time (the rest is dropped). Raises OSError if the terminal has ended.
    """
    view, sent, deadline = memoryview(data), 0, time.monotonic() + timeout
    while view:
        try:
            count = os.write(fd, view)
        except BlockingIOError:
            if time.monotonic() >= deadline:
                break
            select.select([], [fd], [], 0.05)           # cooperative under gevent's monkey patching
            continue
        view, sent = view[count:], sent + count
    return sent


def hangup(pid, sleep=time.sleep, grace=1.5):
    """End a terminal's process group and reap it without blocking the event loop.

    The group gets SIGHUP first: bash then forwards it to its background jobs (`sleep 300 &`, a dev server), which a straight SIGKILL
    would orphan and leave running. Only a shell that ignores the hang-up is forced. `pid` must be the session/group leader, which
    is what pty.fork() and a start_new_session child are. Returns True once the process has been reaped.
    """
    reaped = False
    for sig, wait in ((signal.SIGHUP, grace), (signal.SIGKILL, None)):
        try:
            os.killpg(pid, sig)
        except (ProcessLookupError, PermissionError):
            pass
        waited = 0.0
        while not reaped:
            try:
                reaped = bool(os.waitpid(pid, os.WNOHANG)[0])
            except ChildProcessError:
                reaped = True
            if reaped or (wait is not None and waited >= wait):
                break
            sleep(0.02)
            waited += 0.02
        if reaped:
            break
    try:
        os.killpg(pid, signal.SIGKILL)                   # sweep anything left in the group
    except (ProcessLookupError, PermissionError):
        pass
    return reaped
