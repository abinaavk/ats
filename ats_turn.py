"""Waiting for a lock instead of failing at once, for the jobs the Monitor starts (docs/jobs.md in ats-monitor).

Jobs for the same service take turns before they start (job_run.py). What is left are the locks held by something that is not a job: a nightly
backup, a push that deploys, the menu in a terminal, or another service's change to the tunnel. A person at the menu wants to hear "busy" at
once. A job has nobody waiting at a terminal, so it says what it waits for and goes on when the lock is free.
"""
import os
import time


def patience():
    """Seconds this process may wait for a lock: set by job_run.py, 0 everywhere else."""
    try:
        return max(0, min(3600, float(os.environ.get('ATS_JOB_WAIT') or 0)))
    except ValueError:
        return 0


def wait(take, busy, say=None, pause=0.5):
    """take() until it no longer raises `busy`, for as long as patience() allows. The last refusal is passed on."""
    end, told = time.monotonic() + patience(), False
    while True:
        try:
            return take()
        except busy as error:
            if time.monotonic() >= end:
                raise
            if say and not told:
                told = True
                say(f'{error}. Waiting for it to finish...')
            time.sleep(pause)
