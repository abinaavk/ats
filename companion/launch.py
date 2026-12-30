"""Where `python app.py` listens when it is run directly (production uses gunicorn, which reads MONITOR_BIND itself)."""
import os

DEFAULT = ('127.0.0.1', 9998)


def direct_bind(environ=os.environ):
    """(host, port): the documented default is 127.0.0.1:9998, changed only by MONITOR_BIND.

    Never every interface by default: the Monitor is a login to a root shell and is meant to sit behind the tunnel. A value that
    does not parse falls back to the safe default instead of to "everywhere".
    """
    value = (environ.get('MONITOR_BIND') or '%s:%d' % DEFAULT).strip()
    host, _, port = value.rpartition(':')
    try:
        number = int(port)
        if not host or not 1 <= number <= 65535:
            raise ValueError
    except ValueError:
        return DEFAULT
    return host.strip('[]'), number
