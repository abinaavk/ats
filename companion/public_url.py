"""The address people and apps reach this Monitor at."""
import os

from flask import current_app, request


def base():
    """https://monitor.example.com, without a slash at the end. MONITOR_PUBLIC_URL wins; else the address of this request."""
    fixed = os.environ.get('MONITOR_PUBLIC_URL', '').strip().rstrip('/')
    if fixed:
        return fixed
    # Cloudflare's tunnel reaches the Monitor over plain HTTP on this machine, so the scheme seen here is not the visitor's.
    return ('https' if current_app.config['SESSION_COOKIE_SECURE'] else request.scheme) + '://' + request.host
