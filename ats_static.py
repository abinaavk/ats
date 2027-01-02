"""The web server of a static site: the files a build made (or a repository of plain HTML), nothing else.

    python3 ats_static.py --port 8012 --root /srv/api/site/dist --log /srv/api/site/logs/access.log

Runs as the service user behind the Cloudflare tunnel, from a copy ATS puts where that user may read it (ats_apps.install_static).
Standard library only, and it looks at the disk for each request, so new files are served without a restart.

  /about      about, about/index.html (with a redirect to /about/) or about.html
  not found   the site's own 404.html when it has one; otherwise, with --app, index.html, for an app that has its routes in the
              browser (never for something that looks like a file, so a missing script is a 404 and not a page)

Hidden: names that start with a dot (except .well-known), what --hide names, and links that lead out of the folder.
"""
import argparse
import datetime
import email.utils
import http.server
import mimetypes
import os
import posixpath
import re
import socket
import stat
import sys
import threading
import urllib.parse

BLOCK = 256 * 1024
# main.8f3a1c2b.js, index-Dk3PxQ9a.css: the name changes with the content, so a browser may keep it for good. Only in the folders where
# build tools put such files, and only when it looks like a hash: a picture someone replaces under the same name has to be asked for again.
BUILT = re.compile(r'/(?:assets|static|_next/static|_astro|_nuxt|_app/immutable|build|js|css)/')
HASHED = re.compile(r'[.-](?:(?=[a-f0-9]*[0-9])(?=[a-f0-9]*[a-f])[a-f0-9]{8,64}|(?=[\w-]*[0-9])(?=[\w-]*[a-z])(?=[\w-]*[A-Z])[A-Za-z0-9_-]{8,64})\.\w{2,12}$')
TYPES = {'.js': 'text/javascript', '.mjs': 'text/javascript', '.css': 'text/css', '.html': 'text/html', '.htm': 'text/html', '.json': 'application/json', '.map': 'application/json',
         '.svg': 'image/svg+xml', '.wasm': 'application/wasm', '.webp': 'image/webp', '.avif': 'image/avif', '.woff': 'font/woff', '.woff2': 'font/woff2',
         '.txt': 'text/plain', '.md': 'text/plain', '.xml': 'application/xml', '.webmanifest': 'application/manifest+json', '.ico': 'image/x-icon'}


def kind(path):
    ext = os.path.splitext(path)[1].lower()
    found = TYPES.get(ext) or mimetypes.guess_type(path)[0] or 'application/octet-stream'
    return found + '; charset=utf-8' if found.startswith('text/') or found in ('application/json', 'application/xml', 'application/manifest+json') else found


class Site:
    def __init__(self, root, hide=(), app=True):
        self.root, self.hide, self.app = root, set(hide), app

    def _file(self, parts):
        """The path of a regular file inside the folder, or None."""
        path = os.path.join(self.root, *parts)
        real, root = os.path.realpath(path), os.path.realpath(self.root)
        if real != root and not real.startswith(root.rstrip('/') + '/'):
            return None
        try:
            return real if stat.S_ISREG(os.stat(real).st_mode) else None
        except (OSError, ValueError):
            return None

    def find(self, url):
        """(status, file or None, address to redirect to or None) for the path of a request."""
        path = urllib.parse.unquote(url, errors='replace')
        parts = [p for p in posixpath.normpath('/' + path.replace('\\', '/')).split('/') if p]
        if '\0' in path or any(p.startswith('.') and p != '.well-known' for p in parts) or parts and parts[0] in self.hide:
            return self._missing(parts)
        found = self._file(parts) if parts and not path.endswith('/') else None
        if found:
            return 200, found, None
        index = self._file(parts + ['index.html'])
        if index:
            if parts and not path.endswith('/'):
                return 301, None, '/' + urllib.parse.quote('/'.join(parts)) + '/'
            return 200, index, None
        page = self._file(parts[:-1] + [parts[-1] + '.html']) if parts else None
        return (200, page, None) if page else self._missing(parts)

    def _missing(self, parts):
        own = self._file(['404.html'])
        if own:
            return 404, own, None
        if not self.app or parts and ('.' in parts[-1] or parts[0] in self.hide):
            return 404, None, None
        home = self._file(['index.html'])
        return (200, home, None) if home else (404, None, None)


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version, server_version, sys_version, timeout = 'HTTP/1.1', 'ATS', '', 75
    site, log = None, None

    def version_string(self):
        return self.server_version

    def log_message(self, form, *values):
        if self.log:
            who = self.headers.get('CF-Connecting-IP') or self.client_address[0] if getattr(self, 'headers', None) else self.client_address[0]
            line = '%s [%s] %s' % (who, datetime.datetime.now().astimezone().strftime('%d/%b/%Y:%H:%M:%S %z'), form % values)
            self.log.write(re.sub(r'[\x00-\x1f\x7f]', '?', line) + '\n')
            self.log.flush()

    def _end(self, status, body=b'', **headers):
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name.replace('_', '-'), value)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)

    def do_GET(self):
        target = self.path.split('#', 1)[0]
        path, _, query = target.partition('?')
        status, name, moved = self.site.find(path)
        if moved:
            return self._end(status, Location=moved + ('?' + query if query else ''), Cache_Control='no-cache')
        if not name:
            return self._end(404, b'Not found\n', Content_Type='text/plain; charset=utf-8', Cache_Control='no-cache')
        try:
            stream = open(name, 'rb')
        except OSError:
            return self._end(404, b'Not found\n', Content_Type='text/plain; charset=utf-8', Cache_Control='no-cache')
        with stream:
            info = os.fstat(stream.fileno())
            tag = '"%x-%x"' % (info.st_mtime_ns, info.st_size)
            common = {'ETag': tag, 'Last-Modified': email.utils.formatdate(info.st_mtime, usegmt=True), 'X-Content-Type-Options': 'nosniff',
                      'Cache-Control': 'public, max-age=31536000, immutable' if status == 200 and BUILT.search(path) and HASHED.search(path) and path.endswith(os.path.basename(name)) else 'no-cache'}
            if status == 200 and self._unchanged(tag, info.st_mtime):
                self.send_response(304)
                for key, value in common.items():
                    self.send_header(key, value)
                return self.end_headers()
            start, end, partial = 0, info.st_size, None
            if status == 200:
                partial = self._range(info.st_size, tag)
                if partial == 'outside':
                    return self._end(416, Content_Range='bytes */%d' % info.st_size)
                if partial:
                    start, end = partial
            self.send_response(206 if partial else status)
            for key, value in common.items():
                self.send_header(key, value)
            self.send_header('Content-Type', kind(name))
            self.send_header('Accept-Ranges', 'bytes')
            if partial:
                self.send_header('Content-Range', 'bytes %d-%d/%d' % (start, end - 1, info.st_size))
            self.send_header('Content-Length', str(end - start))
            self.end_headers()
            if self.command != 'HEAD':
                stream.seek(start)
                left = end - start
                while left > 0:
                    block = stream.read(min(BLOCK, left))
                    if not block:                              # cut short by a new version of the file: the browser must not take this for the whole
                        self.close_connection = True
                        return
                    self.wfile.write(block)
                    left -= len(block)

    do_HEAD = do_GET

    def _refuse(self):
        self.close_connection = True                           # its body is not read, so nothing after it can be understood
        self._end(405, b'Only GET and HEAD\n', Allow='GET, HEAD', Content_Type='text/plain; charset=utf-8', Connection='close')

    do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = _refuse

    def _unchanged(self, tag, changed):
        given = self.headers.get('If-None-Match')
        if given is not None:
            return given.strip() == '*' or tag in [x.strip().removeprefix('W/') for x in given.split(',')]
        try:
            return email.utils.parsedate_to_datetime(self.headers.get('If-Modified-Since') or '').timestamp() >= int(changed)
        except (TypeError, ValueError, OverflowError):
            return False

    def _range(self, size, tag):
        """(start, end) of the one stretch asked for, 'outside', or None to send everything."""
        found = re.fullmatch(r'bytes=(\d{0,18})-(\d{0,18})', (self.headers.get('Range') or '').strip())
        if not found or found.group(0) == 'bytes=-' or self.headers.get('If-Range', tag) != tag:
            return None
        first, last = found.groups()
        start, end = (int(first), min(size, int(last) + 1) if last else size) if first else (max(0, size - int(last)), size)
        return (start, end) if start < end and start < size else 'outside'


class Server(http.server.ThreadingHTTPServer):
    """One thread per connection, and at most MOST of them. Every service of the server runs as the same user, with one limit on threads
    for all of them: many slow connections to one static site must not leave the other sites without threads. Past MOST, connections wait
    in the queue until a thread is free."""
    daemon_threads, request_queue_size = True, 128
    MOST = 64

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.slots = threading.BoundedSemaphore(self.MOST)

    def process_request(self, request, client_address):
        self.slots.acquire()
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError, socket.timeout)):
            super().handle_error(request, client_address)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--port', type=int, required=True)
    parser.add_argument('--root', required=True)
    parser.add_argument('--log')
    parser.add_argument('--hide', default='')
    parser.add_argument('--app', action='store_true')
    args = parser.parse_args(argv)
    Handler.site = Site(args.root, [x for x in args.hide.split(',') if x], args.app)
    if args.log:
        Handler.log = open(args.log, 'a', encoding='utf-8', errors='replace')
    if not os.path.isfile(os.path.join(args.root, 'index.html')):
        print(f'There is no index.html in {args.root}', file=sys.stderr, flush=True)
    server = Server(('127.0.0.1', args.port), Handler)
    print(f'Serving {args.root} on 127.0.0.1:{args.port}', flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == '__main__':
    main()
