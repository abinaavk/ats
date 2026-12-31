"""The line between two ATS servers that hold copies of the same site (ats_copies.py): encrypted, and each end proves who it is.

Runs as its own service under a user without rights, from a root-owned copy outside the ATS checkout. It knows nothing about
sites or databases. It joins sockets:

  other server  --TLS, both certificates pinned-->  this process  -->  a set's PostgreSQL, or the ATS daemon's socket here
  a program here  -->  a socket this process listens on  --TLS-->  the same at the other server

The other server is tried at its private addresses first, then through its Cloudflare tunnel (`cloudflared access tcp`). A wrong
machine at a private address cannot answer: its certificate is not the one the Monitor handed over.

  python3 ats_link.py <folder with link.json, key.pem and cert.pem> <folder for sockets>
"""
import asyncio
import contextlib
import hashlib
import json
import os
import shutil
import signal
import socket
import ssl
import sys
import time

LINE = 4096
DIRECT, TUNNEL, HELLO = 2, 12, 10         # seconds to wait for a private address, for the tunnel, and for the first line
MOST = 200                                # connections at once


def fingerprint(pem):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()


def alive(sock):
    """A line that is cut must be noticed in seconds, not in two hours."""
    with contextlib.suppress(OSError, AttributeError):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        for option, value in ((socket.TCP_KEEPIDLE, 5), (socket.TCP_KEEPINTVL, 3), (socket.TCP_KEEPCNT, 3), (socket.TCP_USER_TIMEOUT, 12000), (socket.TCP_NODELAY, 1)):
            sock.setsockopt(socket.IPPROTO_TCP, option, value)


async def pipe(reader, writer):
    while True:
        data = await reader.read(65536)
        if not data:
            return
        writer.write(data)
        await writer.drain()


async def join(one, two):
    """Pass everything both ways until either side ends."""
    tasks = [asyncio.create_task(pipe(one[0], two[1])), asyncio.create_task(pipe(two[0], one[1]))]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await close(one[1], two[1])


async def close(*writers):
    for writer in writers:
        writer.close()
    for writer in writers:
        with contextlib.suppress(Exception):
            await asyncio.wait_for(writer.wait_closed(), 5)


class Link:
    def __init__(self, folder, run):
        self.folder, self.run, self.conf, self.stamp = folder, run, {'peers': {}, 'pg': {}, 'out': {}}, None
        self.inward, self.outward, self.ways, self.children, self.count = None, {}, {}, {}, 0

    # ── configuration ───────────────────────────────────────────────────────
    def load(self):
        path = os.path.join(self.folder, 'link.json')
        stamp = os.stat(path).st_mtime_ns
        if stamp == self.stamp:
            return False
        with open(path) as stream:
            conf = json.load(stream)
        peers = {ident: dict(p, print=fingerprint(p['cert'])) for ident, p in conf.get('peers', {}).items()}
        self.conf, self.stamp = dict(conf, peers=peers, pg=conf.get('pg', {}), out=conf.get('out', {})), stamp
        self.context = self.tls(ssl.PROTOCOL_TLS_SERVER, peers.values()) if peers else None
        return True

    def tls(self, side, peers):
        context = ssl.SSLContext(side)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.check_hostname = False                        # the certificate itself is what is checked, not a name in it
        context.verify_mode = ssl.CERT_REQUIRED
        context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
        context.load_cert_chain(os.path.join(self.folder, 'cert.pem'), os.path.join(self.folder, 'key.pem'))
        for peer in peers:
            context.load_verify_locations(cadata=peer['cert'])
        return context

    async def follow(self):
        """Keep the listeners the same as link.json, which ATS rewrites."""
        while True:
            try:
                if self.load():
                    await self.listen()
            except (OSError, ValueError, KeyError, ssl.SSLError) as error:
                print('link.json:', error, flush=True)
            await asyncio.sleep(1)

    async def listen(self):
        if self.inward:
            for server in self.inward:
                server.close()
        self.inward = []
        for address in self.conf.get('listen', ['127.0.0.1']) if self.context else ():
            try:
                self.inward.append(await asyncio.start_server(self.arrived, address, self.conf['port'], ssl=self.context, ssl_handshake_timeout=HELLO))
            except OSError as error:                          # an address this machine no longer has
                print(f'Not listening on {address}: {error.strerror}', flush=True)
        wanted = {os.path.join(self.run, f'peer-{ident[:8]}.sock'): (ident, {'to': 'ats'}, 0o600) for ident in self.conf['peers']}
        for name, ident in self.conf['out'].items():
            if ident in self.conf['peers']:
                folder = os.path.join(self.run, name)
                os.makedirs(folder, mode=0o755, exist_ok=True)
                wanted[os.path.join(folder, '.s.PGSQL.5432')] = (ident, {'to': 'pg', 'set': name}, 0o777)
        for path in set(self.outward) - set(wanted):
            self.outward.pop(path).close()
            with contextlib.suppress(FileNotFoundError):
                os.unlink(path)
        for path, (ident, hello, mode) in wanted.items():
            if path not in self.outward:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(path)
                self.outward[path] = await asyncio.start_unix_server(lambda r, w, ident=ident, hello=hello: self.leaving(r, w, ident, hello), path)
                os.chmod(path, mode)

    # ── from the other server ───────────────────────────────────────────────
    async def arrived(self, reader, writer):
        try:
            alive(writer.get_extra_info('socket'))
            seen = hashlib.sha256(writer.get_extra_info('ssl_object').getpeercert(True)).hexdigest()
            ident = next(i for i, p in self.conf['peers'].items() if p['print'] == seen)
            hello = json.loads(await asyncio.wait_for(reader.readuntil(b'\n'), HELLO))
            if self.count >= MOST:
                raise PermissionError('Too many connections')
            if hello['to'] == 'ats':
                other = await asyncio.open_unix_connection(os.path.join(self.run, 'ats.sock'))
                other[1].write(json.dumps({'peer': ident}).encode() + b'\n')
            else:
                target = self.conf['pg'].get(hello.get('set'))
                if hello['to'] != 'pg' or not target or target['peer'] != ident:
                    raise PermissionError('That is not open to this server')
                other = await asyncio.open_unix_connection(target['socket'])
        except Exception as error:
            with contextlib.suppress(Exception):
                writer.write(f'no {str(error)[:200]}\n'.encode())
                await writer.drain()
            return await close(writer)
        self.count += 1
        try:
            writer.write(b'ok\n')
            await join((reader, writer), other)
        finally:
            self.count -= 1

    # ── to the other server ─────────────────────────────────────────────────
    async def leaving(self, reader, writer, ident, hello):
        try:
            other = await self.dial(ident)
            other[1].write(json.dumps(hello).encode() + b'\n')
            answer = (await asyncio.wait_for(other[0].readuntil(b'\n'), HELLO)).decode(errors='replace').strip()
            if answer != 'ok':
                await close(other[1])
                raise ConnectionError(answer[3:] or 'refused')
        except Exception as error:
            self.note(ident, None, str(error) or type(error).__name__)
            return await close(writer)
        self.note(ident, 'ok')
        await join((reader, writer), other)

    async def dial(self, ident):
        peer, last = self.conf['peers'][ident], None
        context = self.tls(ssl.PROTOCOL_TLS_CLIENT, [peer])

        async def attempt(host, port, seconds):
            streams = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=context, server_hostname='ats'), seconds)
            alive(streams[1].get_extra_info('socket'))
            return streams
        direct = [a for a in peer.get('addresses', [])]
        known = self.ways.get(ident, {}).get('way')
        if known in direct:
            direct = [known] + [a for a in direct if a != known]
        if direct and not (known == 'tunnel' and time.time() - self.ways[ident].get('looked', 0) < 60):
            tasks = {asyncio.create_task(attempt(*a.rsplit(':', 1), DIRECT)): a for a in direct}
            found, waiting = None, set(tasks)
            while waiting and not found:
                done, waiting = await asyncio.wait(waiting, return_when=asyncio.FIRST_COMPLETED)
                found = next((t for t in done if not t.cancelled() and not t.exception()), None)
                last = next((t.exception() for t in done if t.exception()), last)
            for task in waiting:
                task.cancel()
            for result in await asyncio.gather(*waiting, return_exceptions=True):
                if isinstance(result, tuple):
                    result[1].close()
            if found:
                self.note(ident, None, way=tasks[found])
                return found.result()
            self.ways.setdefault(ident, {})['looked'] = time.time()
        if peer.get('host'):
            port = await self.tunnel(ident, peer['host'])
            streams = await attempt('127.0.0.1', port, TUNNEL)
            self.note(ident, None, way='tunnel')
            return streams
        raise last or ConnectionError('No address of the other server is known')

    async def tunnel(self, ident, host):
        """A cloudflared of our own that leads to the other server's tunnel. Returns its port here."""
        child = self.children.get(ident)
        if child and child['host'] == host and child['process'].returncode is None:
            return child['port']
        program = os.environ.get('ATS_CLOUDFLARED_BIN') or shutil.which('cloudflared', path='/usr/local/bin:/usr/bin:/bin')
        if not program:
            raise ConnectionError('cloudflared is not installed here')
        if child and child['process'].returncode is None:
            child['process'].terminate()
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            port = probe.getsockname()[1]
        process = await asyncio.create_subprocess_exec(program, 'access', 'tcp', '--hostname', host, '--url', f'127.0.0.1:{port}', stdin=asyncio.subprocess.DEVNULL,
                                                       stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        self.children[ident] = {'process': process, 'port': port, 'host': host}
        for _ in range(50):
            with contextlib.suppress(OSError):
                _, writer = await asyncio.open_connection('127.0.0.1', port)
                writer.close()
                return port
            await asyncio.sleep(.1)
        raise ConnectionError('cloudflared did not start')

    def note(self, ident, ok=None, error=None, way=None):
        """How the other server was last reached, for the Monitor's page."""
        state = self.ways.setdefault(ident, {})
        if way:
            state['way'] = way
        if ok or error:
            state.update(ok=bool(ok), error=error, at=time.time())
            path = os.path.join(self.run, 'state.json')
            with contextlib.suppress(OSError):
                with open(path + '.new', 'w') as stream:
                    json.dump({k: {x: v.get(x) for x in ('way', 'ok', 'error', 'at')} for k, v in self.ways.items()}, stream)
                os.replace(path + '.new', path)


async def main(folder, run):
    link, end = Link(folder, run), asyncio.Event()
    for sign in (signal.SIGTERM, signal.SIGINT):
        asyncio.get_running_loop().add_signal_handler(sign, end.set)
    task = asyncio.create_task(link.follow())
    await end.wait()
    task.cancel()
    for child in link.children.values():
        if child['process'].returncode is None:
            child['process'].terminate()
    os._exit(0)                                               # open connections end with it


if __name__ == '__main__':
    asyncio.run(main(*sys.argv[1:3]))
