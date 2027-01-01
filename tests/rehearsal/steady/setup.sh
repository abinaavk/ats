# in a lab container: real cloudflared, the edge stand-in, two kinds of units
mkdir -p /t && cd /t; cp /cf/cloudflared /usr/local/bin/cloudflared; cp /cf/fakeedge .
openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 9 -subj /CN=h2.cftunnel.com -addext "subjectAltName=DNS:h2.cftunnel.com,DNS:probe.cftunnel.com,DNS:quic.cftunnel.com" 2>/dev/null
T=11111111-1111-1111-1111-111111111111
echo "{\"AccountTag\":\"a\",\"TunnelSecret\":\"$(head -c32 /dev/zero|base64)\",\"TunnelID\":\"$T\"}" > cred.json
echo "{\"a.example.com\":\"$T\",\"b.example.com\":\"$T\"}" > map.json
cat > base.yml <<C
tunnel: $T
credentials-file: /t/cred.json
edge: ['127.0.0.1:7844', '127.0.0.2:7844', '127.0.0.3:7844', '127.0.0.4:7844']
protocol: http2
cacert: /t/c.pem
ingress:
  - hostname: a.example.com
    service: http://127.0.0.1:9101
  - service: http_status:404
C
cp base.yml config.yml
cat > site.py <<'P'
import http.server, time
class H(http.server.BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    def log_message(self,*a): pass
    def do_GET(self):
        self.send_response(200)
        if self.path=='/slow':
            self.send_header('Content-Length','40'); self.end_headers()
            for i in range(20): self.wfile.write(b'xx'); self.wfile.flush(); time.sleep(1)
        else: self.send_header('Content-Length','2'); self.end_headers(); self.wfile.write(b'ok')
http.server.ThreadingHTTPServer(('127.0.0.1',9101),H).serve_forever()
P
mk(){ printf "[Service]\n$2\nExecStart=$3\n" > /etc/systemd/system/$1.service; }
mk edge "WorkingDirectory=/t\nRestart=always" "/t/fakeedge /t/c.pem /t/k.pem /t/map.json"; mk site "Restart=always" "/usr/bin/python3 /t/site.py"
CMD="/usr/local/bin/cloudflared --no-autoupdate --config /t/config.yml tunnel run"
mk cloudflared-ats-11111111 "Type=notify\nRestart=always\nRestartSec=5s\nTimeoutStartSec=45s\nTimeoutStopSec=15s" "$CMD"
mk cloudflared "Type=simple\nUser=root\nGroup=root\nRestart=always\nRestartSec=5s\nTimeoutStartSec=30s\nTimeoutStopSec=30s\nKillMode=process" "$CMD"
systemctl daemon-reload; systemctl start edge site
