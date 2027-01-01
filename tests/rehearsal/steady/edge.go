// A stand-in for Cloudflare's edge: real cloudflared processes connect to it over HTTP/2, register, and get the visitors of their hosts.
// fakeedge cert.pem key.pem map.json : tunnels on :7844, visitors on :8080, state on :8081. It is strict: a visit that a connector drops is not tried again.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"golang.org/x/net/http2"

	"github.com/cloudflare/cloudflared/tunnelrpc"
	"github.com/cloudflare/cloudflared/tunnelrpc/pogs"
)

type link struct {
	tunnel string
	from   string
	index  byte
	cc     *http2.ClientConn
	ready  atomic.Bool
}

var mu sync.Mutex
var links = map[*link]bool{}
var turn atomic.Uint64

type reg struct{ l *link }

func (r reg) RegisterConnection(_ context.Context, _ pogs.TunnelAuth, id uuid.UUID, index byte, _ *pogs.ConnectionOptions) (*pogs.ConnectionDetails, error) {
	r.l.tunnel, r.l.index = id.String(), index
	r.l.ready.Store(true)
	fmt.Println(time.Now().Format("05.000"), "up", r.l.from, index)
	return &pogs.ConnectionDetails{UUID: uuid.New(), Location: "LAB"}, nil
}
func (r reg) UnregisterConnection(context.Context) {
	r.l.ready.Store(false)
	fmt.Println(time.Now().Format("05.000"), "leaving", r.l.from, r.l.index)
	go func() {
		time.Sleep(50 * time.Millisecond)
		for i := 0; i < 800 && r.l.cc.State().StreamsActive > 0; i++ {
			time.Sleep(50 * time.Millisecond)
		}
		r.l.cc.Close()
	}()
}
func (r reg) UpdateLocalConfiguration(context.Context, []byte) error { return nil }

type stream struct {
	io.Reader
	io.Writer
	c []io.Closer
}

func (s stream) Close() error {
	for _, x := range s.c {
		x.Close()
	}
	return nil
}

func serve(conn net.Conn) {
	t := &http2.Transport{AllowHTTP: true}
	cc, err := t.NewClientConn(conn)
	if err != nil {
		return
	}
	l := &link{cc: cc, from: conn.RemoteAddr().String()}
	mu.Lock()
	links[l] = true
	mu.Unlock()
	defer func() { mu.Lock(); delete(links, l); mu.Unlock(); conn.Close(); fmt.Println(time.Now().Format("05.000"), "gone", l.from, l.index) }()
	pr, pw := io.Pipe()
	req, _ := http.NewRequest("GET", "http://edge/", pr)
	req.Header.Set("Cf-Cloudflared-Proxy-Connection-Upgrade", "control-stream")
	resp, err := cc.RoundTrip(req)
	if err != nil {
		fmt.Println("control:", err)
		return
	}
	_ = tunnelrpc.NewRegistrationServer(reg{l}).Serve(context.Background(), stream{resp.Body, pw, []io.Closer{resp.Body, pw}})
	l.ready.Store(false)
	resp.Body.Close()
	for i := 0; i < 400 && !cc.State().Closed && cc.State().StreamsActive > 0; i++ {
		time.Sleep(50 * time.Millisecond)
	}
}

func main() {
	pair, err := tls.LoadX509KeyPair(os.Args[1], os.Args[2])
	if err != nil {
		panic(err)
	}
	ln, err := tls.Listen("tcp", ":7844", &tls.Config{Certificates: []tls.Certificate{pair}, NextProtos: []string{"h2"}})
	if err != nil {
		panic(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				continue
			}
			go serve(c)
		}
	}()
	go http.ListenAndServe(":8081", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		n := map[string]int{}
		for l := range links {
			if l.ready.Load() {
				n[l.tunnel]++
			}
		}
		json.NewEncoder(w).Encode(n)
	}))
	http.ListenAndServe(":8080", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hosts := map[string]string{}
		b, _ := os.ReadFile(os.Args[3])
		_ = json.Unmarshal(b, &hosts)
		mu.Lock()
		var found []*link
		for l := range links {
			if l.ready.Load() && l.tunnel == hosts[r.Host] {
				found = append(found, l)
			}
		}
		mu.Unlock()
		if len(found) == 0 {
			http.Error(w, "no connector", 530)
			return
		}
		l := found[int(turn.Add(1))%len(found)]
		out := r.Clone(r.Context())
		out.URL.Scheme, out.URL.Host, out.RequestURI = "http", r.Host, ""
		resp, err := l.cc.RoundTrip(out)
		if err != nil {
			http.Error(w, "lost: "+err.Error(), 502)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		if _, err := io.Copy(w, resp.Body); err != nil {
			panic(http.ErrAbortHandler)
		}
	}))
}
