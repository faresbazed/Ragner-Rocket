package engine

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faresbazed/Ragner-Rocket/internal/aggregate"
	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"
)

const id = "4bd42ae0-b11b-4b83-9715-3ed8d721b14e"

func newListener(t *testing.T) net.Listener {
	t.Helper()
	ln, e := listen(0)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}
func portOf(ln net.Listener) int { return ln.Addr().(*net.TCPAddr).Port }
func freePort(t *testing.T) int {
	ln := newListener(t)
	n := portOf(ln)
	ln.Close()
	return n
}
func dial(t *testing.T, port int, target string) net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	c, e := aggregate.SOCKS(aggregate.Direct, local(port), "", "")(ctx, target)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(6 * time.Second))
	return c
}
func run(t *testing.T, p Profile) *Run {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	r, e := Start(ctx, p)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(r.Close)
	return r
}

func TestSSHSessionPool(t *testing.T) {
	// A minimal SSH server supports direct-tcpip only. Include a session ID
	// in each response after the client half-closes its upload direction.
	ln := newListener(t)
	_, private, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	signer, e := ssh.NewSignerFromKey(private)
	if e != nil {
		t.Fatal(e)
	}
	var logins atomic.Int32
	cfg := &ssh.ServerConfig{PasswordCallback: func(conn ssh.ConnMetadata, b []byte) (*ssh.Permissions, error) {
		if string(b) != "demo" || conn.User() != "demo" {
			return nil, io.ErrUnexpectedEOF
		}
		logins.Add(1)
		return nil, nil
	}}
	cfg.AddHostKey(signer)
	go func() {
		for i := 1; ; i++ {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			go func() {
				defer c.Close()
				_, chans, reqs, e := ssh.NewServerConn(c, cfg)
				if e != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					var msg struct {
						Host       string
						Port       uint32
						Origin     string
						OriginPort uint32
					}
					if ch.ChannelType() != "direct-tcpip" || ssh.Unmarshal(ch.ExtraData(), &msg) != nil || msg.Host != "example.invalid" || msg.Port != 443 {
						ch.Reject(ssh.Prohibited, "unexpected target")
						continue
					}
					stream, requests, e := ch.Accept()
					if e != nil {
						return
					}
					go ssh.DiscardRequests(requests)
					go func() {
						defer stream.Close()
						stream.Write([]byte{byte(i)})
						io.Copy(stream, stream)
					}()
				}
			}()
		}
	}()
	p := Profile{Mode: "ssh", Sessions: 2, Port: freePort(t), Username: "demo", Password: "demo", Host: "127.0.0.1", SSHPort: portOf(ln), Fingerprint: ssh.FingerprintSHA256(signer.PublicKey())}
	r := run(t, p)
	// One session starts; a second joins when concurrent streams need it.
	if s := r.Stats(); s.Online != 1 || s.Standby != 1 {
		t.Fatalf("expected one online and one standby session: %+v", s)
	}
	ids := map[byte]int{}
	open := func() net.Conn {
		c := dial(t, p.Port, "example.invalid:443")
		c.Write([]byte("demo"))
		response := make([]byte, 5)
		if _, e := io.ReadFull(c, response); e != nil || string(response[1:]) != "demo" {
			t.Fatalf("incomplete response %q %v", response, e)
		}
		ids[response[0]]++
		return c
	}
	open()
	open()
	deadline := time.Now().Add(4 * time.Second)
	for r.Stats().Online < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if r.Stats().Online != 2 {
		t.Fatalf("traffic did not grow the pool: %+v", r.Stats())
	}
	open()
	open()
	if ids[1] != 2 || ids[2] != 2 || logins.Load() != 2 {
		t.Fatalf("unexpected sessions: %v", ids)
	}
	if s := r.Stats(); s.Up != 16 || s.Down != 20 || !s.Running {
		t.Fatalf("stats: %+v", s)
	}
	for _, lane := range r.Stats().Lanes {
		if lane.Up != 8 || lane.Down != 10 || lane.State != "online" {
			t.Fatalf("per-session traffic: %+v", lane)
		}
	}
	c := dial(t, p.Port, "example.invalid:443")
	r.Close()
	closed := false
	var probe [8]byte
	for range 64 {
		if _, e := c.Read(probe[:]); e != nil {
			closed = true
			break
		}
	}
	if !closed {
		t.Fatal("active stream survived disconnect")
	}
	if s := r.Stats(); s.Running || s.Active != 0 {
		t.Fatalf("after disconnect: %+v", s)
	}
	p.Sessions = 1
	p.Fingerprint = "SHA256:" + base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	if wrong, e := Start(context.Background(), p); e == nil {
		wrong.Close()
		t.Fatal("accepted wrong server key")
	}
	if logins.Load() != 2 {
		t.Fatal("sent credentials despite host key mismatch")
	}
}

func TestHTTPProxyBufferedData(t *testing.T) {
	ln := newListener(t)
	u, _ := url.Parse("http://user:pass@" + ln.Addr().String())
	go func() {
		c, e := ln.Accept()
		if e != nil {
			return
		}
		defer c.Close()
		req, e := http.ReadRequest(bufio.NewReader(c))
		if e != nil || req.Method != "CONNECT" || req.Host != "example.invalid:443" || req.Header.Get("Proxy-Authorization") != "Basic dXNlcjpwYXNz" || req.Header.Get("Authorization") != "" {
			return
		}
		io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\nSSH-2.0-demo\r\n")
	}()
	c, e := withProxy(aggregate.Direct, u)(context.Background(), "example.invalid:443")
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	b, e := io.ReadAll(c)
	if e != nil || string(b) != "SSH-2.0-demo\r\n" {
		t.Fatalf("missing SSH banner: %q (%v)", b, e)
	}
}

func TestSSHTLSMode(t *testing.T) {
	for _, tc := range []struct{ mode, tls, want string }{
		{"ssh", "", "off"}, {"ssh", "auto", "off"}, {"ssh", "on", "on"}, {"ssh", "off", "off"},
		{"tls", "", "on"}, {"tls", "auto", "on"}, {"tls", "off", "off"},
		{"ws", "", "on"}, {"ws", "auto", "on"}, {"ws", "off", "off"},
		{"slipstream-ssh", "", "off"}, {"slipstream-ssh", "on", "on"},
	} {
		q := plan{Profile: Profile{Mode: tc.mode, TLS: tc.tls}}
		if got := sshTLSMode(q); got != tc.want {
			t.Errorf("%s/%s = %s, want %s", tc.mode, tc.tls, got, tc.want)
		}
	}
}

func TestSSHPrivateKeyParsing(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(private, "test", []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(pem.EncodeToMemory(block))
	if _, err := parseSSHKey(text, "secret"); err != nil {
		t.Fatalf("encrypted private key rejected: %v", err)
	}
	if _, err := parseSSHKey(text, "wrong"); err == nil {
		t.Fatal("accepted private key with wrong passphrase")
	}
}

func TestProfiles(t *testing.T) {
	p := Profile{Mode: "slowdns-xray", Sessions: 32, Port: 1080, Username: "demo", Password: "demo", Fingerprint: "SHA256:" + base64.RawStdEncoding.EncodeToString(make([]byte, 32)), NS: "ns.example.org.", Pubkey: strings.Repeat("a", 64), Resolver: "127.0.0.1", Link: "vless://" + id + "@node.example.org:443?type=ws&security=tls&path=/ragnar-vless", Payload: "GET /foo HTTP/1.1[crlf]Host: [host][crlf]X-Test: hello[crlf][crlf]", Proxy: "http://127.0.0.1:1234"}
	q, e := prepare(p)
	if e != nil {
		t.Fatal(e)
	}
	if q.Resolver != "127.0.0.1:53" || q.NS != "ns.example.org" || q.peer.sni != "node.example.org" || q.peer.path != "/foo" || q.peer.headers.Get("X-Test") != "hello" {
		t.Fatal("incorrect DNS normalization or upgrade")
	}
	if _, err := prepare(Profile{Mode: "slipstream-ssh", Sessions: 1, Port: 1080, NS: "ns.example.org", Resolver: "127.0.0.1", Cert: "invalid", Host: "ssh.example.org", SSHPort: 443, Username: "demo", Password: "demo", Fingerprint: p.Fingerprint}); err == nil {
		t.Fatal("accepted invalid Slipstream SSH certificate")
	}
	for _, f := range []func(*Profile){
		func(p *Profile) { p.Pubkey = "too short" }, func(p *Profile) { p.Sessions = 33 }, func(p *Profile) { p.Sessions = 0 }, func(p *Profile) { p.NS = "-bad" }, func(p *Profile) { p.Proxy = "http://broken" }, func(p *Profile) { p.Payload = "Host: other.example.org" }, func(p *Profile) { p.Payload = "X-A: b\n\nGET / HTTP/1.1" }, func(p *Profile) { p.Link = "vless://" + id + "@example.org:123?type=kcp" }, func(p *Profile) { p.Fingerprint = "SHA256:short" },
	} {
		copy := p
		f(&copy)
		if _, e := prepare(copy); e == nil {
			t.Fatal("accepted invalid profile")
		}
	}
	// A profile with no pinned key is valid: the first connection learns it.
	unpinned := p
	unpinned.Fingerprint = ""
	if _, e := prepare(unpinned); e != nil {
		t.Fatalf("a profile with no pinned SSH key was rejected: %v", e)
	}
}

// The test peer terminates VLESS locally, verifies the requested destination
// and echoes the payload. No public DNS, proxy or remote SSH account needed.
func vlessServer(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	ln := newListener(t)
	var calls atomic.Int32
	server := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/ragnar-vless" || req.Header.Get("X-Test") != "demo" {
			http.Error(w, "bad WS request", 400)
			return
		}
		ws, e := (&websocket.Upgrader{}).Upgrade(w, req, nil)
		if e != nil {
			return
		}
		defer ws.Close()
		stream := wsStream{Conn: ws.UnderlyingConn(), ws: ws}
		stream.SetDeadline(time.Now().Add(6 * time.Second))
		var header [18]byte
		if _, e := io.ReadFull(&stream, header[:]); e != nil || header[0] != 0 {
			return
		}
		if _, e := io.CopyN(io.Discard, &stream, int64(header[17])); e != nil {
			return
		}
		request := make([]byte, 4+4+5)
		if _, e := io.ReadFull(&stream, request); e != nil || !bytes.Equal(request, append([]byte{1, 1, 187, 1, 192, 0, 2, 1}, "hello"...)) {
			return
		}
		calls.Add(1)
		stream.Write(append([]byte{0, 0}, request[8:]...))
	})}
	go server.Serve(ln)
	t.Cleanup(func() { server.Close() })
	return "vless://" + id + "@" + ln.Addr().String() + "?type=ws&path=/ragnar-vless&security=none", &calls
}

func checkVLESS(t *testing.T, p Profile) {
	t.Helper()
	for range 2 {
		c := dial(t, p.Port, "192.0.2.1:443")
		io.WriteString(c, "hello")
		b := make([]byte, 5)
		if _, e := io.ReadFull(c, b); e != nil || string(b) != "hello" {
			t.Fatalf("Xray echo failed: %q, %v", b, e)
		}
		c.Close()
	}
}

func TestXrayLoopback(t *testing.T) {
	if os.Getenv("RAGNAR_TEST_XRAY") == "" {
		t.Skip("optional Xray integration test")
	}
	link, calls := vlessServer(t)
	p := Profile{Mode: "xray", Port: freePort(t), Sessions: 2, Link: link, Payload: "X-Test: demo"}
	r := run(t, p)
	checkVLESS(t, p)
	r.Close()
	if calls.Load() != 2 {
		t.Fatal("missing VLESS requests")
	}
}

// The panel serves both HTTP Upgrade with raw SSH and RFC 6455 framing. A
// custom header must not silently change a framed connection into raw SSH.
func TestWebSocketPayload(t *testing.T) {
	for _, tc := range []struct {
		name, mode, template, path string
		framed                     bool
	}{
		{"default", "ws", "", "/ragnar-sshwsf", true},
		{"framed header", "ws", "X-Test: demo", "/ragnar-sshwsf", true},
		{"framed custom path", "ws", "GET /custom?foo=bar HTTP/1.1\nX-Test: demo", "/custom?foo=bar", true},
		{"raw explicit", "ws", "GET /ragnar-sshws HTTP/1.1\nX-Test: demo", "/ragnar-sshws", false},
		{"raw header", "ssh", "X-Test: demo", "/ragnar-sshws", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.URL.RequestURI() != tc.path || req.Header.Get("Upgrade") != "websocket" || tc.template != "" && req.Header.Get("X-Test") != "demo" {
					http.Error(w, "unexpected headers", 400)
					return
				}
				if tc.framed {
					ws, err := (&websocket.Upgrader{}).Upgrade(w, req, nil)
					if err != nil {
						return
					}
					defer ws.Close()
					ws.WriteMessage(websocket.BinaryMessage, []byte("SSH-"))
					ws.WriteMessage(websocket.BinaryMessage, []byte("2.0-demo\r\n"))
					return
				}
				wire, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					return
				}
				defer wire.Close()
				io.WriteString(wire, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nSSH-2.0-demo\r\n")
			}))
			defer srv.Close()
			c, err := net.Dial("tcp", srv.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			wire, err := handshake(ctx, plan{Profile: Profile{Mode: tc.mode, Host: "127.0.0.1", SSHPort: 80, Payload: tc.template}}, c)
			if err != nil {
				t.Fatal(err)
			}
			wire.SetReadDeadline(time.Now().Add(5 * time.Second))
			var banner [14]byte
			if _, err := io.ReadFull(wire, banner[:]); err != nil || string(banner[:]) != "SSH-2.0-demo\r\n" {
				t.Fatalf("SSH banner %q, %v", banner, err)
			}
		})
	}
}

func TestRejectUntrustedTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err = secure(ctx, c, "wrong.invalid"); err == nil {
		t.Fatal("accepted untrusted TLS certificate")
	}
}

func TestSSHAllowInsecureSkipsCertificateCheck(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	addr := srv.Listener.Addr().String()
	dial := func(insecure bool) error {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			return err
		}
		s, err := secureWith(context.Background(), c, "wrong.example.org", insecure)
		if err == nil {
			s.Close()
		}
		return err
	}
	if err := dial(false); err == nil {
		t.Fatal("a wrong server name must fail certificate verification")
	}
	if err := dial(true); err != nil {
		t.Fatalf("Allow Insecure should skip certificate verification: %v", err)
	}
}
