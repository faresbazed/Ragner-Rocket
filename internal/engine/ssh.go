package engine

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/faresbazed/Ragner-Rocket/internal/aggregate"
	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"
)

func secure(ctx context.Context, c net.Conn, name string) (net.Conn, error) {
	return secureWith(ctx, c, name, false)
}

func secureWith(ctx context.Context, c net.Conn, name string, insecure bool) (net.Conn, error) {
	t := tls.Client(c, &tls.Config{ServerName: name, MinVersion: tls.VersionTLS12, InsecureSkipVerify: insecure})
	if err := t.HandshakeContext(ctx); err != nil {
		c.Close()
		return nil, errors.New("TLS handshake failed; check the server name and certificate")
	}
	return t, nil
}

func withProxy(base aggregate.Dial, u *url.URL) aggregate.Dial {
	if u == nil {
		return base
	}
	user, pass := "", ""
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	if u.Scheme == "socks5" {
		return aggregate.SOCKS(base, u.Host, user, pass)
	}
	return func(ctx context.Context, target string) (net.Conn, error) {
		if !validEndpoint(target) {
			return nil, errors.New("invalid HTTP proxy destination")
		}
		c, err := base(ctx, u.Host)
		if err != nil {
			return nil, err
		}
		if u.Scheme == "https" {
			c, err = secure(ctx, c, u.Hostname())
			if err != nil {
				return nil, err
			}
		}
		stop := context.AfterFunc(ctx, func() { c.Close() })
		defer stop()
		req := &http.Request{Method: "CONNECT", URL: &url.URL{Opaque: target}, Host: target, Header: make(http.Header)}
		if user != "" {
			req.SetBasicAuth(user, pass)
			req.Header.Set("Proxy-Authorization", req.Header.Get("Authorization"))
			req.Header.Del("Authorization")
		}
		return upgrade(c, req, 200)
	}
}

type buffered struct {
	net.Conn
	r *bufio.Reader
}

func (c *buffered) Read(b []byte) (int, error) { return c.r.Read(b) }
func (c *buffered) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}
func upgrade(c net.Conn, req *http.Request, status int) (net.Conn, error) {
	if err := req.Write(c); err != nil {
		c.Close()
		return nil, errors.New("could not send HTTP handshake")
	}
	lim := &io.LimitedReader{R: c, N: 32768}
	reader := bufio.NewReader(lim)
	resp, err := http.ReadResponse(reader, req)
	if err != nil || resp.StatusCode != status {
		c.Close()
		return nil, fmt.Errorf("HTTP handshake failed (expected status %d)", status)
	}
	lim.N = 1 << 62
	return &buffered{c, reader}, nil
}

// Allow one HTTP Upgrade request for the configured destination. Hosts,
// methods, framing and hop-by-hop headers are managed by the transport.
func payload(template, host string, port int, path string) (string, http.Header, error) {
	invalid := errors.New("use a single GET /path HTTP/1.1 upgrade or headers for the configured host")
	if len(template) > 16384 {
		return "", nil, invalid
	}
	text := strings.NewReplacer("[host]", host, "[port]", strconv.Itoa(port), "[crlf]", "\n", "\r\n", "\n", `\r\n`, "\n").Replace(template)
	lines := strings.Split(strings.TrimSpace(text), "\n")
	if strings.HasPrefix(lines[0], "GET ") {
		fields := strings.Fields(lines[0])
		if len(fields) != 3 || fields[2] != "HTTP/1.1" {
			return "", nil, invalid
		}
		path = fields[1]
		lines = lines[1:]
	}
	if _, err := url.ParseRequestURI(path); err != nil || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return "", nil, invalid
	}
	h := make(http.Header)
	for _, line := range lines {
		k, v, ok := strings.Cut(line, ":")
		if !ok || k == "" || strings.ContainsAny(v, "\x00\r\n") {
			return "", nil, invalid
		}
		for _, c := range k {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return "", nil, invalid
			}
		}
		k = http.CanonicalHeaderKey(k)
		v = strings.TrimSpace(v)
		switch k {
		case "Host":
			if !strings.EqualFold(v, host) && !strings.EqualFold(v, net.JoinHostPort(host, strconv.Itoa(port))) {
				return "", nil, invalid
			}
		case "Connection":
			if !strings.EqualFold(v, "Upgrade") {
				return "", nil, invalid
			}
		case "Upgrade":
			if !strings.EqualFold(v, "websocket") {
				return "", nil, invalid
			}
		case "Content-Length", "Transfer-Encoding", "Proxy-Authorization", "Trailer", "Expect", "Proxy-Connection":
			return "", nil, invalid
		default:
			if strings.HasPrefix(strings.ToLower(k), "sec-websocket-") {
				return "", nil, invalid
			}
			h.Set(k, v)
		}
	}
	return path, h, nil
}

type wsStream struct {
	net.Conn
	ws     *websocket.Conn
	reader io.Reader
}

func (c *wsStream) Read(p []byte) (int, error) {
	for {
		if c.reader == nil {
			t, r, err := c.ws.NextReader()
			if err != nil {
				return 0, err
			}
			if t != websocket.BinaryMessage {
				return 0, errors.New("expected a binary WebSocket frame")
			}
			c.reader = r
		}
		n, e := c.reader.Read(p)
		if e != io.EOF {
			return n, e
		}
		c.reader = nil
		if n != 0 {
			return n, nil
		}
	}
}
func (c *wsStream) Write(p []byte) (int, error) {
	if err := c.ws.WriteMessage(websocket.BinaryMessage, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func sshPayload(p Profile) (string, http.Header, error) {
	path := "/ragnar-sshws"
	if p.Mode == "ws" {
		path += "f"
	}
	if p.Payload == "" {
		return path, nil, nil
	}
	return payload(p.Payload, p.Host, p.SSHPort, path)
}

func handshake(ctx context.Context, q plan, c net.Conn) (net.Conn, error) {
	if q.dns {
		return c, nil
	}
	if q.Payload == "" && q.Mode != "ws" {
		return c, nil
	}
	path, h, e := sshPayload(q.Profile)
	if e != nil {
		return nil, e
	}
	u, _ := url.ParseRequestURI(path)
	// Ragnar's /ragnar-sshws path carries raw SSH after HTTP 101. Its
	// /ragnar-sshwsf variant carries SSH inside binary WebSocket frames.
	framed := strings.HasPrefix(u.Path, "/ragnar-sshwsf") || (q.Mode == "ws" && !strings.HasPrefix(u.Path, "/ragnar-sshws"))
	if !framed {
		h.Set("Connection", "Upgrade")
		h.Set("Upgrade", "websocket")
		return upgrade(c, &http.Request{Method: "GET", Host: q.Host, URL: u, Header: h}, 101)
	}
	d := websocket.Dialer{NetDialContext: func(context.Context, string, string) (net.Conn, error) { return c, nil }, HandshakeTimeout: 15 * time.Second}
	u.Scheme = "ws"
	u.Host = net.JoinHostPort(q.Host, strconv.Itoa(q.SSHPort))
	ws, _, e := d.DialContext(ctx, u.String(), h)
	if e != nil {
		return nil, errors.New("WebSocket upgrade failed")
	}
	ws.SetReadLimit(2 << 20)
	return &wsStream{Conn: c, ws: ws}, nil
}
func parseSSHKey(text, passphrase string) (ssh.Signer, error) {
	if passphrase != "" {
		if signer, err := ssh.ParsePrivateKeyWithPassphrase([]byte(text), []byte(passphrase)); err == nil {
			return signer, nil
		}
	}
	return ssh.ParsePrivateKey([]byte(text))
}

func sshTLSMode(q plan) string {
	switch q.TLS {
	case "on":
		return "on"
	case "off":
		return "off"
	case "auto", "":
		if q.Mode == "tls" || q.Mode == "ws" {
			return "on"
		}
		return "off"
	default:
		return "off"
	}
}

// Count input below SSH's channel buffers. Even an upload-only connection
// receives window updates from the server. A local Write proves much less.
type sshTransport struct {
	net.Conn
	received atomic.Int64
}

func (c *sshTransport) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.received.Add(int64(n))
	return n, err
}

func (r *laneRun) openSSH(ctx context.Context, q plan, dialTarget, sshTarget string, dial aggregate.Dial) (aggregate.Dial, error) {
	raw, err := dial(ctx, dialTarget)
	if err != nil {
		return nil, errors.New("cannot reach the SSH server or proxy")
	}
	socket := raw
	stop := context.AfterFunc(ctx, func() { socket.Close() })
	defer stop()
	tlsMode := sshTLSMode(q)
	if tlsMode == "on" {
		name := q.SNI
		if name == "" {
			name = q.Host
		}
		secured, tlsErr := secureWith(ctx, raw, name, q.AllowInsecure)
		if tlsErr == nil {
			raw = secured
		} else {
			return nil, tlsErr
		}
	}
	c, err := handshake(ctx, q, raw)
	if err != nil {
		raw.Close()
		return nil, err
	}
	var mismatch error
	fp := q.Fingerprint
	auth := make([]ssh.AuthMethod, 0, 3)
	if q.PrivateKey != "" {
		signer, e := parseSSHKey(q.PrivateKey, q.KeyPassphrase)
		if e != nil {
			raw.Close()
			return nil, errors.New("invalid SSH private key or passphrase")
		}
		auth = append(auth, ssh.PublicKeys(signer))
	}
	if q.Password != "" {
		auth = append(auth, ssh.Password(q.Password))
		auth = append(auth, ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
			answers := make([]string, len(questions))
			for i := range answers {
				answers[i] = q.Password
			}
			return answers, nil
		}))
	}
	cfg := ssh.ClientConfig{
		User:              q.Username,
		Auth:              auth,
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			seen := ssh.FingerprintSHA256(key)
			if fp == "" {
				r.hostKey.Store(seen)
				return nil
			}
			if seen != fp {
				mismatch = fmt.Errorf("SSH server key mismatch; the server presented %s. Verify the change with the server operator before creating a new profile", seen)
				return mismatch
			}
			return nil
		}}
	r.ssh = &sshTransport{Conn: c}
	conn, chans, reqs, err := ssh.NewClientConn(r.ssh, sshTarget, &cfg)
	if err != nil {
		raw.Close()
		if mismatch != nil {
			return nil, mismatch
		}
		return nil, errors.New("SSH handshake or login failed; check tunnel settings and account")
	}
	client := ssh.NewClient(conn, chans, reqs)
	r.watch(func() { <-r.ctx.Done(); raw.Close(); client.Close() })
	r.watch(func() { client.Wait() })
	r.health = r.sshProbe(client)
	return func(ctx context.Context, addr string) (net.Conn, error) { return client.DialContext(ctx, "tcp", addr) }, nil
}
