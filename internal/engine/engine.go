// Package engine starts the transports for one local, TCP-only SOCKS5 proxy.
package engine

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/faresbazed/Ragner-Rocket/internal/aggregate"
)

type Profile struct {
	Name          string   `json:"name"`
	Mode          string   `json:"mode"`
	Port          int      `json:"port"`
	Sessions      int      `json:"sessions"`
	Link          string   `json:"link"`
	NS            string   `json:"ns"`
	Pubkey        string   `json:"pubkey"`
	Resolver      string   `json:"resolver"`
	Cert          string   `json:"cert"`
	Host          string   `json:"host"`
	SSHPort       int      `json:"sshPort"`
	Username      string   `json:"username"`
	Password      string   `json:"password"`
	PrivateKey    string   `json:"privateKey"`
	KeyPassphrase string   `json:"keyPassphrase"`
	TLS           string   `json:"tls"`
	Fingerprint   string   `json:"fingerprint"`
	SNI           string   `json:"sni"`
	Payload       string   `json:"payload"`
	Proxy         string   `json:"proxy"`
	Endpoints     []string `json:"endpoints"`
}

// UpstreamHosts returns only the first hop resolved on this machine. The VPN
// handles DNS tunnel resolvers separately. Looking up hosts behind a proxy or
// DNS transport locally would disclose names and can cause a bootstrap loop.
func (p Profile) UpstreamHosts() []string {
	switch p.Mode {
	case "ssh", "tls", "ws", "xray":
	default:
		return nil
	}
	var host string
	if p.Proxy != "" {
		u, err := url.Parse(p.Proxy)
		if err != nil {
			return nil
		}
		host = u.Hostname()
	} else if p.Mode == "xray" {
		peer, err := parseLink(p.Link)
		if err != nil {
			return nil
		}
		host = peer.host
	} else {
		host = p.Host
	}
	if !validHost(host) || net.ParseIP(host) != nil {
		return nil
	}
	return []string{strings.TrimSuffix(strings.ToLower(host), ".")}
}

type Stats = aggregate.Stats

type Run struct {
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	server aggregate.Server
}

func (r *Run) Close()                { r.cancel(); r.wg.Wait() }
func (r *Run) Done() <-chan struct{} { return r.ctx.Done() }
func (r *Run) Stats() Stats          { s := r.server.Stats(); s.Running = r.ctx.Err() == nil; return s }
func (r *Run) watch(f func()) {
	r.wg.Add(1)
	go func() { defer r.wg.Done(); defer r.cancel(); f() }()
}
func listen(port int) (net.Listener, error) {
	return net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
}
func local(port int) string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) }
func validHost(s string) bool {
	if net.ParseIP(s) != nil {
		return true
	}
	s = strings.TrimSuffix(s, ".")
	if len(s) > 253 {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if len(part) < 1 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}
		for _, c := range part {
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}
func validPort(n int) bool { return n > 0 && n <= 65535 }
func validEndpoint(s string) bool {
	host, port, e := net.SplitHostPort(s)
	n, ne := strconv.Atoi(port)
	return e == nil && validHost(host) && ne == nil && validPort(n) && strconv.Itoa(n) == port
}

type plan struct {
	Profile
	dns, slip, ssh, xray bool
	proxy                *url.URL
	resolverFlag         string
	certificate          []byte
	peer                 peer
}

func prepare(p Profile) (plan, error) {
	q := plan{Profile: p}
	if !validPort(p.Port) {
		return q, errors.New("choose a local port from 1 to 65535")
	}
	switch p.Mode {
	case "local":
		q.Sessions = len(p.Endpoints)
		for _, ep := range p.Endpoints {
			host, port, _ := net.SplitHostPort(ep)
			if !validEndpoint(ep) || !(net.ParseIP(host).IsLoopback() || strings.EqualFold(host, "localhost")) || port == strconv.Itoa(p.Port) {
				return q, errors.New("local SOCKS endpoints must use a loopback IP and a different port")
			}
		}
	case "ssh", "tls", "ws":
		q.ssh = true
	case "slipstream-ssh":
		q.slip = true
		q.ssh = true
	case "slowdns", "slowdns-xray":
		q.dns = true
		q.ssh = true
		q.xray = p.Mode == "slowdns-xray"
	case "slipstream", "slipstream-xray":
		q.slip = true
		q.xray = p.Mode == "slipstream-xray"
	case "xray":
		q.xray = true
	default:
		return q, errors.New("choose a supported transport")
	}
	if q.Sessions < 1 || q.Sessions > 32 {
		return q, errors.New("choose 1 to 32 sessions")
	}
	if p.Proxy != "" {
		u, err := url.Parse(p.Proxy)
		if err != nil || !(u.Scheme == "http" || u.Scheme == "https" || u.Scheme == "socks5") || !validEndpoint(u.Host) || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
			return q, errors.New("use http://, https:// or socks5:// with a proxy host and port")
		}
		if u.User != nil {
			user := u.User.Username()
			pass, _ := u.User.Password()
			if user == "" || pass == "" || len(user) > 255 || len(pass) > 255 || strings.Contains(user, ":") {
				return q, errors.New("invalid proxy login")
			}
		}
		if u.Port() == strconv.Itoa(p.Port) && (net.ParseIP(u.Hostname()).IsLoopback() || strings.EqualFold(strings.TrimSuffix(u.Hostname(), "."), "localhost")) {
			return q, errors.New("proxy cannot point to this listener")
		}
		q.proxy = u
	}
	if p.SNI != "" && !validHost(p.SNI) {
		return q, errors.New("invalid TLS server name")
	}
	if p.TLS != "" && p.TLS != "auto" && p.TLS != "on" && p.TLS != "off" {
		return q, errors.New("choose SSH TLS auto, on, or off")
	}
	if q.ssh {
		if p.Username == "" || p.Password == "" && p.PrivateKey == "" {
			return q, errors.New("enter your SSH username and password or private key")
		}
		if p.PrivateKey != "" {
			if _, err := parseSSHKey(p.PrivateKey, p.KeyPassphrase); err != nil {
				return q, errors.New("enter a valid SSH private key and passphrase")
			}
		} else if p.KeyPassphrase != "" {
			return q, errors.New("a key passphrase requires an SSH private key")
		}
		if !q.dns && (!validHost(p.Host) || !validPort(p.SSHPort)) {
			return q, errors.New("enter your SSH host and port")
		}
		fp, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(p.Fingerprint, "SHA256:"))
		if !strings.HasPrefix(p.Fingerprint, "SHA256:") || err != nil || len(fp) != 32 {
			return q, errors.New("enter the SSH server key fingerprint (SHA256:…)")
		}
	}
	if q.dns || q.slip {
		q.NS = strings.TrimSuffix(p.NS, ".")
		if !validHost(q.NS) || net.ParseIP(q.NS) != nil || !strings.Contains(q.NS, ".") {
			return q, errors.New("enter the DNS tunnel domain")
		}
		q.resolverFlag = "-udp"
		if q.dns && strings.HasPrefix(p.Resolver, "https://") {
			u, err := url.Parse(p.Resolver)
			if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || !validHost(u.Hostname()) {
				return q, errors.New("invalid HTTPS resolver URL")
			}
			q.resolverFlag = "-doh"
		} else {
			if validHost(p.Resolver) {
				q.Resolver = net.JoinHostPort(p.Resolver, "53")
			}
			if !validEndpoint(q.Resolver) {
				return q, errors.New("enter the resolver IP or host and optional port")
			}
		}
		if q.dns {
			b, e := hex.DecodeString(p.Pubkey)
			if e != nil || len(b) != 32 {
				return q, errors.New("enter the 64 hex digits of the SlowDNS public key")
			}
		} else {
			der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(p.Cert))
			if block, _ := pem.Decode([]byte(p.Cert)); block != nil && block.Type == "CERTIFICATE" {
				der = block.Bytes
				err = nil
			}
			if _, e := x509.ParseCertificate(der); e != nil || err != nil {
				return q, errors.New("enter a Slipstream certificate in PEM or base64 DER format")
			}
			q.certificate = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		}
	}
	if q.xray {
		peer, e := parseLink(p.Link)
		if e != nil {
			return q, e
		}
		if p.SNI != "" && peer.secure {
			peer.sni = p.SNI
		}
		if p.Payload != "" && peer.network != "ws" && peer.network != "xhttp" && peer.network != "splithttp" {
			return q, errors.New("Xray HTTP headers require a WebSocket or XHTTP link")
		}
		if p.Payload != "" {
			path, header, err := payload(p.Payload, peer.wsHost, peer.port, peer.path)
			if err != nil {
				return q, err
			}
			peer.path = path
			peer.headers = header
		}
		if peer.udp && (q.proxy != nil || q.dns || q.slip || q.ssh) {
			return q, errors.New("KCP needs a direct connection; remove the proxy, SSH and DNS tunnel settings")
		}
		q.peer = peer
	} else if p.Payload != "" {
		if q.dns || !q.ssh {
			return q, errors.New("a raw HTTP upgrade requires SSH, SSH over TLS, or SSH WebSocket")
		}
		if _, _, e := sshPayload(p); e != nil {
			return q, e
		}
	}
	return q, nil
}

// Start reserves the application listener first and exposes it only after
// every lane has started. Cancellation or a child exit tears down the whole run.
func Start(ctx context.Context, p Profile) (*Run, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	q, err := prepare(p)
	if err != nil {
		return nil, err
	}
	ln, err := listen(p.Port)
	if err != nil {
		return nil, fmt.Errorf("local port %d is unavailable", p.Port)
	}
	r := &Run{}
	r.ctx, r.cancel = context.WithCancel(ctx)
	var certPath string
	if q.slip {
		// The CLI accepts the public server certificate only as a file. Re-encode
		// just the DER certificate, never a supplied PEM bundle or private key.
		dir, e := os.MkdirTemp("", "rocket-cert-")
		if e != nil {
			ln.Close()
			r.Close()
			return nil, errors.New("cannot prepare the public certificate")
		}
		certPath = filepath.Join(dir, "server.pem")
		if e = os.WriteFile(certPath, q.certificate, 0600); e != nil {
			os.RemoveAll(dir)
			ln.Close()
			r.Close()
			return nil, errors.New("cannot write the public certificate")
		}
		r.watch(func() { <-r.ctx.Done(); os.RemoveAll(dir) })
	}
	startup, done := context.WithTimeout(r.ctx, 50*time.Second)
	defer done()
	r.server.Lanes = make([]aggregate.Dial, q.Sessions)
	var wg sync.WaitGroup
	var fail sync.Once
	for i := range q.Sessions {
		wg.Add(1)
		go func() {
			defer wg.Done()
			lane, e := r.startLane(startup, q, i, certPath)
			if e != nil {
				fail.Do(func() { err = fmt.Errorf("session %d: %w", i+1, e); r.cancel() })
				return
			}
			r.server.Lanes[i] = lane
		}()
	}
	wg.Wait()
	if err == nil {
		err = startup.Err()
	}
	if err != nil {
		ln.Close()
		r.Close()
		return nil, err
	}
	r.watch(func() { r.server.ServeContext(r.ctx, ln) })
	return r, nil
}
func (r *Run) startLane(ctx context.Context, q plan, i int, certPath string) (aggregate.Dial, error) {
	dial := aggregate.Dial(aggregate.Direct)
	if q.Mode == "local" {
		dial = aggregate.SOCKS(dial, q.Endpoints[i], "", "")
	}
	var endpoint string
	var err error
	if q.dns || q.slip {
		if q.dns {
			endpoint, err = r.launch(ctx, "dnstt-client", func(port int) ([]string, []byte) {
				return []string{q.resolverFlag, q.Resolver, "-pubkey", q.Pubkey, q.NS, local(port)}, nil
			}, false)
		} else {
			// Slipstream exposes a local SOCKS endpoint. For SSH, use it to
			// open exactly the configured SSH host and port through the tunnel.
			endpoint, err = r.launch(ctx, "slipstream-client", func(port int) ([]string, []byte) {
				return []string{"--tcp-listen-host", "127.0.0.1", "--tcp-listen-port", strconv.Itoa(port), "--domain", q.NS, "--resolver", q.Resolver, "--cert", certPath}, nil
			}, true)
			if q.ssh {
				dial = aggregate.SOCKS(dial, endpoint, "", "")
			} else {
				dial = aggregate.SOCKS(dial, endpoint, "", "")
			}
		}
		if err != nil {
			return nil, err
		}
	}
	if q.ssh {
		sshTarget := endpoint
		dialTarget := endpoint
		if !q.dns && !q.slip {
			sshTarget = net.JoinHostPort(q.Host, strconv.Itoa(q.SSHPort))
			dialTarget = sshTarget
			dial = withProxy(dial, q.proxy)
		} else if q.slip {
			sshTarget = net.JoinHostPort(q.Host, strconv.Itoa(q.SSHPort))
			dialTarget = sshTarget
		}
		dial, err = r.openSSH(ctx, q, dialTarget, sshTarget, dial)
		if err != nil {
			return nil, err
		}
	}
	if q.dns || q.slip || !q.ssh {
		dial = withProxy(dial, q.proxy)
	}
	if q.xray {
		// Chained lanes (proxy, SSH, DNS tunnel) carry TCP only, so Xray dials a
		// local relay that this lane forwards through the chain. A direct UDP
		// transport such as KCP has to reach the server itself.
		target := net.JoinHostPort(q.peer.host, strconv.Itoa(q.peer.port))
		var e error
		relay := target
		if !q.peer.udp {
			ln, err := listen(0)
			if err != nil {
				return nil, errors.New("cannot reserve an Xray relay port")
			}
			r.watch(func() { aggregate.Forward(r.ctx, ln, dial, target) })
			relay = local(ln.Addr().(*net.TCPAddr).Port)
		}
		endpoint, e = r.launch(ctx, "xray", func(port int) ([]string, []byte) {
			return []string{"run", "-format", "json", "-c", "stdin:"}, q.peer.config(port, relay)
		}, true)
		if e != nil {
			return nil, e
		}
		return aggregate.SOCKS(aggregate.Direct, endpoint, "", ""), nil
	}
	return dial, nil
}
