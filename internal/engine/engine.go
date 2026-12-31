// Package engine starts the transports behind the internal loopback bridge
// that the VPN adapter forwards traffic to.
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
	"sync/atomic"

	"github.com/faresbazed/Ragner-Rocket/internal/aggregate"
)

// Keep the stored value compatible with existing profiles and backups.
const ragnarDNSMode = "tunnelkit"

type Profile struct {
	Name     string `json:"name"`
	Mode     string `json:"mode"`
	Port     int    `json:"port"`
	Sessions int    `json:"sessions"`
	AutoPing bool   `json:"autoPing"`
	Link     string `json:"link"`
	NS       string `json:"ns"`
	Pubkey   string `json:"pubkey"`
	Resolver string `json:"resolver"`
	Cert     string `json:"cert"`
	// Empty selects the original adaptive SlowDNS behavior for older profiles.
	SessionMode  string `json:"sessionMode,omitempty"`
	KCPWindow    int    `json:"kcpWindow,omitempty"`
	QNameLimit   int    `json:"qnameLimit,omitempty"`
	EDNSSize     int    `json:"ednsSize,omitempty"`
	PollMS       int    `json:"pollMs,omitempty"`
	PollMaxMS    int    `json:"pollMaxMs,omitempty"`
	PollBurst    int    `json:"pollBurst,omitempty"`
	AutoEDNS     bool   `json:"autoEdns,omitempty"`
	AdaptivePoll bool   `json:"adaptivePoll,omitempty"`
	RankDNS      bool   `json:"rankDns,omitempty"`
	DNSQUIC      bool   `json:"dnsQuic,omitempty"`
	// Bond stripes one stream across every SlowDNS resolver with the
	// server's ragnar-bond daemon. Off by default: a single resolver
	// never pays for it, and an un-upgraded server falls back to the
	// pooled resolver path automatically.
	Bond          bool   `json:"bond"`
	Host          string `json:"host"`
	SSHPort       int    `json:"sshPort"`
	Username      string `json:"username"`
	Password      string `json:"password"`
	PrivateKey    string `json:"privateKey"`
	KeyPassphrase string `json:"keyPassphrase"`
	TLS           string `json:"tls"`
	Fingerprint   string `json:"fingerprint"`
	SNI           string `json:"sni"`
	Payload       string `json:"payload"`
	Proxy         string `json:"proxy"`

	// Manual Xray fields. A profile can be built without a share link, and
	// every field here overrides the same value parsed from one. They are
	// passed through exactly as entered: a server name that does not match
	// the certificate is a deliberate choice, not a mistake to correct.
	Proto         string `json:"proto"`
	ServerHost    string `json:"serverHost"`
	ServerPort    int    `json:"serverPort"`
	UUID          string `json:"uuid"`
	Method        string `json:"method"`
	Encryption    string `json:"encryption"`
	Network       string `json:"network"`
	Path          string `json:"path"`
	HostHeader    string `json:"hostHeader"`
	Authority     string `json:"authority"`
	Security      string `json:"security"`
	ALPN          string `json:"alpn"`
	FP            string `json:"fp"`
	Flow          string `json:"flow"`
	ServiceName   string `json:"serviceName"`
	XHTTPMode     string `json:"xhttpMode"`
	Multi         bool   `json:"multi"`
	HeaderType    string `json:"headerType"`
	Seed          string `json:"seed"`
	Extra         string `json:"extra"`
	VMessSecurity string `json:"vmessSecurity"`
	PBK           string `json:"pbk"`
	SID           string `json:"sid"`
	SPX           string `json:"spx"`
	VerifyName    string `json:"verifyName"`
	// Mux carries every session as a stream inside one connection instead of
	// opening one connection per session.
	Mux           bool   `json:"mux"`
	AllowInsecure bool   `json:"allowInsecure"`
	TFO           bool   `json:"tfo"`
	UDPRelay      string `json:"udpRelay"`
	ECH           string `json:"ech"`
	HTTP2         bool   `json:"http2"`
	Fragment      string `json:"fragment"`
	EarlyData     int    `json:"earlyData"`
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
		peer, err := p.peerFor()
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
	dns, slip, ssh, xray, bond bool
	proxy                      *url.URL
	resolverFlag               string
	resolvers                  []resolver
	certificate                []byte
	quicCertPath               string
	peer                       peer
}

// UDP depends on the entire path. Even an inner Xray cannot turn an
// SSH or DNS profile into a UDP-capable session. Native SOCKS and
// Shadowsocks datagrams also cannot traverse a TCP-only forwarder.
func (q plan) allowsUDP() bool {
	if strings.EqualFold(q.UDPRelay, "off") {
		return false
	}
	switch q.Mode {
	case "xray":
		switch q.peer.protocol {
		case "http":
			return false
		case "socks", "shadowsocks":
			return q.proxy == nil && q.peer.settings["plugin"] == nil
		case "vless", "vmess", "trojan", "anytls":
			return true
		}
	}
	return false
}

func prepare(p Profile) (plan, error) {
	q := plan{Profile: p}
	if p.Port != 0 && !validPort(p.Port) {
		return q, errors.New("choose a local port from 1 to 65535")
	}
	switch p.Mode {
	case "ssh", "tls", "ws":
		q.ssh = true
	case "slipstream-ssh":
		q.slip = true
		q.ssh = true
	case "slowdns", "slowdns-xray":
		q.dns = true
		q.xray = p.Mode == "slowdns-xray"
		// Xray can run directly over SlowDNS: dnstt-client carries the Xray
		// connection to the server's SlowDNS target (the panel's HAProxy/Xray
		// entry), so no SSH login is needed. Giving SSH credentials keeps the
		// older SSH-over-SlowDNS path working; plain slowdns always uses SSH.
		q.ssh = p.Mode == "slowdns" || p.Username != "" || p.Password != "" || p.PrivateKey != "" || p.KeyPassphrase != ""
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
	if q.dns && q.xray && !q.ssh && q.proxy != nil {
		return q, errors.New("remove the proxy: Xray over SlowDNS connects directly through the DNS tunnel")
	}
	if p.SNI != "" && !validHost(p.SNI) {
		return q, errors.New("invalid TLS server name")
	}
	if p.TLS != "" && p.TLS != "auto" && p.TLS != "on" && p.TLS != "off" {
		return q, errors.New("choose SSH TLS auto, on, or off")
	}
	if p.UDPRelay != "" && !strings.EqualFold(p.UDPRelay, "on") && !strings.EqualFold(p.UDPRelay, "off") {
		return q, errors.New("choose UDP relay on or off")
	}
	if p.Fragment != "" && p.Fragment != "off" && p.Fragment != "tlshello" {
		return q, errors.New("choose fragment off or tlshello")
	}
	if q.ssh {
		if p.Username == "" || p.Password == "" && p.PrivateKey == "" {
			return q, errors.New("enter your SSH username and password")
		}
		if p.PrivateKey != "" {
			if _, err := parseSSHKey(p.PrivateKey, p.KeyPassphrase); err != nil {
				return q, errors.New("invalid SSH key in this profile; check the imported credentials")
			}
		} else if p.KeyPassphrase != "" {
			return q, errors.New("a key passphrase requires an SSH private key")
		}
		if !q.dns && (!validHost(p.Host) || !validPort(p.SSHPort)) {
			return q, errors.New("enter your SSH host and port")
		}
		// A blank fingerprint is allowed: the first connection learns the key
		// and the dashboard offers to pin it. A filled one is still enforced.
		if p.Fingerprint != "" {
			fp, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(p.Fingerprint, "SHA256:"))
			if !strings.HasPrefix(p.Fingerprint, "SHA256:") || err != nil || len(fp) != 32 {
				return q, errors.New("invalid SSH host key fingerprint in this profile")
			}
		}
	}
	if q.dns || q.slip {
		q.NS = strings.TrimSuffix(p.NS, ".")
		if !validHost(q.NS) || net.ParseIP(q.NS) != nil || !strings.Contains(q.NS, ".") {
			return q, errors.New("enter the DNS tunnel domain")
		}
		var err error
		q.resolvers, err = parseResolvers(p.Resolver, q.dns)
		if err != nil {
			return q, err
		}
		q.Resolver, q.resolverFlag = q.resolvers[0].address, q.resolvers[0].flag
		if q.dns {
			b, e := hex.DecodeString(p.Pubkey)
			if !p.DNSQUIC && (e != nil || len(b) != 32) {
				return q, errors.New("enter the 64 hex digits of the SlowDNS public key")
			}
			if q.EDNSSize != 0 && (q.EDNSSize < 512 || q.EDNSSize > 4096) {
				return q, errors.New("choose 0 for the default EDNS or 512 to 4096 bytes")
			}

			initial, idle := p.PollMS, p.PollMaxMS
			if initial == 0 {
				initial = 500
			}
			if idle == 0 {
				idle = 10000
			}
			if initial < 20 || initial > 1000 || idle < initial || idle > 10000 || p.PollBurst < 0 || p.PollBurst > 64 {
				return q, errors.New("choose 20–1000 ms polling, an idle ceiling from that interval to 10000 ms, and 1–64 pending polls")
			}
			switch p.SessionMode {
			case "", "adaptive":
				q.bond = p.Bond && len(q.resolvers) >= 2
			case ragnarDNSMode:
				if q.KCPWindow == 0 {
					q.KCPWindow = 512
				}
				if q.QNameLimit == 0 {
					q.QNameLimit = 255
				}
				if q.KCPWindow < 32 || q.KCPWindow > 4096 {
					return q, errors.New("choose a KCP window from 32 to 4096 packets")
				}
				// KCP needs at least 50 bytes, plus 13 bytes of framing. After
				// base32 and label prefixes that takes 103 bytes before the zone.
				minName := 103 + len(q.NS) + 2
				if minName > 255 {
					return q, errors.New("the SlowDNS domain is too long for a DNS query")
				}
				if q.QNameLimit < minName || q.QNameLimit > 255 {
					return q, fmt.Errorf("choose a QNAME limit from %d to 255 bytes for this domain", minName)
				}
			default:
				return q, errors.New("choose Adaptive or RagnarDNS for SlowDNS sessions")
			}
		}
		if q.slip || p.DNSQUIC {
			der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(p.Cert))
			if block, _ := pem.Decode([]byte(p.Cert)); block != nil && block.Type == "CERTIFICATE" {
				der = block.Bytes
				err = nil
			}
			if _, e := x509.ParseCertificate(der); e != nil || err != nil {
				return q, errors.New("enter a server certificate in PEM or base64 DER format")
			}
			q.certificate = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		}
	}
	if q.xray {
		peer, e := p.peerFor()
		if e != nil {
			return q, e
		}
		// One connection with multiplexed streams costs far less than one
		// process and one handshake per session, and parallel downloads still
		// get their concurrency.
		// SlowDNS is the exception: each session is its own DNS tunnel, so
		// muxing them would collapse the pool to one lane. Force Mux off so
		// a saved profile with mux:true does not lose its sessions.
		if p.Mux && q.Sessions > 1 && !q.dns {
			peer.mux = q.Sessions
			q.Sessions = 1
		}
		if q.dns {
			peer.mux = 0
			q.Mux = false
		}
		if peer.protocol == "anytls" {
			return q, errors.New("AnyTLS is served by sing-box, which this build does not include; use one of the VLESS, VMess, Trojan or Shadowsocks links instead")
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

// Start reserves one SOCKS listener for the lifetime of the profile. The
// engines behind it can be replaced independently of that listener.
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
		return nil, errors.New("the internal bridge port is unavailable")
	}
	r := &Run{scope: newScope(ctx), port: ln.Addr().(*net.TCPAddr).Port}
	var certPath string
	if q.certificate != nil {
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
	if err := r.startSessions(q, certPath); err != nil {
		ln.Close()
		r.Close()
		return nil, err
	}
	r.server.RoundRobin = q.dns && q.SessionMode == ragnarDNSMode
	r.server.LiveLanes = r.liveLanes
	if q.allowsUDP() {
		r.server.UDPLanes = r.liveUDPLanes
	}
	r.watch(func() { r.server.ServeContext(r.ctx, ln) })
	return r, nil
}

// relayUpstream is the address the Xray relay dials through this lane's
// dialer. Without SSH, SlowDNS is a fixed forwarder: dnstt-client carries
// every stream it accepts to the server's SlowDNS target, so the relay
// dials its local listener instead of the link's server address. With
// SSH or Slipstream the dialer itself resolves the link's address.
func relayUpstream(q plan, endpoint, target string) string {
	if directDNSRelay(q) {
		return endpoint
	}
	return target
}

// directDNSRelay reports whether Xray can dial the lane's DNS tunnel
// endpoint directly. SlowDNS without SSH is a fixed forwarder (dnstt-client
// carries every stream to the server's SlowDNS target), so the loopback
// Forward relay would only add a hop and a pair of goroutines per stream.
func directDNSRelay(q plan) bool { return q.dns && !q.ssh }

// resolverArgs builds the resolver flags for dnstt-client. One resolver uses
// the plain single-resolver path with no extra framing; two or more resolvers
// are pooled inside one client, which stripes DNS queries across them (UDP
// and DoH entries each listed under their own flag).
func resolverArgs(q plan) []string {
	if len(q.resolvers) == 1 {
		return resolverArgsFor(q.resolvers[0])
	}
	var args []string
	for _, flag := range []string{"-udp", "-doh", "-dot"} {
		var addresses []string
		for _, r := range q.resolvers {
			if r.flag == flag {
				addresses = append(addresses, r.address)
			}
		}
		if len(addresses) > 0 {
			args = append(args, flag, strings.Join(addresses, ","))
		}
	}
	return args
}

func (q plan) slowDNSArgs(port int) []string {
	args := resolverArgs(q)
	if q.SessionMode == ragnarDNSMode && !q.DNSQUIC {
		window := strconv.Itoa(q.KCPWindow)
		args = append(args, "-kcp-window", window, "-kcp-min-window", window,
			"-qname-limit", strconv.Itoa(q.QNameLimit))
	}
	for _, opt := range []struct {
		flag  string
		value int
	}{
		{"-edns-size", q.EDNSSize}, {"-poll-ms", q.PollMS}, {"-poll-max-ms", q.PollMaxMS}, {"-poll-burst", q.PollBurst},
	} {
		if opt.value > 0 {
			args = append(args, opt.flag, strconv.Itoa(opt.value))
		}
	}
	if q.AutoEDNS {
		args = append(args, "-auto-edns")
	}
	if q.AdaptivePoll {
		args = append(args, "-adaptive-poll")
	}
	if q.RankDNS && len(q.resolvers) > 1 {
		args = append(args, "-rank-dns")
	}
	if q.DNSQUIC {
		args = append(args, "-quic-cert", q.quicCertPath)
	} else {
		args = append(args, "-pubkey", q.Pubkey)
	}
	return append(args, "-dns-stats", q.NS, local(port))
}

func (r *laneRun) startLane(ctx context.Context, q plan, i int, certPath string, noBond *atomic.Bool) (aggregate.Dial, error) {
	dial := aggregate.Dial(aggregate.Direct)
	var endpoint string
	var err error
	var lanes *bondLanes
	if q.dns || q.slip {
		if q.dns {
			q.quicCertPath = certPath
			if q.bond && !noBond.Load() {
				// One dnstt-client per resolver, striped into one
				// stream by the bond layer. A server without
				// ragnar-bond falls back to the pooled path below.
				lanes, err = r.openBondLanes(ctx, q, noBond)
			}
			if err == nil && lanes == nil {
				r.dnsStats = newDNSStats(q.resolvers, false)
				endpoint, err = r.launch(ctx, "dnstt-client", func(port int) ([]string, []byte) {
					return q.slowDNSArgs(port), nil
				}, false)
			}
		} else {
			// Slipstream exposes a local SOCKS endpoint. For SSH, use it to
			// open exactly the configured SSH host and port through the tunnel.
			endpoint, err = r.launch(ctx, "slipstream-client", func(port int) ([]string, []byte) {
				return []string{"--tcp-listen-host", "127.0.0.1", "--tcp-listen-port", strconv.Itoa(port), "--domain", q.NS, "--resolver", q.Resolver, "--cert", certPath}, nil
			}, true)
			r.health = socksProbe(endpoint)
			dial = aggregate.SOCKS(dial, endpoint, "", "")
		}
		if err != nil {
			return nil, err
		}
		if lanes != nil {
			r.bond = lanes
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
		} else if lanes != nil {
			// The SSH connection itself is the bonded stream: every
			// channel above it is striped across all resolvers.
			dial = r.bondDialer(lanes)
			sshTarget, dialTarget = "ragnar-bond", "ragnar-bond"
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
		// KCP, SOCKS5 and Shadowsocks can require a native UDP socket to
		// the server. Keep TCP forwarders for the other transports and for
		// chains, which must never send packets around the upstream hop.
		target := net.JoinHostPort(q.peer.host, strconv.Itoa(q.peer.port))
		var e error
		relay := target
		nativeUDP := q.peer.udp || q.allowsUDP() && (q.peer.protocol == "socks" || q.peer.protocol == "shadowsocks")
		switch {
		case lanes != nil && directDNSRelay(q):
			// Direct Xray over bonded lanes: every relayed connection
			// is striped across all resolvers instead of riding one
			// dnstt-client.
			relay, e = r.bondBridge(lanes)
			if e != nil {
				return nil, e
			}
		case directDNSRelay(q):
			// SlowDNS without SSH is a fixed forwarder: point Xray straight
			// at this lane's dnstt-client listener instead of adding a
			// loopback relay hop in front of it.
			relay = endpoint
		case !nativeUDP:
			ln, err := listen(0)
			if err != nil {
				return nil, errors.New("cannot reserve an Xray relay port")
			}
			r.watch(func() { aggregate.Forward(r.ctx, ln, dial, relayUpstream(q, endpoint, target)) })
			relay = local(ln.Addr().(*net.TCPAddr).Port)
		}
		// Xray would reject a certificate the profile cannot accept only after
		// the internal bridge is already up, which looks like a working connection.
		// Check the certificate first so the real reason is reported.
		if i == 0 && q.proxy == nil && !q.dns && !q.slip {
			if e := checkCertificate(ctx, q.peer); e != nil {
				return nil, e
			}
		}
		// An insecure profile trusts whatever certificate the server presents.
		// Xray no longer has allowInsecure, so read the certificate here and
		// pin it, which is the same thing without a name check.
		if q.peer.insecure && q.peer.secure && !q.peer.reality && q.peer.pinned == "" {
			pin, e := pinCertificate(ctx, q.peer)
			if e != nil {
				return nil, fmt.Errorf("cannot read the server certificate: %w", e)
			}
			q.peer.pinned = pin
		}
		endpoint, e = r.launch(ctx, "xray", func(port int) ([]string, []byte) {
			return []string{"run", "-format", "json", "-c", "stdin:"}, q.peer.config(port, relay, q.allowsUDP())
		}, true)
		if e != nil {
			return nil, e
		}
		if r.health == nil {
			r.health = socksProbe(endpoint)
		}
		if q.allowsUDP() {
			r.udpEndpoint = endpoint
		}
		viaXray := aggregate.SOCKS(aggregate.Direct, endpoint, "", "")
		r.ping = xrayProbe(viaXray)
		return viaXray, nil
	}
	return dial, nil
}
