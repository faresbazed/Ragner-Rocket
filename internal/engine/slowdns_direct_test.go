package engine

import (
	"strings"
	"testing"
)

func slowDNSProfile(mode string) Profile {
	return Profile{
		Mode: mode, Sessions: 1, NS: "ns.example.org", Resolver: "1.1.1.1", Pubkey: strings.Repeat("a", 64),
		Link: "vless://" + id + "@node.example.org:443?type=ws&security=tls&path=/ragnar-vless",
	}
}

// Xray over SlowDNS must work with no SSH username or password: Xray dials
// straight through the dnstt-client local forwarder to the server's target.
func TestSlowDNSXrayWithoutSSHIsDirect(t *testing.T) {
	p := slowDNSProfile("slowdns-xray")
	q, err := prepare(p)
	if err != nil {
		t.Fatalf("direct SlowDNS Xray was rejected: %v", err)
	}
	if !q.dns || !q.xray || q.ssh {
		t.Fatalf("expected a direct dns+xray plan: %+v", q)
	}
	if got := relayUpstream(q, "127.0.0.1:40000", "node.example.org:443"); got != "127.0.0.1:40000" {
		t.Fatalf("Xray relay dials %s, want the dnstt-client listener", got)
	}

	// A profile that carries an SSH account keeps the older SSH-over-SlowDNS
	// path, whose Xray target is the link's server address.
	withSSH := p
	withSSH.Username, withSSH.Password = "demo", "demo"
	q, err = prepare(withSSH)
	if err != nil {
		t.Fatalf("SSH SlowDNS Xray was rejected: %v", err)
	}
	if !q.ssh || !q.dns || !q.xray {
		t.Fatalf("SSH credentials must enable the SSH hop: %+v", q)
	}
	if got := relayUpstream(q, "127.0.0.1:40000", "node.example.org:443"); got != "node.example.org:443" {
		t.Fatalf("SSH relay dials %s, want the link server", got)
	}
}

func TestSlowDNSXrayDirectRejectsHalfCredentialsAndProxy(t *testing.T) {
	p := slowDNSProfile("slowdns-xray")
	// A username without a password or key is an incomplete SSH login, not direct.
	half := p
	half.Username = "demo"
	if _, err := prepare(half); err == nil {
		t.Fatal("accepted an SSH username without a password or key")
	}
	// A password without a username is rejected the same way.
	half = p
	half.Password = "demo"
	if _, err := prepare(half); err == nil {
		t.Fatal("accepted an SSH password without a username")
	}
	// The DNS tunnel is the only route to the server: a proxy cannot wrap it.
	withProxy := p
	withProxy.Proxy = "http://127.0.0.1:3128"
	if _, err := prepare(withProxy); err == nil || !strings.Contains(err.Error(), "proxy") {
		t.Fatalf("direct SlowDNS Xray accepted a proxy: %v", err)
	}
}

// Plain SSH-over-SlowDNS still needs SSH credentials.
func TestSlowDNSStillRequiresSSH(t *testing.T) {
	if _, err := prepare(slowDNSProfile("slowdns")); err == nil {
		t.Fatal("slowdns SSH mode accepted blank credentials")
	}
	p := slowDNSProfile("slowdns")
	p.Username, p.Password = "demo", "demo"
	q, err := prepare(p)
	if err != nil {
		t.Fatalf("slowdns with credentials was rejected: %v", err)
	}
	if !q.ssh || !q.dns || q.xray {
		t.Fatalf("unexpected slowdns plan: %+v", q)
	}
	if got := relayUpstream(q, "127.0.0.1:40000", "node.example.org:443"); got != "node.example.org:443" {
		t.Fatalf("the startLane helper must not treat SSH SlowDNS as direct: %s", got)
	}
}

func TestSlowDNSSessionModes(t *testing.T) {
	p := slowDNSProfile("slowdns-xray")
	p.Sessions, p.Resolver = 3, "192.0.2.1:53,https://resolver.example/dns-query"
	p.Bond = true
	q, err := prepare(p)
	if err != nil {
		t.Fatal(err)
	}
	if lane, _ := q.forSession(1); !lane.bond || len(lane.resolvers) != 2 {
		t.Fatal("legacy profile lost bonded resolver list")
	}
	p.SessionMode = "tunnelkit"
	p.KCPWindow, p.QNameLimit, p.EDNSSize = 128, 180, 1232
	q, err = prepare(p)
	if err != nil {
		t.Fatal(err)
	}
	for i, expected := range []string{"-udp 192.0.2.1:53", "-doh https://resolver.example/dns-query", "-udp 192.0.2.1:53"} {
		lane, _ := q.forSession(i)
		args := strings.Join(lane.slowDNSArgs(1234), " ")
		if lane.bond || !strings.HasPrefix(args, expected+" -kcp-window 128 -kcp-min-window 128 -qname-limit 180 -edns-size 1232 -pubkey ") {
			t.Fatalf("wrong resolver or tuning for session %d: %s", i+1, args)
		}
	}
	for _, change := range []func(*Profile){
		func(p *Profile) { p.SessionMode = "other" }, func(p *Profile) { p.KCPWindow = 4097 },
		func(p *Profile) { p.QNameLimit = 110 }, func(p *Profile) { p.EDNSSize = 511 },
	} {
		invalid := p
		change(&invalid)
		if _, err := prepare(invalid); err == nil {
			t.Error("invalid SlowDNS tuning accepted")
		}
	}
}

func TestSlowDNSTransportsAndPolling(t *testing.T) {
	p := slowDNSProfile("slowdns-xray")
	p.Resolver = "tls://dns.example, https://other.example/dns-query, tls://[::1]:8853, 192.0.2.1"
	p.PollMS, p.PollMaxMS, p.PollBurst, p.EDNSSize = 120, 1000, 20, 1232
	q, err := prepare(p)
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Join(q.slowDNSArgs(1234), " ")
	if !strings.HasPrefix(args, "-udp 192.0.2.1:53 -doh https://other.example/dns-query -dot dns.example:853,[::1]:8853 -edns-size 1232 -poll-ms 120 -poll-max-ms 1000 -poll-burst 20 -pubkey ") {
		t.Fatal("wrong pooled resolver options")
	}
	p.SessionMode = "tunnelkit"
	q, err = prepare(p)
	if err != nil {
		t.Fatal(err)
	}
	lane, display := q.forSession(2)
	if display != "tls://[::1]:8853" || !strings.HasPrefix(strings.Join(lane.slowDNSArgs(1234), " "), "-dot [::1]:8853 -kcp-window") {
		t.Fatal("wrong TLS session")
	}
	for _, bad := range []string{"tls://user@dns.example", "tls://dns.example/path", "tls://dns.example:0", "tls://dns.example?test", "tls://"} {
		if _, err := parseResolvers(bad, true); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, err := parseResolvers("tls://dns.example", false); err == nil {
		t.Fatal("Slipstream accepted TLS resolver")
	}
	p.SessionMode = ""
	for _, change := range []func(*Profile){func(v *Profile) { v.PollMS = 10 }, func(v *Profile) { v.PollMaxMS = 100 }, func(v *Profile) { v.PollBurst = -1 }, func(v *Profile) { v.PollBurst = 65 }, func(v *Profile) { v.EDNSSize = 123 }} {
		invalid := p
		change(&invalid)
		if _, err := prepare(invalid); err == nil {
			t.Fatal("invalid DNS tuning accepted")
		}
	}
}
