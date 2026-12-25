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
