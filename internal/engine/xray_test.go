package engine

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// realityKey is a public key Xray accepts (base64url of an X25519 point).
const realityKey = "D3g0dUinGpbFBPRN_rnVOuOZ2bi6lQr1Xj2Sbndj53U"

func TestXrayLinks(t *testing.T) {
	vmess := base64.StdEncoding.EncodeToString([]byte(`{"v":"2","add":"node.example.org","port":"443","id":"` + id + `","aid":"0","scy":"auto","net":"ws","host":"node.example.org","path":"/ragnar-vmess","tls":"tls","sni":"node.example.org"}`))
	vmessGrpc := base64.StdEncoding.EncodeToString([]byte(`{"v":"2","add":"node.example.org","port":"443","id":"` + id + `","aid":"0","scy":"auto","net":"grpc","path":"gsvc","tls":"tls","sni":"node.example.org"}`))
	vmessTCPHeader := base64.StdEncoding.EncodeToString([]byte(`{"v":"2","add":"node.example.org","port":"80","id":"` + id + `","aid":"0","scy":"auto","net":"tcp","type":"http","host":"cdn.example.org","path":"/vm","tls":"","sni":"cdn.example.org"}`))
	key := base64.StdEncoding.EncodeToString(make([]byte, 16))
	ss := base64.RawURLEncoding.EncodeToString([]byte("2022-blake3-aes-128-gcm:" + key + ":" + key))
	ssPlain := base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:secret"))

	cases := []struct {
		name    string
		link    string
		check   func(t *testing.T, p peer)
		network string
	}{
		{name: "vless-ws-tls", link: "vless://" + id + "@node.example.org:443?encryption=none&security=tls&type=ws&path=/ragnar-vless&host=cdn.example.org", network: "ws",
			check: func(t *testing.T, p peer) {
				if p.protocol != "vless" || !p.secure || p.wsHost != "cdn.example.org" || p.sni != "node.example.org" {
					t.Fatalf("unexpected VLESS parse: %+v", p)
				}
			}},
		{name: "vless-double-encoded-path", link: "vless://" + id + "@fares.cc.cd:443/?security=tls&encryption=none&headerType=none&type=ws&flow=none&host=fares.cc.cd&path=%252fragnar-vless&fp=chrome&sni=pubgmobile.com&alpn=http%2f1.1#Ragnar-fares-VLESS", network: "ws",
			check: func(t *testing.T, p peer) {
				if p.path != "/ragnar-vless" || p.flow != "" || p.fp != "chrome" || len(p.alpn) != 1 || p.alpn[0] != "http/1.1" {
					t.Fatalf("double-encoded path or fingerprint was not normalized: %+v", p)
				}
			}},
		{name: "vless-reality", link: "vless://" + id + "@node.example.org:443?security=reality&encryption=none&type=tcp&pbk=" + realityKey + "&sid=0123abcd&fp=chrome&sni=www.microsoft.com&spx=%2F", network: "tcp",
			check: func(t *testing.T, p peer) {
				if !p.reality || !p.secure || p.pubkey != realityKey || p.shortID != "0123abcd" || p.spiderX != "/" {
					t.Fatalf("unexpected reality parse: %+v", p)
				}
			}},
		{name: "vless-reality-vision", link: "vless://" + id + "@node.example.org:443?security=reality&encryption=none&type=tcp&flow=xtls-rprx-vision&pbk=" + realityKey + "&sni=www.microsoft.com", network: "tcp",
			check: func(t *testing.T, p peer) {
				if p.flow != "xtls-rprx-vision" {
					t.Fatalf("vision flow was dropped: %+v", p)
				}
			}},
		{name: "vless-grpc", link: "vless://" + id + "@node.example.org:443?security=tls&type=grpc&serviceName=gsvc&sni=node.example.org", network: "grpc",
			check: func(t *testing.T, p peer) {
				if p.service != "gsvc" {
					t.Fatalf("gRPC service name missing: %+v", p)
				}
			}},
		{name: "vless-grpc-multi", link: "vless://" + id + "@node.example.org:443?security=tls&type=grpc&serviceName=gsvc&mode=multi", network: "grpc",
			check: func(t *testing.T, p peer) {
				if !p.multi {
					t.Fatalf("gRPC multi mode missing: %+v", p)
				}
			}},
		{name: "vless-httpupgrade", link: "vless://" + id + "@node.example.org:443?security=tls&type=httpupgrade&path=/up&host=cdn.example.org", network: "httpupgrade"},
		{name: "vless-xhttp", link: "vless://" + id + "@node.example.org:443?security=tls&type=xhttp&path=/x&host=cdn.example.org&mode=auto", network: "xhttp"},
		{name: "vless-splithttp", link: "vless://" + id + "@node.example.org:443?security=tls&type=splithttp&path=/x&host=cdn.example.org", network: "splithttp"},
		{name: "vless-kcp", link: "vless://" + id + "@node.example.org:443?security=none&type=kcp&headerType=srtp&seed=abc", network: "kcp",
			check: func(t *testing.T, p peer) {
				if !p.udp || p.header != "srtp" || p.seed != "abc" {
					t.Fatalf("KCP settings missing: %+v", p)
				}
			}},
		{name: "vless-tcp-http-header", link: "vless://" + id + "@node.example.org:80?security=none&type=tcp&headerType=http&path=/vm&host=cdn.example.org", network: "tcp",
			check: func(t *testing.T, p peer) {
				if p.header != "http" {
					t.Fatalf("TCP HTTP header missing: %+v", p)
				}
			}},
		{name: "vless-post-quantum", link: "vless://" + id + "@node.example.org:443?security=reality&type=tcp&pbk=" + realityKey + "&sni=www.microsoft.com&encryption=mlkem768x25519plus.native.0rtt." + realityKey, network: "tcp"},
		{name: "vmess-ws", link: "vmess://" + vmess, network: "ws"},
		{name: "vmess-grpc", link: "vmess://" + vmessGrpc, network: "grpc",
			check: func(t *testing.T, p peer) {
				if p.service != "gsvc" {
					t.Fatalf("vmess gRPC service name missing: %+v", p)
				}
			}},
		{name: "vmess-tcp-header", link: "vmess://" + vmessTCPHeader, network: "tcp"},
		{name: "trojan-ws", link: "trojan://test%21@node.example.org:443?security=tls&type=ws&path=/ragnar-trojan", network: "ws"},
		{name: "trojan-grpc", link: "trojan://pw@node.example.org:443?security=tls&type=grpc&serviceName=gsvc", network: "grpc"},
		{name: "ss-2022-ws", link: "ss://" + ss + "@node.example.org:443?type=ws&path=/ragnar-ssws&security=tls", network: "ws",
			check: func(t *testing.T, p peer) {
				if p.protocol != "shadowsocks" || p.settings["method"] != "2022-blake3-aes-128-gcm" {
					t.Fatalf("unexpected Shadowsocks parse: %+v", p)
				}
			}},
		{name: "ss-plugin", link: "ss://" + ssPlain + "@node.example.org:8443?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Bhost%3Dcdn.example.org%3Bpath%3D%2Fss%3Btls", network: "tcp",
			check: func(t *testing.T, p peer) {
				if p.settings["plugin"] != "v2ray-plugin" || !strings.Contains(p.settings["pluginOpts"].(string), "mode=websocket") {
					t.Fatalf("Shadowsocks plugin missing: %+v", p)
				}
			}},
		{name: "socks-noauth", link: "socks://node.example.org:1080", network: "tcp"},
		{name: "socks-outbound", link: "socks://user:pass@node.example.org:1080", network: "tcp",
			check: func(t *testing.T, p peer) {
				if p.protocol != "socks" || p.settings["user"] != "user" || p.settings["pass"] != "pass" {
					t.Fatalf("unexpected SOCKS parse: %+v", p)
				}
			}},
		{name: "http-outbound", link: "http://user:pass@node.example.org:8080", network: "tcp",
			check: func(t *testing.T, p peer) {
				if p.protocol != "http" || p.settings["user"] != "user" || p.settings["pass"] != "pass" {
					t.Fatalf("unexpected HTTP parse: %+v", p)
				}
			}},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, err := parseLink(c.link)
			if err != nil {
				t.Fatalf("rejected %s: %v", c.name, err)
			}
			if p.network != c.network {
				t.Fatalf("network %q, want %q", p.network, c.network)
			}
			if c.check != nil {
				c.check(t, p)
			}
			cfg := p.config(34001, "127.0.0.1:34002", true)
			if !json.Valid(cfg) || !bytes.Contains(cfg, []byte(`"port":34002`)) {
				t.Fatalf("bad outbound config for %s: %s", c.name, cfg)
			}
			validateXray(t, c.name, cfg)
		})
	}
}

func TestXrayLinkRejects(t *testing.T) {
	for name, link := range map[string]string{
		"h2-transport":        "vless://" + id + "@node.example.org:443?type=h2&security=tls&path=/h2",
		"quic-transport":      "vless://" + id + "@node.example.org:443?type=quic&security=tls",
		"reality-on-ws":       "vless://" + id + "@node.example.org:443?type=ws&security=reality&pbk=" + realityKey,
		"reality-no-key":      "vless://" + id + "@node.example.org:443?type=tcp&security=reality",
		"vision-on-ws":        "vless://" + id + "@node.example.org:443?type=ws&security=tls&flow=xtls-rprx-vision",
		"unknown-fingerprint": "vless://" + id + "@node.example.org:443?type=ws&security=tls&fp=netscape",
		"bad-plugin":          "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:pw")) + "@node.example.org:443?plugin=shadow-tls",
		"unknown-scheme":      "hysteria2://pw@node.example.org:443",
		"missing-password":    "trojan://node.example.org:443",
		"no-port":             "vless://" + id + "@node.example.org?type=ws",
	} {
		if p, err := parseLink(link); err == nil {
			t.Errorf("%s was accepted: %+v", name, p)
		}
	}
}

func TestXHTTPHeaders(t *testing.T) {
	p := Profile{Mode: "xray", Port: 1080, Sessions: 1, Link: "vless://" + id + "@node.example.org:443?security=tls&type=xhttp&path=/x&host=cdn.example.org", Payload: "X-Test: demo"}
	q, err := prepare(p)
	if err != nil {
		t.Fatal(err)
	}
	if q.peer.headers.Get("X-Test") != "demo" {
		t.Fatal("XHTTP headers were dropped")
	}
	cfg := q.peer.config(34001, "127.0.0.1:34002", true)
	if !bytes.Contains(cfg, []byte(`"X-Test":"demo"`)) {
		t.Fatalf("XHTTP headers missing from the outbound: %s", cfg)
	}
	validateXray(t, "xhttp-headers", cfg)
}

// validateXray runs the real Xray config loader when an engine directory is
// available, so a config that only looks like JSON cannot pass.
func validateXray(t *testing.T, name string, cfg []byte) {
	t.Helper()
	if os.Getenv("RAGNAR_TEST_XRAY") == "" {
		return
	}
	prog, err := binary("xray")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(prog, "run", "-test", "-format", "json", "-c", "stdin:")
	cmd.Stdin = bytes.NewReader(cfg)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("Xray refused the %s config: %v, %s", name, err, b)
	}
}

// A profile can be built without a share link, and the manual fields are used
// exactly as entered so a deliberate name mismatch reaches the core.
func TestManualXrayProfile(t *testing.T) {
	p := Profile{
		Mode: "xray", Port: 1080, Sessions: 1,
		Proto: "vless", ServerHost: "fares.cc.cd", ServerPort: 443, UUID: id,
		Network: "ws", Path: "/ragnar-vless", HostHeader: "fares.cc.cd",
		SNI: "pubgmobile.com", Security: "tls", FP: "chrome", ALPN: "http/1.1",
		AllowInsecure: true,
	}
	q, err := prepare(p)
	if err != nil {
		t.Fatal(err)
	}
	if !q.peer.secure || !q.peer.insecure {
		t.Fatalf("manual profile lost its TLS or insecure intent: %+v", q.peer)
	}
	if q.peer.sni != "pubgmobile.com" || q.peer.wsHost != "fares.cc.cd" || q.peer.path != "/ragnar-vless" {
		t.Fatalf("manual fields were not used as entered: %+v", q.peer)
	}
	if q.peer.fp != "chrome" || len(q.peer.alpn) != 1 || q.peer.alpn[0] != "http/1.1" {
		t.Fatalf("manual TLS options were dropped: %+v", q.peer)
	}
	cfg := q.peer.config(34001, "127.0.0.1:34002", true)
	if !bytes.Contains(cfg, []byte(`"serverName":"pubgmobile.com"`)) {
		t.Fatalf("the server name is missing from the outbound: %s", cfg)
	}
	validateXray(t, "manual", cfg)
}

// Verify name and pin are the two certificate checks Xray still has, and they
// are what the allow insecure toggle uses now that allowInsecure is gone.
func TestXrayCertificateChecks(t *testing.T) {
	link := "vless://" + id + "@fares.cc.cd:443?security=tls&type=ws&path=/ragnar-vless&host=fares.cc.cd&sni=pubgmobile.com"
	q, err := prepare(Profile{Mode: "xray", Port: 1080, Sessions: 1, Link: link, VerifyName: "fares.cc.cd"})
	if err != nil {
		t.Fatal(err)
	}
	cfg := q.peer.config(34001, "127.0.0.1:34002", true)
	if !bytes.Contains(cfg, []byte(`"verifyPeerCertByName":"fares.cc.cd"`)) {
		t.Fatalf("the verify name is missing: %s", cfg)
	}
	validateXray(t, "verify-name", cfg)

	q.peer.pinned = strings.Repeat("a", 64)
	cfg = q.peer.config(34001, "127.0.0.1:34002", true)
	if !bytes.Contains(cfg, []byte(`"pinnedPeerCertSha256":"`)) {
		t.Fatalf("the pin is missing: %s", cfg)
	}
	validateXray(t, "pinned", cfg)
}

// A link that asks for allowInsecure is still accepted: the intent is kept and
// satisfied by pinning, rather than refused at parse time.
func TestInsecureLinkIsImported(t *testing.T) {
	link := "vless://" + id + "@fares.cc.cd:443?security=tls&type=ws&path=%252fragnar-vless&host=fares.cc.cd&fp=chrome&sni=pubgmobile.com&alpn=http%2f1.1&allowInsecure=1"
	q, err := prepare(Profile{Mode: "xray", Port: 1080, Sessions: 1, Link: link})
	if err != nil {
		t.Fatal(err)
	}
	if !q.peer.insecure {
		t.Fatal("the link's allowInsecure was dropped")
	}
	fields, err := Inspect(link)
	if err != nil {
		t.Fatal(err)
	}
	if fields["sni"] != "pubgmobile.com" || fields["path"] != "/ragnar-vless" || fields["serverPort"] != 443 {
		t.Fatalf("unexpected imported fields: %v", fields)
	}
	if fields["allowInsecure"] != true || fields["security"] != "tls" || fields["network"] != "ws" {
		t.Fatalf("imported flags are wrong: %v", fields)
	}
	if fields["uuid"] != id {
		t.Fatalf("imported credential is wrong: %v", fields["uuid"])
	}
}

// Mux turns the sessions into streams inside one connection, which is what
// stops the cost of extra sessions from eating the speed they were meant to add.
func TestMuxCollapsesSessions(t *testing.T) {
	link := "vless://" + id + "@fares.cc.cd:443?security=tls&type=ws&path=/ragnar-vless&host=fares.cc.cd&sni=fares.cc.cd"
	q, err := prepare(Profile{Mode: "xray", Port: 1080, Sessions: 8, Link: link, Mux: true})
	if err != nil {
		t.Fatal(err)
	}
	if q.Sessions != 1 || q.peer.mux != 8 {
		t.Fatalf("mux did not collapse the sessions: sessions=%d mux=%d", q.Sessions, q.peer.mux)
	}
	cfg := q.peer.config(34001, "127.0.0.1:34002", true)
	if !bytes.Contains(cfg, []byte(`"mux":{"concurrency":8,"enabled":true}`)) {
		t.Fatalf("mux is missing from the outbound: %s", cfg)
	}
	validateXray(t, "mux", cfg)

	plain, err := prepare(Profile{Mode: "xray", Port: 1080, Sessions: 8, Link: link})
	if err != nil {
		t.Fatal(err)
	}
	if plain.Sessions != 8 || plain.peer.mux != 0 {
		t.Fatalf("independent sessions were changed: sessions=%d mux=%d", plain.Sessions, plain.peer.mux)
	}
}
