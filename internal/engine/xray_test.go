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
		"allow-insecure":      "vless://" + id + "@node.example.org:443?type=ws&security=tls&allowInsecure=1",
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
