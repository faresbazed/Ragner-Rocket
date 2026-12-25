package engine

import (
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func profileFromFields(t *testing.T, fields map[string]any) Profile {
	t.Helper()
	p := Profile{Mode: "xray", Sessions: 1, Mux: true, UDPRelay: "on"}
	b, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatal(err)
	}
	if p.Mode == "" {
		p.Mode = "xray"
	}
	if p.Proto == "" {
		p.Proto = "vless"
	}
	if p.Security == "" {
		p.Security = "none"
	}
	if p.Network == "" {
		p.Network = "tcp"
	}
	return p
}

func TestImportLinkAllSettings(t *testing.T) {
	extra := `{"scMaxEachPostBytes":"1000000","xPaddingBytes":"100-1000"}`
	link := "vless://" + id + "@node.example.org:443?type=xhttp&security=tls&encryption=none&path=%2Fx%3Fed%3D2048&host=cdn.example.org&sni=front.example.com&fp=chrome&alpn=h2%2Chttp%2F1.1&allowInsecure=1&mode=packet-up&authority=auth.example.org&extra=" + urlQueryEscape(extra) + "&ed=2048#My%20Node"
	res, err := ImportProfiles(link)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Profiles) != 1 {
		t.Fatalf("expected one profile: %+v", res)
	}
	f := res.Profiles[0]
	want := map[string]any{
		"proto": "vless", "serverHost": "node.example.org", "serverPort": 443, "uuid": id,
		"network": "xhttp", "path": "/x?ed=2048", "hostHeader": "cdn.example.org", "sni": "front.example.com",
		"fp": "chrome", "alpn": "h2,http/1.1", "allowInsecure": true, "xhttpMode": "packet-up",
		"authority": "auth.example.org", "extra": extra, "earlyData": 2048, "name": "My Node",
		"security": "tls", "encryption": "none",
	}
	for k, v := range want {
		if !reflect.DeepEqual(f[k], v) {
			t.Errorf("%s = %#v, want %#v", k, f[k], v)
		}
	}

	cases := []struct {
		name string
		link string
		want map[string]any
	}{
		{"grpc multi authority", "vless://" + id + "@node.example.org:443?type=grpc&security=tls&serviceName=gsvc&mode=multi&authority=auth.example.org",
			map[string]any{"network": "grpc", "serviceName": "gsvc", "multi": true, "authority": "auth.example.org"}},
		{"tcp http header", "vless://" + id + "@node.example.org:80?type=tcp&security=none&headerType=http&path=/vm&host=cdn.example.org",
			map[string]any{"network": "tcp", "headerType": "http", "path": "/vm", "hostHeader": "cdn.example.org", "security": "none"}},
		{"kcp", "vless://" + id + "@node.example.org:443?type=kcp&security=none&headerType=srtp&seed=abc",
			map[string]any{"network": "kcp", "headerType": "srtp", "seed": "abc"}},
		{"reality vision", "vless://" + id + "@node.example.org:443?security=reality&type=tcp&flow=xtls-rprx-vision&pbk=" + realityKey + "&sid=0123abcd&spx=%2F&sni=www.microsoft.com&fp=chrome",
			map[string]any{"security": "reality", "flow": "xtls-rprx-vision", "pbk": realityKey, "sid": "0123abcd", "spx": "/"}},
		{"h2 imported for editing", "vless://" + id + "@node.example.org:443?type=h2&security=tls&path=/h2",
			map[string]any{"network": "h2", "security": "tls"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := ImportProfiles(tc.link)
			if err != nil {
				t.Fatal(err)
			}
			f := res.Profiles[0]
			for k, v := range tc.want {
				if !reflect.DeepEqual(f[k], v) {
					t.Errorf("%s = %#v, want %#v", k, f[k], v)
				}
			}
		})
	}
	if f := mustInspect(t, "vless://"+id+"@node.example.org:443?type=kcp&security=none&headerType=srtp&seed=abc"); f["network"] != "kcp" {
		t.Fatalf("unexpected kcp network %q", f["network"])
	}

	// vmess carries its own JSON fields, including the remark and cipher.
	vmess := base64.StdEncoding.EncodeToString([]byte(`{"v":"2","ps":"Node V","add":"node.example.org","port":"443","id":"` + id + `","aid":"0","scy":"aes-128-gcm","net":"ws","host":"cdn.example.org","path":"/vm","tls":"tls","sni":"front.example.com","alpn":"h2,http/1.1","fp":"firefox","allowInsecure":true}`))
	f = mustInspect(t, "vmess://"+vmess)
	for k, v := range map[string]any{"proto": "vmess", "vmessSecurity": "aes-128-gcm", "name": "Node V", "alpn": "h2,http/1.1", "allowInsecure": true, "fp": "firefox"} {
		if !reflect.DeepEqual(f[k], v) {
			t.Errorf("vmess %s = %#v, want %#v", k, f[k], v)
		}
	}

	// Shadowsocks exposes method and password separately.
	ss := "ss://" + base64.RawURLEncoding.EncodeToString([]byte("2022-blake3-aes-128-gcm:secret:key")) + "@node.example.org:443?type=ws&path=/ss&security=tls"
	f = mustInspect(t, ss)
	if f["method"] != "2022-blake3-aes-128-gcm" || f["uuid"] != "secret:key" {
		t.Fatalf("shadowsocks fields: %v / %v", f["method"], f["uuid"])
	}
}

func urlQueryEscape(s string) string {
	r := strings.NewReplacer("{", "%7B", "}", "%7D", "\"", "%22", ":", "%3A", ",", "%2C")
	return r.Replace(s)
}

func mustInspect(t *testing.T, link string) map[string]any {
	t.Helper()
	f, err := Inspect(link)
	if err != nil {
		t.Fatalf("inspect %s: %v", link, err)
	}
	return f
}

func TestImportMultipleBackupAndXrayJSON(t *testing.T) {
	text := "vless://" + id + "@a.example.org:443?type=ws&security=tls#A\n" +
		"not-a-link\n" +
		"trojan://pw@b.example.org:443?type=grpc&serviceName=g#B\n"
	res, err := ImportProfiles(text)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Profiles) != 2 || len(res.Errors) != 1 {
		t.Fatalf("expected 2 profiles and 1 error: %+v", res)
	}
	if res.Profiles[0]["name"] != "A" || res.Profiles[1]["name"] != "B" {
		t.Fatalf("names lost: %v %v", res.Profiles[0]["name"], res.Profiles[1]["name"])
	}

	backup := `{"app":"Ragnar-Rocket","format":"profiles","version":1,"profiles":[
		{"name":"Saved","mode":"xray","proto":"vless","serverHost":"s.example.org","serverPort":443,"uuid":"` + id + `","network":"ws","path":"/s","security":"tls","sni":"s.example.org","tfo":true,"udpRelay":"off","http2":true,"ech":"abc","fragment":"tlshello","sessions":8,"mux":true},
		{"name":"SSH","mode":"ws","host":"h.example.org","sshPort":443,"username":"u","password":"p","sessions":4}
	]}`
	res, err = ImportProfiles(backup)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Profiles) != 2 {
		t.Fatalf("backup profiles: %+v", res)
	}
	p := profileFromFields(t, res.Profiles[0])
	if p.Name != "Saved" || !p.TFO || p.UDPRelay != "off" || !p.HTTP2 || p.ECH != "abc" || p.Fragment != "tlshello" || p.Sessions != 8 || p.Path != "/s" {
		t.Fatalf("backup options lost: %+v", p)
	}
	ssh := profileFromFields(t, res.Profiles[1])
	if ssh.Mode != "ws" || ssh.Host != "h.example.org" || ssh.SSHPort != 443 || ssh.Username != "u" || ssh.Sessions != 4 {
		t.Fatalf("ssh profile lost: %+v", ssh)
	}

	config := `{"outbounds":[
		{"protocol":"freedom","tag":"direct"},
		{"protocol":"vless","tag":"Xray Node","settings":{"vnext":[{"address":"x.example.org","port":443,"users":[{"id":"` + id + `","encryption":"none","flow":"xtls-rprx-vision"}]}]},
		 "streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverName":"www.microsoft.com","publicKey":"` + realityKey + `","shortId":"abcd","spiderX":"/","fingerprint":"chrome"}}},
		{"protocol":"trojan","tag":"T","settings":{"servers":[{"address":"t.example.org","port":443,"password":"pw"}]},
		 "streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"serverName":"front.example.com","alpn":["h2","http/1.1"],"fingerprint":"firefox"},
		 "xhttpSettings":{"path":"/x","host":"cdn.example.org","mode":"stream-up","authority":"auth.example.org","extra":{"scMaxEachPostBytes":"1000000"}}}}
	]}`
	res, err = ImportProfiles(config)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Profiles) != 2 {
		t.Fatalf("xray config outbounds: %+v", res)
	}
	f := res.Profiles[0]
	for k, v := range map[string]any{"proto": "vless", "serverHost": "x.example.org", "security": "reality", "sni": "www.microsoft.com", "pbk": realityKey, "sid": "abcd", "spx": "/", "flow": "xtls-rprx-vision", "fp": "chrome", "name": "Xray Node"} {
		if !reflect.DeepEqual(f[k], v) {
			t.Errorf("xray config %s = %#v, want %#v", k, f[k], v)
		}
	}
	f = res.Profiles[1]
	for k, v := range map[string]any{"proto": "trojan", "security": "tls", "sni": "front.example.com", "alpn": "h2,http/1.1", "fp": "firefox", "network": "xhttp", "xhttpMode": "stream-up", "authority": "auth.example.org", "extra": `{"scMaxEachPostBytes":"1000000"}`, "serviceName": ""} {
		if !reflect.DeepEqual(f[k], v) {
			t.Errorf("xray config %s = %#v, want %#v", k, f[k], v)
		}
	}
}

func TestExportImportRoundTrip(t *testing.T) {
	cases := []struct {
		name string
		p    Profile
	}{
		{"vless ws tls", Profile{Mode: "xray", Proto: "vless", ServerHost: "node.example.org", ServerPort: 443, UUID: id, Network: "ws", Path: "/vless", HostHeader: "cdn.example.org", Security: "tls", SNI: "front.example.com", FP: "chrome", ALPN: "h2,http/1.1", AllowInsecure: true, EarlyData: 2048, TFO: true, Mux: true}},
		{"vless reality vision", Profile{Mode: "xray", Proto: "vless", ServerHost: "node.example.org", ServerPort: 443, UUID: id, Network: "tcp", Security: "reality", Flow: "xtls-rprx-vision", PBK: realityKey, SID: "0123abcd", SPX: "/", SNI: "www.microsoft.com", FP: "chrome"}},
		{"vless grpc multi", Profile{Mode: "xray", Proto: "vless", ServerHost: "node.example.org", ServerPort: 443, UUID: id, Network: "grpc", ServiceName: "gsvc", Authority: "auth.example.org", Multi: true, Security: "tls", SNI: "node.example.org"}},
		{"vless xhttp", Profile{Mode: "xray", Proto: "vless", ServerHost: "node.example.org", ServerPort: 443, UUID: id, Network: "xhttp", Path: "/x", HostHeader: "cdn.example.org", XHTTPMode: "packet-up", Authority: "auth.example.org", Extra: `{"scMaxEachPostBytes":"1000000"}`, Security: "tls", SNI: "front.example.com", HTTP2: true}},
		{"vless tcp http header", Profile{Mode: "xray", Proto: "vless", ServerHost: "node.example.org", ServerPort: 80, UUID: id, Network: "tcp", HeaderType: "http", Path: "/vm", HostHeader: "cdn.example.org", Security: "none"}},
		{"vless kcp", Profile{Mode: "xray", Proto: "vless", ServerHost: "node.example.org", ServerPort: 443, UUID: id, Network: "kcp", HeaderType: "srtp", Seed: "abc", Security: "none"}},
		{"vless httpupgrade", Profile{Mode: "xray", Proto: "vless", ServerHost: "node.example.org", ServerPort: 443, UUID: id, Network: "httpupgrade", Path: "/up", HostHeader: "cdn.example.org", Security: "tls", SNI: "node.example.org"}},
		{"vmess ws", Profile{Mode: "xray", Proto: "vmess", ServerHost: "node.example.org", ServerPort: 443, UUID: id, VMessSecurity: "aes-128-gcm", Network: "ws", Path: "/vm", HostHeader: "cdn.example.org", Security: "tls", SNI: "front.example.com", ALPN: "h2,http/1.1", FP: "firefox"}},
		{"trojan grpc", Profile{Mode: "xray", Proto: "trojan", ServerHost: "node.example.org", ServerPort: 443, UUID: "secret", Network: "grpc", ServiceName: "gsvc", Security: "tls", SNI: "node.example.org"}},
		{"shadowsocks ws", Profile{Mode: "xray", Proto: "shadowsocks", ServerHost: "node.example.org", ServerPort: 443, UUID: "secret-key", Method: "aes-128-gcm", Network: "ws", Path: "/ss", HostHeader: "cdn.example.org", Security: "tls", SNI: "node.example.org"}},
		{"socks", Profile{Mode: "xray", Proto: "socks", ServerHost: "node.example.org", ServerPort: 1080, UUID: "user:pass", Security: "none"}},
		{"http", Profile{Mode: "xray", Proto: "http", ServerHost: "node.example.org", ServerPort: 8080, UUID: "user:pass", Security: "none"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.p.Name = "Node " + tc.name
			tc.p.Sessions = 4
			tc.p.UDPRelay = "on"
			link, err := ExportLink(tc.p)
			if err != nil {
				t.Fatal(err)
			}
			res, err := ImportProfiles(link)
			if err != nil {
				t.Fatalf("import exported link %s: %v", link, err)
			}
			if len(res.Profiles) != 1 {
				t.Fatalf("expected one profile: %+v", res)
			}
			q := profileFromFields(t, res.Profiles[0])
			pp, err := tc.p.peerFor()
			if err != nil {
				t.Fatal(err)
			}
			qq, err := q.peerFor()
			if err != nil {
				t.Fatalf("imported profile invalid: %v (link %s)", err, link)
			}
			want, got := inspectFields(pp), inspectFields(qq)
			// The share link carries the remark as its name.
			if got["name"] != tc.p.Name {
				t.Errorf("name = %v, want %v (link %s)", got["name"], tc.p.Name, link)
			}
			delete(want, "name")
			delete(got, "name")
			if !reflect.DeepEqual(got, want) {
				t.Errorf("round trip changed fields\nlink: %s\ngot:  %#v\nwant: %#v", link, got, want)
			}
			// The exported profile must still build a valid Xray outbound.
			cfg := qq.config(34001, "127.0.0.1:34002", true)
			if !json.Valid(cfg) {
				t.Fatalf("invalid outbound JSON: %s", cfg)
			}
			validateXray(t, tc.name+"-round-trip", cfg)
		})
	}
}

func TestProfileJSONRoundTrip(t *testing.T) {
	p := Profile{
		Name: "Everything", Mode: "xray", Sessions: 8, Mux: true, UDPRelay: "off", TFO: true, ECH: "AEj+DAB1//8=",
		HTTP2: true, Fragment: "tlshello", Proto: "vless", ServerHost: "node.example.org", ServerPort: 443, UUID: id,
		Encryption: "none", Network: "xhttp", Path: "/x", HostHeader: "cdn.example.org", Authority: "auth.example.org",
		Security: "tls", ALPN: "h2", FP: "chrome", Flow: "", ServiceName: "", XHTTPMode: "stream-one",
		Extra: `{"scMaxEachPostBytes":"1000000"}`, SNI: "front.example.com", VerifyName: "verify.example.org",
		AllowInsecure: true, EarlyData: 1024, PBK: "", SID: "", SPX: "",
	}
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	res, err := ImportProfiles(string(b))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Profiles) != 1 {
		t.Fatalf("expected one profile: %+v", res)
	}
	var before, after map[string]any
	if json.Unmarshal(b, &before) != nil {
		t.Fatal(err)
	}
	after = res.Profiles[0]
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("JSON profile round trip changed fields\nbefore: %#v\nafter:  %#v", before, after)
	}
	q := profileFromFields(t, after)
	if q.Mode != "xray" || !q.TFO || q.ECH != "AEj+DAB1//8=" || !q.HTTP2 || q.Fragment != "tlshello" || q.UDPRelay != "off" {
		t.Fatalf("new options lost: %+v", q)
	}
	peer, err := q.peerFor()
	if err != nil {
		t.Fatal(err)
	}
	out := peer.config(34001, "127.0.0.1:34002", false)
	for _, needle := range []string{`"tcpFastOpen":true`, `"echConfigList":"AEj+DAB1//8="`, `"fragment":{`, `"extra":{`, `"mode":"stream-one"`, `"authority":"auth.example.org"`, `"alpn":["h2"]`, `"verifyPeerCertByName":"verify.example.org"`} {
		if !strings.Contains(string(out), needle) {
			t.Errorf("outbound is missing %s: %s", needle, out)
		}
	}
	validateXray(t, "profile-options", out)
}

func TestUDPRelayAndServerOptions(t *testing.T) {
	base := Profile{Mode: "xray", Sessions: 2, Port: 1080, Proto: "vless", ServerHost: "node.example.org", ServerPort: 443, UUID: id, Network: "tcp", Security: "tls", SNI: "node.example.org"}
	q, err := prepare(base)
	if err != nil {
		t.Fatal(err)
	}
	if !q.allowsUDP() {
		t.Fatal("VLESS without UDP Relay off should carry UDP")
	}
	off := base
	off.UDPRelay = "off"
	q, err = prepare(off)
	if err != nil {
		t.Fatal(err)
	}
	if q.allowsUDP() {
		t.Fatal("UDP Relay off still allowed UDP")
	}
	tfo := base
	tfo.TFO = true
	q, err = prepare(tfo)
	if err != nil {
		t.Fatal(err)
	}
	cfg := q.peer.config(34001, "127.0.0.1:34002", true)
	if !strings.Contains(string(cfg), `"sockopt":{"tcpFastOpen":true}`) {
		t.Fatalf("TCP Fast Open missing: %s", cfg)
	}
	validateXray(t, "tfo", cfg)
	if _, err := prepare(Profile{Mode: "xray", Sessions: 1, Port: 1080, Proto: "vless", ServerHost: "x.example.org", ServerPort: 443, UUID: id, Network: "tcp", UDPRelay: "maybe"}); err == nil {
		t.Fatal("accepted an invalid UDP Relay value")
	}
	extra := Profile{Mode: "xray", Sessions: 1, Port: 1080, Proto: "vless", ServerHost: "node.example.org", ServerPort: 443, UUID: id, Network: "xhttp", Security: "tls", SNI: "node.example.org", Extra: "not-json"}
	if _, err := prepare(extra); err == nil {
		t.Fatal("accepted XHTTP extra that is not a JSON object")
	}
}
