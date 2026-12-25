package winvpn

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestBootstrapAndConfig(t *testing.T) {
	vmess := "vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"add":"vmess.example.com","id":"private"}`)) + "#alice@private"
	for _, mode := range []string{"xray", "ssh", "tls", "ws", "slowdns", "slowdns-xray", "slipstream", "slipstream-ssh", "slipstream-xray"} {
		cfg, err := settings("/app/Ragnar-Rocket.exe", "/app/engines", 1080, mode, "dns.example.com:53, 127.0.0.1, Backup.example.org:5353", mode == "xray", "https://alice:private@proxy.example.com:1080", vmess, "vless://private@x.example.com:443?type=ws#private")
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(cfg, []byte("private")) || bytes.Contains(cfg, []byte("alice")) {
			t.Error("adapter settings included secrets")
		}
		for _, host := range []string{"proxy.example.com", "vmess.example.com", "x.example.com"} {
			isDNS := strings.HasPrefix(mode, "slowdns") || strings.HasPrefix(mode, "slipstream")
			if bytes.Contains(cfg, []byte(host)) == isDNS || bytes.Contains(cfg, []byte("dns.example.com")) != isDNS || bytes.Contains(cfg, []byte("backup.example.org")) != isDNS {
				t.Fatalf("incorrect bootstrap names for %s (%s)", mode, host)
			}
		}
		if binary := os.Getenv("RAGNAR_SINGBOX_CHECK"); binary != "" {
			check := exec.Command(binary, "check", "-c", "stdin")
			check.Stdin = bytes.NewReader(cfg)
			if out, err := check.CombinedOutput(); err != nil {
				t.Fatalf("%s rejected: %v: %s", mode, err, out)
			}
		}
	}
}

// Loopback must never be captured by the TUN: on Windows strict_route breaks
// the dashboard's own local API and any other 127.0.0.1/::1 service otherwise.
func TestLoopbackStaysLocal(t *testing.T) {
	cfg, err := settings("/app/Ragnar-Rocket.exe", "/app/engines", 1080, "xray", "", true, "vless://private@x.example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Inbounds []struct {
			Type                string   `json:"type"`
			InterfaceName       string   `json:"interface_name"`
			Address             []string `json:"address"`
			Mtu                 int      `json:"mtu"`
			AutoRoute           bool     `json:"auto_route"`
			StrictRoute         bool     `json:"strict_route"`
			RouteExcludeAddress []string `json:"route_exclude_address"`
		} `json:"inbounds"`
		Route struct {
			Rules []map[string]json.RawMessage `json:"rules"`
		} `json:"route"`
	}
	if err = json.Unmarshal(cfg, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Inbounds) != 1 || got.Inbounds[0].Type != "tun" || got.Inbounds[0].InterfaceName != "Ragnar-Rocket" || !got.Inbounds[0].AutoRoute || !got.Inbounds[0].StrictRoute {
		t.Fatalf("unexpected tun inbound: %+v", got.Inbounds)
	}
	if excl := got.Inbounds[0].RouteExcludeAddress; len(excl) != 2 || excl[0] != "127.0.0.0/8" || excl[1] != "::1/128" {
		t.Fatalf("loopback must be excluded from TUN routes, got %v", excl)
	}
	// IPv4 only: without an IPv6 address the adapter has no IPv6 route, so
	// apps fail IPv6 instantly and fall back to IPv4 instead of stalling.
	if addr := got.Inbounds[0].Address; len(addr) != 1 || addr[0] != "172.29.233.1/30" {
		t.Fatalf("TUN address must be IPv4 only, got %v", addr)
	}
	if m := got.Inbounds[0].Mtu; m != 1368 {
		t.Fatalf("TUN MTU = %d, want 1368", m)
	}
	if len(got.Route.Rules) == 0 {
		t.Fatal("missing route rules")
	}
	first := got.Route.Rules[0]
	var cidrs []string
	if err := json.Unmarshal(first["ip_cidr"], &cidrs); err != nil {
		t.Fatalf("loopback rule must match ip_cidr: %v (%s)", err, first["ip_cidr"])
	}
	if len(cidrs) != 2 || cidrs[0] != "127.0.0.0/8" || cidrs[1] != "::1/128" {
		t.Fatalf("unexpected loopback rule cidrs: %v", cidrs)
	}
	if string(first["action"]) != `"route"` || string(first["outbound"]) != `"transport"` {
		t.Fatalf("loopback rule must go direct, got %s", mustJSON(t, first))
	}
	// Loopback must be routed direct before DNS interception and before any
	// other rule could send it into the proxy.
	for i, rule := range got.Route.Rules[1:] {
		if _, ok := rule["ip_cidr"]; ok && strings.Contains(string(rule["ip_cidr"]), "127.0.0.0") {
			t.Fatalf("second loopback rule at position %d: %s", i+1, mustJSON(t, rule))
		}
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestStartupFragments(t *testing.T) {
	ready := make(chan struct{})
	log := &startup{ready: ready}
	_, _ = log.Write([]byte("INFO startup: initializing...\nINFO sing-bo"))
	select {
	case <-ready:
		t.Error("false startup signal")
	default:
	}
	_, _ = log.Write([]byte("x started (0.1s)\n"))
	_, _ = log.Write([]byte("INFO sing-box started (0.1s)"))
	select {
	case <-ready:
	default:
		t.Error("missed startup signal")
	}
	// Output that arrives after startup (destinations, connections) is never kept.
	_, _ = log.Write([]byte("INFO outbound/rocket: connection to private.example.com:443\n"))
	if tail := log.Tail(); tail != "" {
		t.Fatalf("startup log retained after ready: %q", tail)
	}
}

func TestStartupFailureTail(t *testing.T) {
	ready := make(chan struct{})
	log := &startup{ready: ready}
	_, _ = log.Write([]byte("INFO[0000] router: updated default interface Ethernet, index 12\n"))
	_, _ = log.Write([]byte("\x1b[31mFATAL\x1b[0m[0000] start service: start inbound/tun[tun-in]: configure tun interface: Cannot create a file when that file already exists.\r\n"))
	if tail := log.Tail(); tail != "FATAL[0000] start service: start inbound/tun[tun-in]: configure tun interface: Cannot create a file when that file already exists." {
		t.Fatalf("unexpected startup tail %q", tail)
	}
	if !staleAdapter(log.Tail()) {
		t.Fatal("Wintun duplicate adapter error should be recognised as stale adapter")
	}
	select {
	case <-ready:
		t.Fatal("failure must not signal readiness")
	default:
	}
	// A long single line is clipped so the dashboard error stays readable.
	long := &startup{ready: make(chan struct{})}
	_, _ = long.Write([]byte(strings.Repeat("x", 2000) + "\n"))
	if tail := long.Tail(); len(tail) > startupCapture || len(tail) == 0 {
		t.Fatalf("long tail not clipped to %d: %d", startupCapture, len(tail))
	}
	// Marker inside one write: nothing after the marker may be kept as the
	// reason for failure.
	mixed := &startup{ready: make(chan struct{})}
	_, _ = mixed.Write([]byte("INFO setup\nsing-box started (0.2s)\nINFO connection to secret.example.com:443\n"))
	<-mixed.ready
	if mixed.Tail() != "" {
		t.Fatalf("kept logs after marker: %q", mixed.Tail())
	}
	if staleAdapter("") || staleAdapter("permission denied") {
		t.Fatal("unrelated errors must not be treated as a stale adapter")
	}
}

func TestSanitizeLog(t *testing.T) {
	got := sanitizeLog("a\x1b[31mb\x1b[0m\x00c\r\n\td")
	if got != "abc\n\td" {
		t.Fatalf("unexpected sanitised log %q", got)
	}
}

func TestAdapterIdentity(t *testing.T) {
	if guid := adapterGUID("Ragnar-Rocket"); guid != "47a85a79-73ba-3f43-4299-94f4ea33c357" {
		t.Fatalf("unexpected Wintun adapter GUID: %s", guid)
	}
	want := `SWD\WINTUN\{47a85a79-73ba-3f43-4299-94f4ea33c357}`
	if id := adapterInstanceID("Ragnar-Rocket"); id != want {
		t.Fatalf("unexpected adapter instance id: %s", id)
	}
}

func TestOwnEnginePath(t *testing.T) {
	prefix := strings.ToLower(`C:\Users\faris\AppData\Local` + `\ragnar-rocket-`)
	for _, path := range []string{
		`C:\Users\faris\AppData\Local\Ragnar-Rocket-123456\sing-box.exe`,
		`c:\users\faris\appdata\local\ragnar-rocket-9\sing-box.exe`,
	} {
		if !ownEnginePath(path, `C:\elsewhere`, prefix) {
			t.Errorf("expected own engine path: %s", path)
		}
	}
	if !ownEnginePath(`D:\Ragnar-Rocket\engines\sing-box.exe`, `D:\Ragnar-Rocket\engines`, "") {
		t.Error("expected engine path from the launch directory")
	}
	for _, path := range []string{
		`C:\Program Files\OtherVPN\sing-box.exe`,
		`C:\Users\faris\AppData\Local\Ragnar-Rocket-123456\sing-box.exe.bak`,
		`C:\Users\faris\AppData\Local\Other\Ragnar-Rocket-1\sing-box.exe`,
		`C:\Users\faris\AppData\Local\Ragnar-Rocket-123456\xray.exe`,
		``,
	} {
		if ownEnginePath(path, `D:\Ragnar-Rocket\engines`, prefix) {
			t.Errorf("must not match foreign process: %q", path)
		}
	}
}

func TestTransportPaths(t *testing.T) {
	cfg, err := settings(`C:\Downloads (2)\Ragnar-Rocket.exe`, "/app", 1080, "slowdns-xray", "9.9.9.9:53", false, "vless://private@x.example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Route struct {
			Rules []struct {
				Paths []string `json:"process_path_regex"`
			}
		}
		DNS struct{ Servers []json.RawMessage }
	}
	if err = json.Unmarshal(cfg, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.DNS.Servers) != 1 {
		t.Fatal("IP resolver should not need direct DNS")
	}
	if len(got.Route.Rules) < 2 || len(got.Route.Rules[0].Paths) != 0 || len(got.Route.Rules[1].Paths) != 3 {
		t.Fatal("expected loopback rule, then transport paths before DNS hijack")
	}
	launcher := regexp.MustCompile(got.Route.Rules[1].Paths[0])
	if !launcher.MatchString(`c:\downloads (2)\RAGNAR-ROCKET.EXE`) || launcher.MatchString(`c:\downloads (2)\Ragnar-Rocket.exe.bak`) || launcher.MatchString(`c:\downloads 2\Ragnar-Rocket.exe`) {
		t.Fatal("expected an exact, case-insensitive Windows path")
	}
}

// sing-box check does not start the DNS dialers. Exercise them without the
// TUN inbound so this test never installs a driver or changes host routes.
func TestSingBoxStartup(t *testing.T) {
	binary := os.Getenv("RAGNAR_SINGBOX_CHECK")
	if binary == "" {
		t.Skip("set RAGNAR_SINGBOX_CHECK to test a native sing-box executable")
	}
	cfg, err := settings("/app/rocket.exe", "/app", 1080, "xray", "", true, "trojan://private@host.example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]json.RawMessage
	if err = json.Unmarshal(cfg, &doc); err != nil {
		t.Fatal(err)
	}
	delete(doc, "inbounds")
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "run", "--disable-color", "-c", "stdin")
	cmd.Stdin = bytes.NewReader(data)
	ready := make(chan struct{})
	cmd.Stderr = &startup{ready: ready}
	cmd.Stdout = cmd.Stderr
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-ready:
		cancel()
		<-done
	case err := <-done:
		t.Fatalf("sing-box did not reach startup: %v", err)
	}
}

// The same Xray mode can have an outbound that only carries TCP. Only
// the engine knows whether the profile supports application datagrams.
func TestVPNDatagramPolicy(t *testing.T) {
	for _, allow := range []bool{false, true} {
		cfg, err := settings("/app/rocket.exe", "/app", 1080, "xray", "", allow)
		if err != nil {
			t.Fatal(err)
		}
		var got struct {
			Route struct {
				Final string
				Rules []struct {
					Port                      int
					CIDR                      json.RawMessage `json:"ip_cidr"`
					Network, Action, Outbound string
				}
			}
			Outbounds []struct {
				Tag, Type, Network, Version string
				UDPOverTCP                  bool `json:"udp_over_tcp"`
			}
		}
		if err := json.Unmarshal(cfg, &got); err != nil {
			t.Fatal(err)
		}
		rules := got.Route.Rules
		wantRules := 5
		if !allow {
			wantRules = 6
		}
		if len(rules) != wantRules {
			t.Fatalf("unexpected rule count %d: %+v", len(rules), rules)
		}
		if rules[0].Outbound != "transport" || rules[0].Action != "route" || string(rules[0].CIDR) != `["127.0.0.0/8","::1/128"]` {
			t.Fatalf("loopback rule must come first: %+v", rules[0])
		}
		if rules[1].Outbound != "transport" || rules[1].Action != "route" || len(rules[1].CIDR) != 0 {
			t.Fatalf("transport path rule must come second: %+v", rules[1])
		}
		if rules[2].Port != 853 || rules[2].Action != "reject" || rules[2].Network != "" ||
			rules[3].Port != 53 || rules[3].Action != "hijack-dns" ||
			string(rules[4].CIDR) != `"198.19.0.0/16"` || rules[4].Action != "hijack-dns" {
			t.Fatalf("unexpected DNS routing: %+v", rules)
		}
		socks := got.Outbounds[0]
		if got.Route.Final != "rocket" || socks.Tag != "rocket" || socks.Type != "socks" || socks.Version != "5" || socks.UDPOverTCP {
			t.Fatalf("expected SOCKS5 session pool: %+v", got)
		}
		if allow {
			if socks.Network != "" {
				t.Fatal("UDP-capable session cannot receive datagrams")
			}
		} else if socks.Network != "tcp" || rules[5].Network != "udp" || rules[5].Action != "reject" {
			t.Fatal("TCP-only session would receive datagrams")
		}
	}
}
