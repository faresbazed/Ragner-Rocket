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
}

func TestTransportPaths(t *testing.T) {
	cfg, err := settings("C:\\Downloads (2)\\Ragnar-Rocket.exe", "/app", 1080, "slowdns-xray", "9.9.9.9:53", false, "vless://private@x.example.com:443")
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
	if len(got.Route.Rules) == 0 || len(got.Route.Rules[0].Paths) != 3 {
		t.Fatal("expected transport paths before DNS hijack")
	}
	launcher := regexp.MustCompile(got.Route.Rules[0].Paths[0])
	if !launcher.MatchString("c:\\downloads (2)\\RAGNAR-ROCKET.EXE") || launcher.MatchString("c:\\downloads (2)\\Ragnar-Rocket.exe.bak") || launcher.MatchString("c:\\downloads 2\\Ragnar-Rocket.exe") {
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
					CIDR                      string `json:"ip_cidr"`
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
		if len(rules) < 4 || rules[0].Outbound != "transport" || rules[1].Port != 853 || rules[1].Action != "reject" || rules[1].Network != "" || rules[2].Port != 53 || rules[2].Action != "hijack-dns" || rules[3].CIDR != "198.19.0.0/16" || rules[3].Action != "hijack-dns" {
			t.Fatalf("unexpected DNS routing: %+v", rules)
		}
		socks := got.Outbounds[0]
		if got.Route.Final != "rocket" || socks.Tag != "rocket" || socks.Type != "socks" || socks.Version != "5" || socks.UDPOverTCP {
			t.Fatalf("expected SOCKS5 session pool: %+v", got)
		}
		if allow {
			if socks.Network != "" || len(rules) != 4 {
				t.Fatal("UDP-capable session cannot receive datagrams")
			}
		} else if socks.Network != "tcp" || len(rules) != 5 || rules[4].Network != "udp" || rules[4].Action != "reject" {
			t.Fatal("TCP-only session would receive datagrams")
		}
	}
}
