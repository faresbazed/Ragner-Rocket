package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/faresbazed/Ragner-Rocket/internal/aggregate"
)

func TestProfileUDP(t *testing.T) {
	for _, tc := range []struct {
		mode, protocol string
		want           bool
	}{
		{"local", "", true}, {"xray", "vless", true}, {"xray", "vmess", true}, {"xray", "trojan", true}, {"xray", "shadowsocks", true}, {"xray", "socks", true}, {"xray", "http", false},
		{"ssh", "", false}, {"ws", "", false}, {"tls", "", false}, {"slowdns", "", false}, {"slowdns-xray", "vless", false}, {"slipstream-xray", "vless", false}, {"slipstream", "", false}, {"slipstream-ssh", "", false},
	} {
		q := plan{Profile: Profile{Mode: tc.mode}, peer: peer{protocol: tc.protocol}}
		if q.allowsUDP() != tc.want {
			t.Errorf("%s/%s capability", tc.mode, tc.protocol)
		}
		if tc.protocol == "" {
			continue
		}
		var cfg struct {
			Inbounds []struct {
				Settings struct {
					UDP bool
					IP  string
				}
			}
		}
		if err := json.Unmarshal(q.peer.config(1234, "127.0.0.1:1235", q.allowsUDP()), &cfg); err != nil || len(cfg.Inbounds) != 1 || cfg.Inbounds[0].Settings.UDP != tc.want || cfg.Inbounds[0].Settings.IP != "127.0.0.1" {
			t.Errorf("%s/%s inbound: %+v %v", tc.mode, tc.protocol, cfg, err)
		}
	}
}

// Native Xray chooses ordinary VLESS UDP or XUDP depending on the target
// port. Terminate both on a native VLESS peer using a loopback SOCKS echo
// exit. The fixture echoes the frames and never opens a destination socket.
func udpEchoExit(t *testing.T) net.Listener {
	ln := newListener(t)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				defer context.AfterFunc(t.Context(), func() { c.Close() })()
				var data [4096]byte
				if _, err := io.ReadFull(c, data[:2]); err != nil || data[0] != 5 {
					return
				}
				if _, err := io.ReadFull(c, data[:int(data[1])]); err != nil {
					return
				}
				c.Write([]byte{5, 0})
				if _, err := io.ReadFull(c, data[:4]); err != nil || data[1] != 3 {
					return
				}
				n := map[byte]int{1: 4, 4: 16}[data[3]]
				if data[3] == 3 {
					if _, err := io.ReadFull(c, data[:1]); err != nil {
						return
					}
					n = int(data[0])
				}
				if n == 0 {
					return
				}
				if _, err := io.ReadFull(c, data[:n+2]); err != nil {
					return
				}
				sock, err := net.ListenPacket("udp4", "127.0.0.1:0")
				if err != nil {
					return
				}
				defer sock.Close()
				port := sock.LocalAddr().(*net.UDPAddr).Port
				c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)})
				go func() {
					var packet [4096]byte
					for {
						n, src, err := sock.ReadFrom(packet[:])
						if err != nil {
							return
						}
						sock.WriteTo(packet[:n], src)
					}
				}()
				c.Read(data[:1])
			}()
		}
	}()
	return ln
}

func TestXrayUDP(t *testing.T) {
	if os.Getenv("RAGNAR_TEST_XRAY") == "" {
		t.Skip("set RAGNAR_TEST_XRAY to test native UDP")
	}
	prog, err := binary("xray")
	if err != nil {
		t.Fatal(err)
	}
	exit := udpEchoExit(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	port := freePort(t)
	config := dict{"log": dict{"loglevel": "warning"}, "inbounds": []dict{{"listen": "127.0.0.1", "port": port, "protocol": "vless", "settings": dict{"clients": []dict{{"id": id}}, "decryption": "none"}}}, "outbounds": []dict{{"protocol": "socks", "settings": dict{"address": "127.0.0.1", "port": portOf(exit)}}}}
	data, _ := json.Marshal(config)
	cmd := exec.CommandContext(ctx, prog, "run", "-format", "json", "-c", "stdin:")
	cmd.Stdin = bytes.NewReader(data)
	var log bytes.Buffer
	cmd.Stdout = &log
	cmd.Stderr = &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		cmd.Wait()
		if t.Failed() {
			t.Log(log.String())
		}
	}()
	for {
		if c, e := aggregate.Direct(ctx, local(port)); e == nil {
			c.Close()
			break
		}
		if ctx.Err() != nil {
			t.Fatal(ctx.Err())
		}
		time.Sleep(15 * time.Millisecond)
	}
	for _, tc := range []struct{ mode, link string }{
		{"local", ""},
		{"xray", "socks://" + exit.Addr().String()},
		{"xray", fmt.Sprintf("vless://%s@127.0.0.1:%d?type=tcp", id, port)},
	} {
		name, _, _ := strings.Cut(tc.link, ":")
		if name == "" {
			name = tc.mode
		}
		t.Run(name, func(t *testing.T) {
			p := Profile{Mode: tc.mode, Sessions: 2, Port: freePort(t), Link: tc.link, Endpoints: []string{exit.Addr().String(), exit.Addr().String()}}
			r := run(t, p)
			if !r.UDPEnabled() || !r.Stats().UDPEnabled {
				t.Fatal("UDP disabled on eligible profile")
			}
			for i, addr := range []string{"192.0.2.5:443", "[2001:db8::9]:3478"} {
				c, err := aggregate.DialUDP(ctx, local(p.Port), addr)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(3 * time.Second))
				for _, size := range []int{1200, 160, 1290} {
					data := bytes.Repeat([]byte{byte(i + size)}, size)
					if _, err = c.Write(data); err != nil {
						t.Fatal(err)
					}
					var got [4096]byte
					n, err := c.Read(got[:])
					if err != nil || !bytes.Equal(data, got[:n]) {
						t.Fatalf("%s: sent %d bytes, got %d: %v; stats: %+v", addr, size, n, err, r.Stats())
					}
				}
				t.Logf("%s: 1200, 160, 1290 byte datagrams echoed", addr)
			}
			deadline := time.Now().Add(time.Second)
			for r.Stats().Down < 5300 && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			st := r.Stats()
			if st.Up != 5300 || st.Down != 5300 || st.Active != 2 || st.Lanes[0].Down != 2650 || st.Lanes[1].Up != 2650 {
				t.Fatalf("unexpected payload counts: %+v", st)
			}
			r.Close()
			if r.Stats().Active != 0 {
				t.Fatal("UDP associations still active")
			}
		})
	}
}

func TestProxyUDPRestrictions(t *testing.T) {
	for _, link := range []string{"socks://demo:test@127.0.0.1:1234", "ss://YWVzLTEyOC1nY206c2VjcmV0@127.0.0.1:1234", "vless://" + id + "@127.0.0.1:1234"} {
		q, err := prepare(Profile{Mode: "xray", Sessions: 1, Port: 1080, Link: link, Proxy: "http://127.0.0.1:8443"})
		if err != nil {
			t.Fatal(err)
		}
		if q.allowsUDP() != strings.HasPrefix(link, "vless:") {
			t.Fatalf("unexpected UDP capability via upstream proxy for %s", q.peer.protocol)
		}
	}
}
