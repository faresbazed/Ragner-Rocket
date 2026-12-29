package engine

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faresbazed/Ragner-Rocket/internal/aggregate"
	"golang.org/x/crypto/ssh"
)

func TestUpstreamHosts(t *testing.T) {
	for _, tc := range []struct {
		p    Profile
		want []string
	}{
		{Profile{Mode: "xray", Link: "vless://" + id + "@Relay.Example.org.:443?type=ws&host=front.example.org"}, []string{"relay.example.org"}},
		{Profile{Mode: "ssh", Host: "server.example.org", Proxy: "http://demo:demo@proxy.example.org:3128"}, []string{"proxy.example.org"}},
		{Profile{Mode: "ws", Host: "node.example.org"}, []string{"node.example.org"}},
		{Profile{Mode: "tls", Host: "::1", SNI: "node.example.org"}, nil},
		{Profile{Mode: "slowdns-xray", Proxy: "socks5://proxy.example.org:1080", Resolver: "dns.example.org"}, nil},
		{Profile{Mode: "slipstream", Resolver: "dns.example.org"}, nil},
	} {
		if got := tc.p.UpstreamHosts(); !slices.Equal(got, tc.want) {
			t.Errorf("%s hosts = %v, want %v", tc.p.Mode, got, tc.want)
		}
	}
}

// These tests use a local SSH server with a single permitted destination, or
// a local SOCKS server pointing to that destination. All DNS packets go to
// a loopback instance of the matching server binary, not a public resolver.
func tunnelBackend(t *testing.T, ctx context.Context, p *Profile, target string) string {
	t.Helper()
	ln := newListener(t)
	onlyTarget := func(ctx context.Context, addr string) (net.Conn, error) {
		if addr != target {
			return nil, errors.New("unexpected destination")
		}
		return aggregate.Direct(ctx, addr)
	}
	if p.Mode == "slipstream" {
		s := aggregate.Server{Lanes: []aggregate.Dial{onlyTarget}}
		go s.ServeContext(ctx, ln)
		return ln.Addr().String()
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	cfg := ssh.ServerConfig{PasswordCallback: func(meta ssh.ConnMetadata, b []byte) (*ssh.Permissions, error) {
		if meta.User() != "demo" || string(b) != "demo" {
			return nil, errors.New("wrong account")
		}
		return nil, nil
	}}
	cfg.AddHostKey(signer)
	p.Fingerprint = ssh.FingerprintSHA256(signer.PublicKey())
	p.Username = "demo"
	p.Password = "demo"
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				defer context.AfterFunc(ctx, func() { c.Close() })()
				_, chans, reqs, err := ssh.NewServerConn(c, &cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					var msg struct {
						Host       string
						Port       uint32
						Origin     string
						OriginPort uint32
					}
					if ch.ChannelType() != "direct-tcpip" || ssh.Unmarshal(ch.ExtraData(), &msg) != nil {
						ch.Reject(ssh.Prohibited, "bad request")
						continue
					}
					out, err := onlyTarget(ctx, net.JoinHostPort(msg.Host, strconv.Itoa(int(msg.Port))))
					if err != nil {
						ch.Reject(ssh.Prohibited, "bad destination")
						continue
					}
					stream, r, err := ch.Accept()
					if err != nil {
						out.Close()
						return
					}
					go ssh.DiscardRequests(r)
					go func() { defer out.Close(); io.Copy(out, stream) }()
					go func() { defer stream.Close(); io.Copy(stream, out) }()
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func dnsServer(t *testing.T, ctx context.Context, p *Profile, target string) {
	t.Helper()
	ln, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p.Resolver = ln.LocalAddr().String()
	ln.Close()
	p.NS = "t.example.org"
	dir := t.TempDir()
	var cmd *exec.Cmd
	key := filepath.Join(dir, "key")
	cert := filepath.Join(dir, "cert.pem")
	if p.Mode == "slowdns" {
		prog, err := binary("dnstt-server")
		if err != nil {
			t.Fatal(err)
		}
		if p.DNSQUIC {
			public, private, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{p.NS}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
			der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
			if err != nil {
				t.Fatal(err)
			}
			k, err := x509.MarshalPKCS8PrivateKey(private)
			if err != nil {
				t.Fatal(err)
			}
			p.Cert = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
			if err = os.WriteFile(cert, []byte(p.Cert), 0600); err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k}), 0600); err != nil {
				t.Fatal(err)
			}
			cmd = exec.CommandContext(ctx, prog, "-udp", p.Resolver, "-quic-cert", cert, "-quic-key", key, p.NS, target)
		} else {
			pub := filepath.Join(dir, "pub")
			if err := exec.CommandContext(ctx, prog, "-gen-key", "-privkey-file", key, "-pubkey-file", pub).Run(); err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(pub)
			if err != nil {
				t.Fatal(err)
			}
			p.Pubkey = strings.TrimSpace(string(b))
			cmd = exec.CommandContext(ctx, prog, "-udp", p.Resolver, "-privkey-file", key, p.NS, target)
		}
	} else {
		prog, err := binary("slipstream-server")
		if err != nil {
			t.Fatal(err)
		}
		_, port, _ := net.SplitHostPort(p.Resolver)
		cmd = exec.CommandContext(ctx, prog, "--dns-listen-host", "127.0.0.1", "--dns-listen-port", port, "--domain", p.NS, "--target-address", target, "--cert", cert, "--key", key, "--reset-seed", filepath.Join(dir, "seed"))
	}
	cmd.Dir = dir
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { cmd.Wait(); close(exited) }()
	t.Cleanup(func() { cmd.Process.Kill(); <-exited })
	if p.Mode == "slipstream" {
		for {
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-exited:
				t.Fatal("slipstream server stopped before certificate creation")
			case <-time.After(50 * time.Millisecond):
				b, _ := os.ReadFile(cert)
				if block, _ := pem.Decode(b); block != nil {
					// Match the base64 DER certificate exported by Ragnar-Panel.
					p.Cert = base64.StdEncoding.EncodeToString(block.Bytes)
					return
				}
			}
		}
	}
}

func TestDNSTunnels(t *testing.T) {
	if os.Getenv("RAGNAR_TEST_DNS") == "" {
		t.Skip("optional loopback test using dnstt, slipstream and Xray binaries")
	}
	for _, name := range []string{"slowdns", "slowdns-tunnelkit", "slowdns-quic", "slipstream"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
			defer cancel()
			p := Profile{Port: freePort(t), Mode: name, Sessions: 2}
			if name == "slowdns-quic" {
				p.Mode = "slowdns"
				p.DNSQUIC = true
				p.AutoEDNS = true
				p.AdaptivePoll = true
			}
			if name == "slowdns-tunnelkit" {
				p.Mode, p.SessionMode = "slowdns", "tunnelkit"
				p.KCPWindow, p.QNameLimit, p.EDNSSize = 256, 190, 1232
			}
			link, calls := vlessServer(t)
			u, _ := url.Parse(link)
			addr := tunnelBackend(t, ctx, &p, u.Host)
			dnsServer(t, ctx, &p, addr)
			r, err := Start(ctx, p)
			if err != nil {
				t.Fatal(err)
			}
			if p.SessionMode == "tunnelkit" {
				deadline := time.Now().Add(5 * time.Second)
				for r.Stats().Online < p.Sessions && time.Now().Before(deadline) {
					time.Sleep(10 * time.Millisecond)
				}
				if stats := r.Stats(); stats.Online != p.Sessions {
					r.Close()
					t.Fatalf("sessions did not start before traffic: %+v", stats)
				}
			}
			c := dial(t, p.Port, u.Host)
			io.WriteString(c, "GET / HTTP/1.0\r\n\r\n")
			var buf [12]byte
			_, err = io.ReadFull(c, buf[:])
			c.Close()
			if p.DNSQUIC {
				deadline := time.Now().Add(3 * time.Second)
				for len(r.Stats().Lanes[0].DNS) == 0 && time.Now().Before(deadline) {
					time.Sleep(25 * time.Millisecond)
				}
				data := r.Stats().Lanes[0].DNS
				if len(data) != 1 || data[0].RTT == 0 || data[0].Samples == 0 || data[0].Bytes <= 0 || data[0].Resolver != p.Resolver {
					r.Close()
					t.Fatalf("missing path stats: %+v", data)
				}
			}
			r.Close()
			if err != nil || string(buf[:]) != "HTTP/1.0 400" {
				t.Fatalf("expected HTTP response from local fixture, got %q: %v", buf, err)
			}
			p.Mode += "-xray"
			p.Link = link
			p.Payload = "X-Test: demo"
			r, err = Start(ctx, p)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			checkVLESS(t, p)
			if calls.Load() != 2 {
				t.Fatal("missing Xray requests")
			}
		})
	}
}
