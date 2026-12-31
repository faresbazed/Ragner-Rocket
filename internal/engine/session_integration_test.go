package engine

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Assign a byte to each SSH login, not each forwarded TCP connection. This
// lets us distinguish a surviving session from a freshly started replacement.
func TestSlowDNSIndependentRecovery(t *testing.T) {
	if os.Getenv("RAGNAR_TEST_DNS") == "" {
		t.Skip("optional loopback test using dnstt-client and dnstt-server")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	ln := newListener(t)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PasswordCallback: func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		if meta.User() != "demo" || string(password) != "demo" {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, nil
	}}
	cfg.AddHostKey(signer)
	var logins atomic.Int32
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer raw.Close()
				defer context.AfterFunc(ctx, func() { raw.Close() })()
				conn, chans, reqs, err := ssh.NewServerConn(raw, cfg)
				if err != nil {
					return
				} // The engine also probes the local DNSTT listener.
				defer conn.Close()
				login := byte(logins.Add(1))
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					if ch.ChannelType() != "direct-tcpip" {
						ch.Reject(ssh.Prohibited, "unexpected channel")
						continue
					}
					stream, requests, err := ch.Accept()
					if err != nil {
						return
					}
					go ssh.DiscardRequests(requests)
					go func() {
						defer stream.Close()
						var command [1]byte
						for {
							if _, err := io.ReadFull(stream, command[:]); err != nil {
								return
							}
							if command[0] == '!' {
								conn.Close() // Drop this SSH transport only.
								return
							}
							if _, err := stream.Write([]byte{login}); err != nil {
								return
							}
						}
					}()
				}
			}()
		}
	}()

	// Start both sessions before opening any streams, then rotate new ones.
	p := Profile{Mode: "slowdns", Port: freePort(t), Sessions: 2, SessionMode: ragnarDNSMode,
		Username: "demo", Password: "demo", Fingerprint: ssh.FingerprintSHA256(signer.PublicKey())}
	dnsServer(t, ctx, &p, ln.Addr().String())
	r, err := Start(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	waitFor := func(online int) {
		t.Helper()
		for {
			s := r.Stats()
			if s.Online == online && s.Reconnecting == 2-online {
				return
			}
			select {
			case <-r.Done():
				t.Fatalf("pool stopped waiting for %d online: %+v", online, s)
			case <-time.After(15 * time.Millisecond):
			}
		}
	}
	connect := func() net.Conn { return dial(t, p.Port, "example.invalid:443") }
	loginID := func(c net.Conn) byte {
		t.Helper()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write([]byte{'?'}); err != nil {
			t.Fatal(err)
		}
		var id [1]byte
		if _, err := io.ReadFull(c, id[:]); err != nil {
			t.Fatal(err)
		}
		return id[0]
	}
	waitFor(2)
	if err := r.Ping(0); err != nil {
		t.Fatal(err)
	}
	for {
		st := r.Stats()
		if st.Lanes[0].PingMs != nil && st.Lanes[1].PingMs != nil {
			if *st.Lanes[0].PingMs < 1 || *st.Lanes[1].PingMs < 1 || st.Up != 0 || st.Down != 0 {
				t.Fatalf("SSH pings should succeed without counting traffic: %+v", st)
			}
			break
		}
		select {
		case <-r.Done():
			t.Fatal("pool stopped before pings completed")
		case <-time.After(10 * time.Millisecond):
		}
	}
	first, second := connect(), connect()
	lost, kept := loginID(first), loginID(second)
	if lost == kept {
		t.Fatal("both streams used the same SSH login")
	}
	if _, err := first.Write([]byte{'!'}); err != nil {
		t.Fatal(err)
	}
	waitFor(1)
	if loginID(second) != kept || loginID(connect()) != kept {
		t.Fatal("healthy stream changed login during backoff")
	}
	waitFor(2)
	if loginID(second) != kept || logins.Load() != 3 {
		t.Fatal("expected just one replacement SSH login")
	}
	if st := r.Stats(); st.Up != 6 || st.Down != 5 {
		t.Fatalf("lost traffic counts after reconnect: %+v", st)
	}
	a, b := loginID(connect()), loginID(connect())
	if a == b || a == lost || b == lost || (a != kept && b != kept) {
		t.Fatalf("new connections used logins %d and %d; expected survivor %d and replacement, not %d", a, b, kept, lost)
	}
}
