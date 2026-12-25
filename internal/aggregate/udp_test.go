package aggregate

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"
)

// A deliberately small upstream that speaks RFC 1928 and echoes framed
// packets without ever dialing their destinations.
func echoEndpoint(t *testing.T, packets *atomic.Int32) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				defer context.AfterFunc(t.Context(), func() { c.Close() })()
				var b [10]byte
				if _, err := io.ReadFull(c, b[:3]); err != nil || !bytes.Equal(b[:3], []byte{5, 1, 0}) {
					return
				}
				c.Write([]byte{5, 0})
				if _, err := io.ReadFull(c, b[:]); err != nil || !bytes.Equal(b[:4], []byte{5, 3, 0, 1}) {
					return
				}
				sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					return
				}
				defer sock.Close()
				b = [10]byte{5, 0, 0, 1}
				binary.BigEndian.PutUint16(b[8:], uint16(sock.LocalAddr().(*net.UDPAddr).Port))
				c.Write(b[:])
				go func() {
					var buf [4096]byte
					for {
						n, peer, err := sock.ReadFrom(buf[:])
						if err != nil {
							return
						}
						packets.Add(1)
						sock.WriteTo(buf[:n], peer)
					}
				}()
				c.Read(b[:1])
			}()
		}
	}()
	return ln.Addr().String()
}
func startSOCKS(t *testing.T, s *Server) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); s.ServeContext(ctx, ln) }()
	t.Cleanup(func() {
		stop()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("listener failed to stop")
		}
	})
	return ln.Addr().String()
}
func TestUDPSessionIsolation(t *testing.T) {
	var count [2]atomic.Int32
	var lanes []UDPLane
	var retire []context.CancelFunc
	for i := range count {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		lanes = append(lanes, UDPLane{Endpoint: echoEndpoint(t, &count[i]), Lifetime: ctx, Active: new(atomic.Int64), Up: new(atomic.Int64), Down: new(atomic.Int64)})
		retire = append(retire, cancel)
	}
	s := Server{UDPLanes: func() []UDPLane { return lanes }}
	ep := startSOCKS(t, &s)
	dial := func(dst string) net.Conn {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		c, err := DialUDP(ctx, ep, dst)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	roundtrip := func(c net.Conn, size int) {
		t.Helper()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		data := bytes.Repeat([]byte{0x9b}, size)
		if _, err := c.Write(data); err != nil {
			t.Fatal(err)
		}
		var got [2000]byte
		if n, err := c.Read(got[:]); err != nil || !bytes.Equal(data, got[:n]) {
			t.Fatalf("datagram size %d: %d, %v", size, n, err)
		}
	}
	a := dial("[2001:db8::1]:443")
	b := dial("192.0.2.2:3478")
	roundtrip(a, 1200)
	roundtrip(b, 120)
	roundtrip(a, 80)
	retire[0]()
	a.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := a.Read(make([]byte, 10)); err == nil {
		t.Fatal("retired session still open")
	} else if e, ok := err.(net.Error); ok && e.Timeout() {
		t.Fatal("read not interrupted on retirement")
	}
	roundtrip(b, 200)
	roundtrip(dial("192.0.2.3:443"), 1250)
	until := time.Now().Add(time.Second)
	for {
		st := s.Stats()
		if st.Up == 2850 && st.Down == 2850 && lanes[0].Up.Load() == 1280 && lanes[1].Down.Load() == 1570 {
			break
		}
		if !time.Now().Before(until) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if count[0].Load() != 2 || count[1].Load() != 3 || s.Stats().Up != 2850 || s.Stats().Down != 2850 || lanes[0].Up.Load() != 1280 || lanes[1].Down.Load() != 1570 {
		t.Fatalf("wrong path or counters: %+v", s.Stats())
	}
}
func TestUDPPolicyAndFraming(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	var count atomic.Int32
	lane := UDPLane{Endpoint: echoEndpoint(t, &count), Lifetime: ctx, Up: new(atomic.Int64), Down: new(atomic.Int64), Active: new(atomic.Int64)}
	denied := startSOCKS(t, &Server{Lanes: []Dial{Direct}})
	if c, err := DialUDP(ctx, denied, "192.0.2.1:443"); err == nil {
		c.Close()
		t.Fatal("TCP-only server accepted UDP")
	}
	ep := startSOCKS(t, &Server{UDPLanes: func() []UDPLane { return []UDPLane{lane} }})
	raw, err := openAssociation(ctx, ep)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	deadline, _ := ctx.Deadline()
	raw.SetDeadline(deadline)
	for _, bad := range [][]byte{nil, {0, 0, 1, 1, 127, 0, 0, 1, 0, 53, 1}, {0, 0, 0, 3, 5, 'a'}, udpHeader(netip.MustParseAddrPort("127.0.0.1:853")), udpHeader(netip.MustParseAddrPort("[::1]:853"))} {
		raw.Write(bad)
	}
	domain := []byte{0, 0, 0, 3, 4, 't', 'e', 's', 't', 1, 187, 'o', 'k'}
	if _, err = raw.Write(domain); err != nil {
		t.Fatal(err)
	}
	var got [256]byte
	if n, err := raw.Read(got[:]); err != nil || !bytes.Equal(got[:n], domain) || count.Load() != 1 {
		t.Fatalf("expected only domain echo, count=%d, err=%v", count.Load(), err)
	}
}

// Drive the same SOCKS outbound as Windows with a loopback direct inbound.
// No TUN, system route or external resolver is involved in this check.
func TestSingBoxUDP(t *testing.T) {
	prog := os.Getenv("RAGNAR_SINGBOX_CHECK")
	if prog == "" {
		t.Skip("set RAGNAR_SINGBOX_CHECK to check native SOCKS5 UDP interoperability")
	}
	var packets atomic.Int32
	lane := UDPLane{Endpoint: echoEndpoint(t, &packets), Lifetime: t.Context(), Up: new(atomic.Int64), Down: new(atomic.Int64), Active: new(atomic.Int64)}
	pool := startSOCKS(t, &Server{UDPLanes: func() []UDPLane { return []UDPLane{lane} }})
	_, outPort, _ := net.SplitHostPort(pool)
	bind, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	addr := bind.LocalAddr().(*net.UDPAddr)
	bind.Close()
	cfg := fmt.Sprintf(`{"log":{"level":"info"},"inbounds":[{"type":"direct","network":"udp","listen":"127.0.0.1","listen_port":%d,"override_address":"192.0.2.7","override_port":443}],"outbounds":[{"tag":"rocket","type":"socks","server":"127.0.0.1","server_port":%s,"version":"5"}],"route":{"final":"rocket"}}`, addr.Port, outPort)
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, prog, "run", "--disable-color", "-c", "stdin")
	cmd.Stdin = bytes.NewBufferString(cfg)
	var logs bytes.Buffer
	cmd.Stdout = &logs
	cmd.Stderr = &logs
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		cmd.Wait()
		if t.Failed() {
			t.Log(logs.String())
		}
	}()
	sock, err := net.DialUDP("udp4", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	msg := bytes.Repeat([]byte{0x85}, 1200)
	for i := 0; i < 20; i++ {
		sock.SetDeadline(time.Now().Add(150 * time.Millisecond))
		if _, err = sock.Write(msg); err != nil {
			time.Sleep(25 * time.Millisecond)
			continue
		}
		var b [2048]byte
		n, err := sock.Read(b[:])
		if err != nil {
			time.Sleep(25 * time.Millisecond)
			continue
		}
		if !bytes.Equal(msg, b[:n]) || packets.Load() == 0 {
			t.Fatalf("unexpected sing-box reply (%d bytes)", n)
		}
		return
	}
	t.Fatalf("no UDP reply via native sing-box; upstream got %d packets", packets.Load())
}
