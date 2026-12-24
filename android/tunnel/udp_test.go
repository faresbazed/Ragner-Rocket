//go:build linux

package tunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
)

// Run the control handshake and echo complete RFC 1928 datagrams. This
// fixture has no route to the requested destination outside the socket pair.
func serveAssociation(control net.Conn, target netip.AddrPort) error {
	defer control.Close()
	control.SetDeadline(time.Now().Add(5 * time.Second))
	var greeting [3]byte
	if _, err := io.ReadFull(control, greeting[:]); err != nil {
		return err
	}
	if greeting != [3]byte{5, 1, 0} {
		return net.InvalidAddrError("bad SOCKS greeting")
	}
	if _, err := control.Write([]byte{5, 0}); err != nil {
		return err
	}
	var header [4]byte
	if _, err := io.ReadFull(control, header[:]); err != nil {
		return err
	}
	if header != [4]byte{5, 3, 0, 1} {
		return net.InvalidAddrError("expected UDP ASSOCIATE on IPv4 loopback")
	}
	if _, err := io.CopyN(io.Discard, control, 6); err != nil {
		return err
	}
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer relay.Close()
	relay.SetDeadline(time.Now().Add(5 * time.Second))
	port := relay.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	if _, err = control.Write(binary.BigEndian.AppendUint16([]byte{5, 0, 0, 1, 127, 0, 0, 1}, port)); err != nil {
		return err
	}
	kind := byte(1)
	if target.Addr().Is6() {
		kind = 4
	}
	want := append([]byte{0, 0, 0, kind}, target.Addr().AsSlice()...)
	want = binary.BigEndian.AppendUint16(want, target.Port())
	for range 3 {
		var data [2048]byte
		n, peer, err := relay.ReadFromUDP(data[:])
		if err != nil {
			return err
		}
		if !bytes.HasPrefix(data[:n], want) {
			return net.InvalidAddrError("wrong destination in datagram")
		}
		if _, err = relay.WriteToUDP(data[:n], peer); err != nil {
			return err
		}
	}
	// Closing the VPN must also release the TCP association, even with no
	// additional app packets available to wake up the forwarder.
	_, err = io.Copy(io.Discard, control)
	return err
}

func TestVPNUDPAssociations(t *testing.T) {
	for _, addr := range []string{"192.0.2.7:443", "[2001:db8::1]:3478"} {
		t.Run(addr, func(t *testing.T) {
			target := netip.MustParseAddrPort(addr)
			proto := ipv4.ProtocolNumber
			if target.Addr().Is6() {
				proto = ipv6.ProtocolNumber
			}
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			done := make(chan error, 1)
			go func() {
				c, err := listener.Accept()
				if err == nil {
					err = serveAssociation(c, target)
				}
				done <- err
			}()
			fd, phone := device(t)
			vpn, err := Start(fd, listener.Addr().(*net.TCPAddr).Port, true)
			if err != nil {
				t.Fatal(err)
			}
			defer vpn.Close()
			app, err := gonet.DialUDP(phone, nil, &tcpip.FullAddress{Addr: address(target.Addr().String()), Port: target.Port()}, proto)
			if err != nil {
				t.Fatal(err)
			}
			defer app.Close()
			app.SetDeadline(time.Now().Add(3 * time.Second))
			// A burst while the association is opening must not spawn a separate
			// handshake per packet or merge the small packets with the QUIC-sized one.
			payloads := [][]byte{bytes.Repeat([]byte{0x85}, 1200), []byte("a"), []byte("next packet")}
			for _, payload := range payloads {
				if _, err := app.Write(payload); err != nil {
					t.Fatal(err)
				}
			}
			for _, payload := range payloads {
				var data [mtu]byte
				n, err := app.Read(data[:])
				if err != nil || !bytes.Equal(data[:n], payload) {
					select {
					case serverErr := <-done:
						t.Fatalf("association failed: %v", serverErr)
					default:
					}
					t.Fatalf("received %d bytes, want %d: %v", n, len(payload), err)
				}
			}
			vpn.Close()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("SOCKS association survived VPN close")
			}
		})
	}
}

func TestVPNRejectsUnsupportedDatagramsAndDoT(t *testing.T) {
	for _, allow := range []bool{false, true} {
		listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		fd, phone := device(t)
		vpn, err := Start(fd, listener.Addr().(*net.TCPAddr).Port, allow)
		if err != nil {
			t.Fatal(err)
		}
		defer vpn.Close()
		blocked := []tcpip.FullAddress{{Addr: address("198.19.0.1"), Port: 853}, {Addr: address("192.0.2.1"), Port: 853}}
		if !allow {
			blocked = append(blocked, tcpip.FullAddress{Addr: address("192.0.2.1"), Port: 443})
		}
		for _, dst := range blocked {
			if dst.Port == 853 {
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				c, err := gonet.DialContextTCP(ctx, phone, dst, ipv4.ProtocolNumber)
				cancel()
				if err == nil {
					c.Close()
					t.Fatal("TCP 853 accepted")
				}
			}
			c, err := gonet.DialUDP(phone, nil, &dst, ipv4.ProtocolNumber)
			if err != nil {
				t.Fatal(err)
			}
			c.SetDeadline(time.Now().Add(100 * time.Millisecond))
			if _, err := c.Write(make([]byte, 20)); err != nil {
				t.Fatal(err)
			}
			if _, err := c.Read(make([]byte, 12)); err == nil {
				t.Fatal("blocked UDP received a response")
			}
			c.Close()
		}
		listener.SetDeadline(time.Now().Add(100 * time.Millisecond))
		if c, err := listener.Accept(); err == nil {
			c.Close()
			t.Fatalf("blocked traffic reached SOCKS (allowUDP=%v)", allow)
		}
		vpn.Close()
	}
}

func TestUDPIdleTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, app := net.Pipe()
		defer a.Close()
		b, remote := net.Pipe()
		defer b.Close()
		done := make(chan struct{})
		go func() { defer close(done); relayUDP(t.Context(), app, remote, time.Minute) }()
		synctest.Wait()
		time.Sleep(45 * time.Second)
		go func() { b.Write([]byte("incoming")) }()
		if _, err := io.ReadFull(a, make([]byte, 8)); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		time.Sleep(30 * time.Second)
		select {
		case <-done:
			t.Fatal("active receive-only flow closed")
		default:
		}
		time.Sleep(31 * time.Second)
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("idle flow did not expire")
		}
	})
}
