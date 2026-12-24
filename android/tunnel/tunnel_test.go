//go:build linux

package tunnel

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/faresbazed/Ragner-Rocket/internal/aggregate"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/fdbased"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

func address(ip string) tcpip.Address {
	return tcpip.AddrFromSlice(netip.MustParseAddr(ip).AsSlice())
}

// The socket pair carries entire IP packets, just like an Android TUN. A
// separate netstack acts as the phone's applications on the other end.
func device(t *testing.T) (int, *stack.Stack) {
	t.Helper()
	fds, e := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { unix.Close(fds[1]) })
	link, e := fdbased.New(&fdbased.Options{FDs: []int{fds[1]}, MTU: mtu, ProcessorsPerChannel: 1})
	if e != nil {
		t.Fatal(e)
	}
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol}})
	t.Cleanup(s.Destroy)
	if err := s.CreateNIC(1, link); err != nil {
		t.Fatal(err)
	}
	for proto, ip := range map[tcpip.NetworkProtocolNumber]string{ipv4.ProtocolNumber: "172.29.233.1", ipv6.ProtocolNumber: "fdfe:7261:676e:6172::1"} {
		addr := tcpip.ProtocolAddress{Protocol: proto, AddressWithPrefix: address(ip).WithPrefix()}
		if err := s.AddProtocolAddress(1, addr, stack.AddressProperties{}); err != nil {
			t.Fatal(err)
		}
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: header.IPv6EmptySubnet, NIC: 1}})
	return fds[0], s
}

func TestPacketRouting(t *testing.T) {
	t.Run("tcp-only", func(t *testing.T) { checkPacketRouting(t, false) })
	t.Run("with-udp", func(t *testing.T) { checkPacketRouting(t, true) })
}

func checkPacketRouting(t *testing.T, allowUDP bool) {
	query := []byte{0xca, 0xfe, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1}
	answer := bytes.Clone(query)
	answer[2], answer[3] = 0x81, 0x83 // NXDOMAIN
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.Method != "POST" || r.Host != "cloudflare-dns.com" || r.URL.Path != "/dns-query" || r.Header.Get("Content-Type") != "application/dns-message" || !bytes.Equal(b, query) {
			t.Errorf("invalid DoH request")
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(answer)
	}))
	t.Cleanup(fixture.Close)
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	lane := func(ctx context.Context, target string) (net.Conn, error) {
		switch target {
		case "1.1.1.1:443":
			return aggregate.Direct(ctx, fixture.Listener.Addr().String())
		case "192.0.2.7:8000", "[2001:db8::1]:8000":
			a, b := net.Pipe()
			go func() { defer b.Close(); io.Copy(b, b) }()
			return a, nil
		}
		t.Errorf("unexpected proxy destination: %s", target)
		return nil, errors.New("bad destination")
	}
	srv := aggregate.Server{Lanes: []aggregate.Dial{lane}}
	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan struct{})
	go func() { defer close(stopped); srv.ServeContext(ctx, listener) }()
	t.Cleanup(func() { cancel(); <-stopped })
	fd, phone := device(t)
	adapter, e := start(fd, listener.Addr().(*net.TCPAddr).Port, allowUDP, func(dial aggregate.Dial) *resolver {
		r := newResolver(dial)
		roots := fixture.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
		r.client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: roots, ServerName: "example.com"}
		return r
	})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(adapter.Close)
	ctx, finish := context.WithTimeout(ctx, 8*time.Second)
	defer finish()
	deadline, _ := ctx.Deadline()
	for proto, ip := range map[tcpip.NetworkProtocolNumber]string{ipv4.ProtocolNumber: "192.0.2.7", ipv6.ProtocolNumber: "2001:db8::1"} {
		c, e := gonet.DialContextTCP(ctx, phone, tcpip.FullAddress{Addr: address(ip), Port: 8000}, proto)
		if e != nil {
			t.Fatal(e)
		}
		c.SetDeadline(deadline)
		data := bytes.Repeat([]byte(ip), 512)
		if _, e = c.Write(data); e != nil {
			t.Fatal(e)
		}
		got := make([]byte, len(data))
		if _, e = io.ReadFull(c, got); e != nil || !bytes.Equal(data, got) {
			t.Fatalf("TCP %s: %v", ip, e)
		}
		c.Close()
	}
	var tcpDNS net.Conn
	// Cover an app's own resolver, the Android resolver and other ports
	// reserved for DNS by the virtual subnet.
	for _, dns := range []tcpip.FullAddress{{Addr: address("192.0.2.1"), Port: 53}, {Addr: address("198.19.0.1"), Port: 53}, {Addr: address("198.19.255.7"), Port: 5353}} {
		u, e := gonet.DialUDP(phone, nil, &dns, ipv4.ProtocolNumber)
		if e != nil {
			t.Fatal(e)
		}
		u.SetDeadline(deadline)
		if _, e = u.Write(query); e != nil {
			t.Fatal(e)
		}
		got := make([]byte, mtu)
		if n, e := u.Read(got); e != nil || !bytes.Equal(got[:n], answer) {
			t.Fatalf("UDP DNS %v %x: %v", dns, got[:n], e)
		}
		u.Close()
		if tcpDNS != nil {
			tcpDNS.Close()
		}
		tcpDNS, e = gonet.DialContextTCP(ctx, phone, dns, ipv4.ProtocolNumber)
		if e != nil {
			t.Fatal(e)
		}
		tcpDNS.SetDeadline(deadline)
		if _, e = tcpDNS.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)); e != nil {
			t.Fatal(e)
		}
		if _, e = io.ReadFull(tcpDNS, got[:len(answer)+2]); e != nil || int(binary.BigEndian.Uint16(got)) != len(answer) || !bytes.Equal(got[2:len(answer)+2], answer) {
			t.Fatalf("TCP DNS %v: %v", dns, e)
		}
	}
	// Stop while TCP DNS is still open. Close must interrupt waits in both directions.
	go adapter.Close()
	select {
	case <-adapter.Done():
	case <-ctx.Done():
		t.Fatal("VPN did not stop")
	}
	tcpDNS.Close()
}

func TestDescriptorOwnership(t *testing.T) {
	for _, port := range []int{0, 1080} {
		fds, e := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET, 0)
		if e != nil {
			t.Fatal(e)
		}
		vpn, e := Start(fds[0], port, false)
		unix.Close(fds[1])
		if port == 0 {
			if e == nil {
				t.Fatal("accepted invalid port")
			}
		} else {
			if e != nil {
				t.Fatal(e)
			}
			select {
			case <-vpn.Done():
			case <-time.After(2 * time.Second):
				t.Fatal("lost VPN descriptor not detected")
			}
			vpn.Close()
		}
		if _, e = unix.FcntlInt(uintptr(fds[0]), unix.F_GETFD, 0); !errors.Is(e, unix.EBADF) {
			t.Fatalf("VPN leaked descriptor: %v", e)
		}
	}
}
