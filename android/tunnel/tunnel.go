//go:build linux

// Package tunnel forwards raw Android VpnService packets to the session pool.
package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/faresbazed/Ragner-Rocket/internal/aggregate"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// Keep in sync with VpnService.Builder.setMtu. 1368 leaves room for the SSH
// and DNS-tunnel (KCP) headers inside the tunnel without fragmenting every
// packet.
const mtu = 1368

type Tunnel struct {
	ctx         context.Context
	stop        context.CancelFunc
	done        chan struct{}
	dial        aggregate.Dial
	udpEndpoint string
	flows       chan struct{}
	datagrams   sync.WaitGroup
	dns         *resolver
	streams     chan struct{}
	queries     chan struct{}
}

// Start takes ownership of fd even on failure. The caller must exclude this
// app's UID from the VPN so its own transport sockets use the physical network.
func Start(fd, port int, allowUDP bool) (*Tunnel, error) {
	return start(fd, port, allowUDP, newResolver)
}

func start(fd, port int, allowUDP bool, resolverFor func(aggregate.Dial) *resolver) (*Tunnel, error) {
	if fd < 0 {
		return nil, errors.New("invalid VPN descriptor")
	}
	unix.CloseOnExec(fd)
	// Nonblocking before NewFile lets the Go poller interrupt I/O on Close.
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, err
	}
	dev := os.NewFile(uintptr(fd), "Ragnar VPN")
	if err := dev.SetDeadline(time.Time{}); err != nil {
		dev.Close()
		return nil, err
	}
	if port < 1024 || port > 65535 {
		dev.Close()
		return nil, errors.New("invalid local SOCKS port")
	}
	ctx, stop := context.WithCancel(context.Background())
	endpoint := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	dial := aggregate.SOCKS(aggregate.Direct, endpoint, "", "")
	dns := resolverFor(dial)
	t := &Tunnel{ctx: ctx, stop: stop, done: make(chan struct{}), dial: dial, dns: dns, streams: make(chan struct{}, 512), queries: make(chan struct{}, 128)}
	if allowUDP {
		t.udpEndpoint = endpoint
		t.flows = make(chan struct{}, 128)
	}
	link := channel.New(512, mtu, "")
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(s, 0, 256, t.forwardTCP).HandlePacket)
	// Create the connected endpoint synchronously to queue further datagrams
	// for this flow while SOCKS5 negotiates its association.
	s.SetTransportProtocolHandler(udp.ProtocolNumber, func(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
		return t.forwardUDP(udp.NewForwarderRequest(s, id, pkt))
	})
	if err := configure(s, link); err != nil {
		stop()
		dev.Close()
		s.Destroy()
		return nil, errors.New(err.String())
	}
	go t.serve(dev, s, link)
	return t, nil
}

func configure(s *stack.Stack, link *channel.Endpoint) tcpip.Error {
	const nic = 1
	if err := s.CreateNIC(nic, link); err != nil {
		return err
	}
	// The destination of an outbound app packet appears as our local address.
	if err := s.SetPromiscuousMode(nic, true); err != nil {
		return err
	}
	if err := s.SetSpoofing(nic, true); err != nil {
		return err
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nic}, {Destination: header.IPv6EmptySubnet, NIC: nic}})
	return nil
}

// Done is closed once the VPN descriptor is released, either after Close or
// when the kernel stops accepting packets (e.g. Android revokes permission).
func (t *Tunnel) Done() <-chan struct{} { return t.done }
func (t *Tunnel) Close()                { t.stop(); <-t.done }

func (t *Tunnel) serve(dev *os.File, s *stack.Stack, link *channel.Endpoint) {
	var pumps sync.WaitGroup
	pumps.Go(func() {
		defer t.stop()
		var raw [mtu]byte
		for {
			n, err := dev.Read(raw[:])
			if err != nil || n == 0 {
				return
			}
			var proto tcpip.NetworkProtocolNumber
			switch raw[0] >> 4 {
			case 4:
				proto = ipv4.ProtocolNumber
			case 6:
				proto = ipv6.ProtocolNumber
			default:
				continue
			}
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(raw[:n])})
			link.InjectInbound(proto, pkt)
			pkt.DecRef()
		}
	})
	pumps.Go(func() {
		defer t.stop()
		for {
			pkt := link.ReadContext(t.ctx)
			if pkt == nil {
				return
			}
			view := pkt.ToView()
			pkt.DecRef()
			_, err := dev.Write(view.AsSlice())
			view.Release()
			if err != nil && !errors.Is(err, unix.ENOBUFS) {
				return
			}
		}
	})
	<-t.ctx.Done()
	dev.Close()
	pumps.Wait()
	s.Destroy()
	t.datagrams.Wait()
	t.dns.client.CloseIdleConnections()
	close(t.done)
}

func (t *Tunnel) forwardTCP(req *tcp.ForwarderRequest) {
	select {
	case t.streams <- struct{}{}:
		defer func() { <-t.streams }()
	default:
		req.Complete(true)
		return
	}
	if t.ctx.Err() != nil {
		req.Complete(false)
		return
	}
	id := req.ID()
	if id.LocalPort == 853 {
		req.Complete(true)
		return
	}
	var q waiter.Queue
	ep, err := req.CreateEndpoint(&q)
	req.Complete(err != nil)
	if err != nil {
		return
	}
	app := gonet.NewTCPConn(&q, ep)
	defer app.Close()
	if dnsDestination(id) {
		t.dns.serve(t.ctx, app, true)
		return
	}
	dst := net.JoinHostPort(id.LocalAddress.String(), strconv.Itoa(int(id.LocalPort)))
	ctx, cancel := context.WithTimeout(t.ctx, 32*time.Second)
	remote, e := t.dial(ctx, dst)
	cancel()
	if e != nil {
		ep.Abort()
		return
	}
	defer remote.Close()
	defer context.AfterFunc(t.ctx, func() { remote.Close() })()
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		relay(remote, app)
	}()
	relay(app, remote)
	<-sent
}

// Relay copies in 96 KiB chunks from a reused pool so a high-latency tunnel
// keeps its pipe full without one bulk flow monopolising a lane.
var relayBuffers = sync.Pool{New: func() any {
	b := make([]byte, 96*1024)
	return &b
}}

// Preserve TCP half-closes, including the response after a client ends its
// upload. Bound the lifetime of a stream left half-open by an abandoned app.
func relay(dst, src net.Conn) {
	buf := relayBuffers.Get().(*[]byte)
	_, err := io.CopyBuffer(dst, src, *buf)
	relayBuffers.Put(buf)
	if cw, ok := dst.(interface{ CloseWrite() error }); ok && err == nil && cw.CloseWrite() == nil {
		dst.SetReadDeadline(time.Now().Add(2 * time.Minute))
		return
	}
	dst.Close()
	src.Close()
}

// Intercept ordinary DNS even if the app chose its own resolver. The
// virtual resolver range is reserved regardless of port, except for 853.
var virtualDNS = netip.MustParsePrefix("198.19.0.0/16")

func dnsDestination(id stack.TransportEndpointID) bool {
	addr, _ := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	return id.LocalPort == 53 || virtualDNS.Contains(addr.Unmap())
}

func (t *Tunnel) forwardUDP(req *udp.ForwarderRequest) bool {
	id := req.ID()
	if id.LocalPort == 853 || t.ctx.Err() != nil {
		return false
	}
	dns := dnsDestination(id)
	// Reserve DNS capacity independently. A nil flows channel rejects UDP
	// on TCP-only profiles, allowing apps to fall back to TCP.
	slots := t.flows
	if dns {
		slots = t.queries
	}
	select {
	case slots <- struct{}{}:
	default:
		return false
	}
	var q waiter.Queue
	ep, err := req.CreateEndpoint(&q)
	if err != nil {
		<-slots
		return false
	}
	t.datagrams.Go(func() {
		defer func() { <-slots }()
		app := gonet.NewUDPConn(&q, ep)
		defer app.Close()
		if dns {
			defer context.AfterFunc(t.ctx, func() { app.Close() })()
			t.dns.serve(t.ctx, app, false)
			return
		}
		target := net.JoinHostPort(id.LocalAddress.String(), strconv.Itoa(int(id.LocalPort)))
		ctx, cancel := context.WithTimeout(t.ctx, 10*time.Second)
		remote, err := aggregate.DialUDP(ctx, t.udpEndpoint, target)
		cancel()
		if err != nil {
			return
		}
		relayUDP(t.ctx, app, remote, 2*time.Minute)
	})
	return true
}

// One association per app flow. Either direction can keep a call alive;
// close both sockets on inactivity, session loss or VPN shutdown.
func relayUDP(ctx context.Context, app, remote net.Conn, idle time.Duration) {
	closeBoth := sync.OnceFunc(func() { remote.Close(); app.Close() })
	defer context.AfterFunc(ctx, closeBoth)()
	timer := time.AfterFunc(idle, closeBoth)
	defer timer.Stop()
	copyPackets := func(dst, src net.Conn) {
		defer closeBoth()
		buf := make([]byte, 65535)
		for {
			n, err := src.Read(buf)
			if err != nil {
				return
			}
			if written, err := dst.Write(buf[:n]); err != nil || written != n {
				return
			}
			timer.Reset(idle)
		}
	}
	var wg sync.WaitGroup
	wg.Go(func() { copyPackets(remote, app) })
	copyPackets(app, remote)
	wg.Wait()
}
