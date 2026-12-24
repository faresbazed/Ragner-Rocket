//go:build linux

// Package tunnel forwards raw Android VpnService packets to the session pool.
package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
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

// Keep in sync with VpnService.Builder.setMtu.
const mtu = 1400

type Tunnel struct {
	ctx     context.Context
	stop    context.CancelFunc
	done    chan struct{}
	dial    aggregate.Dial
	dns     *resolver
	streams chan struct{}
	queries chan struct{}
}

// Start takes ownership of fd even on failure. The caller must exclude this
// app's UID from the VPN so its own transport sockets use the physical network.
func Start(fd, port int) (*Tunnel, error) {
	return start(fd, port, newResolver)
}

func start(fd, port int, resolverFor func(aggregate.Dial) *resolver) (*Tunnel, error) {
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
	dial := aggregate.SOCKS(aggregate.Direct, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), "", "")
	dns := resolverFor(dial)
	t := &Tunnel{ctx: ctx, stop: stop, done: make(chan struct{}), dial: dial, dns: dns, streams: make(chan struct{}, 512), queries: make(chan struct{}, 128)}
	link := channel.New(512, mtu, "")
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(s, 0, 256, t.forwardTCP).HandlePacket)
	// Reject unsupported UDP in the stack (e.g. QUIC can fall back to TCP).
	s.SetTransportProtocolHandler(udp.ProtocolNumber, func(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
		return id.LocalPort == 53 && t.forwardDNS(udp.NewForwarderRequest(s, id, pkt))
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
	var q waiter.Queue
	ep, err := req.CreateEndpoint(&q)
	req.Complete(err != nil)
	if err != nil {
		return
	}
	app := gonet.NewTCPConn(&q, ep)
	defer app.Close()
	if id.LocalPort == 53 {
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

// Preserve TCP half-closes, including the response after a client ends its
// upload. Bound the lifetime of a stream left half-open by an abandoned app.
func relay(dst, src net.Conn) {
	_, err := io.Copy(dst, src)
	if cw, ok := dst.(interface{ CloseWrite() error }); ok && err == nil && cw.CloseWrite() == nil {
		dst.SetReadDeadline(time.Now().Add(2 * time.Minute))
		return
	}
	dst.Close()
	src.Close()
}

func (t *Tunnel) forwardDNS(req *udp.ForwarderRequest) bool {
	select {
	case t.queries <- struct{}{}:
	default:
		return false
	}
	var q waiter.Queue
	ep, err := req.CreateEndpoint(&q)
	if err != nil {
		<-t.queries
		return false
	}
	go func() {
		defer func() { <-t.queries }()
		conn := gonet.NewUDPConn(&q, ep)
		defer conn.Close()
		t.dns.serve(t.ctx, conn, false)
	}()
	return true
}
