package aggregate

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// UDPLane is a snapshot of one online engine generation. Only its local
// SOCKS endpoint is used; application destinations never go to a direct dialer.
type UDPLane struct {
	Endpoint         string
	Lifetime         context.Context
	Up, Down, Active *atomic.Int64
}

// RFC 1928 section 7. SOCKS fragmentation is optional and unsupported. Parse
// domains without resolving them locally. Each return length includes the port.
func datagramHeader(b []byte) int {
	if len(b) < 5 || b[0] != 0 || b[1] != 0 || b[2] != 0 {
		return 0
	}
	var n int
	switch b[3] {
	case 1:
		n = 10
	case 4:
		n = 22
	case 3:
		if b[4] == 0 {
			return 0
		}
		n = 7 + int(b[4])
	default:
		return 0
	}
	if len(b) < n {
		return 0
	}
	switch binary.BigEndian.Uint16(b[n-2 : n]) {
	case 0, 853:
		return 0
	}
	return n
}

func udpHeader(target netip.AddrPort) []byte {
	ip := target.Addr().Unmap()
	kind := byte(1)
	if ip.Is6() {
		kind = 4
	}
	b := append([]byte{0, 0, 0, kind}, ip.AsSlice()...)
	return binary.BigEndian.AppendUint16(b, target.Port())
}

// The control stream owns the UDP association. Closing it or losing the
// engine unblocks any outstanding datagram reads, even on an idle flow.
type association struct {
	*net.UDPConn
	control net.Conn
	once    sync.Once
}

func (a *association) Close() (err error) {
	a.once.Do(func() { err = a.UDPConn.Close(); a.control.Close() })
	return err
}

func openAssociation(ctx context.Context, endpoint string) (*association, error) {
	name, _, err := net.SplitHostPort(endpoint)
	if err != nil || !(net.ParseIP(name).IsLoopback() || strings.EqualFold(name, "localhost")) {
		return nil, invalid
	}
	c, err := Direct(ctx, endpoint)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			c.Close()
		}
	}()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	peer := c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
	if !peer.IsLoopback() {
		return nil, errors.New("expected local SOCKS5 endpoint")
	}
	if err = Negotiate(c, "", ""); err != nil {
		return nil, err
	}
	// No client port is reserved yet. Advertise an unspecified address and
	// port as allowed by RFC 1928, then use a distinct socket for this flow.
	request := udpHeader(netip.AddrPortFrom(netip.IPv4Unspecified(), 0))
	if peer.Is6() {
		request = udpHeader(netip.AddrPortFrom(netip.IPv6Unspecified(), 0))
	}
	request[0], request[1] = 5, 3
	if _, err = c.Write(request); err != nil {
		return nil, err
	}
	var h [4]byte
	if _, err = io.ReadFull(c, h[:]); err != nil {
		return nil, err
	}
	if h[0] != 5 || h[1] != 0 || h[2] != 0 {
		return nil, errors.New("SOCKS5 UDP association refused")
	}
	host, err := address(c, h[3])
	if err != nil {
		return nil, err
	}
	if _, err = io.ReadFull(c, h[:2]); err != nil {
		return nil, err
	}
	port := binary.BigEndian.Uint16(h[:2])
	ip, err := netip.ParseAddr(host)
	if err != nil || port == 0 {
		return nil, invalid
	}
	ip = ip.Unmap()
	if ip.IsUnspecified() {
		ip = peer
	}
	// Never let a proxy redirect this local hop to an external interface.
	if !ip.IsLoopback() {
		return nil, invalid
	}
	sock, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, port)))
	if err != nil {
		return nil, err
	}
	stop()
	if ctx.Err() != nil {
		sock.Close()
		return nil, ctx.Err()
	}
	ok = true
	a := &association{UDPConn: sock, control: c}
	go func() {
		var b [1]byte
		c.Read(b[:])
		a.Close()
	}()
	return a, nil
}

// DialUDP presents a connected datagram socket to a TUN flow. The returned
// connection uses its own TCP control stream; ctx bounds setup only.
func DialUDP(ctx context.Context, endpoint, target string) (net.Conn, error) {
	addr, err := netip.ParseAddrPort(target)
	if err != nil || addr.Port() == 0 || addr.Port() == 853 || addr.Addr().Zone() != "" {
		return nil, invalid
	}
	a, err := openAssociation(ctx, endpoint)
	if err != nil {
		return nil, err
	}
	return &packetConn{association: a, target: netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port()), header: udpHeader(addr)}, nil
}

type packetConn struct {
	*association
	target         netip.AddrPort
	header         []byte
	reader, writer sync.Mutex
	in, out        []byte
}

func (c *packetConn) RemoteAddr() net.Addr { return net.UDPAddrFromAddrPort(c.target) }

func (c *packetConn) Write(p []byte) (int, error) {
	if len(p) > 65507-len(c.header) {
		return 0, errors.New("SOCKS5 datagram too large")
	}
	c.writer.Lock()
	defer c.writer.Unlock()
	c.out = append(append(c.out[:0], c.header...), p...)
	n, err := c.UDPConn.Write(c.out)
	if err != nil {
		return 0, err
	}
	if n != len(c.out) {
		return 0, io.ErrShortWrite
	}
	return len(p), nil
}

func (c *packetConn) Read(p []byte) (int, error) {
	c.reader.Lock()
	defer c.reader.Unlock()
	if c.in == nil {
		c.in = make([]byte, 65535)
	}
	for {
		n, err := c.UDPConn.Read(c.in)
		if err != nil {
			return 0, err
		}
		b := c.in[:n]
		offset := datagramHeader(b)
		if offset == 0 || b[3] == 3 {
			continue
		}
		ip, _ := netip.AddrFromSlice(b[4 : offset-2])
		port := binary.BigEndian.Uint16(b[offset-2 : offset])
		if c.target != netip.AddrPortFrom(ip.Unmap(), port) {
			continue
		}
		return copy(p, b[offset:]), nil
	}
}

// Each UDP ASSOCIATE gets a loopback port and one selected session. A client
// may use different destinations within the same association. Never retry an
// individual packet or move a live flow between sessions.
func (s *Server) associate(parent context.Context, c net.Conn, source string) {
	peer := c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
	host, portText, err := net.SplitHostPort(source)
	if err != nil || !peer.IsLoopback() {
		reply(c, 2)
		return
	}
	requested, err := netip.ParseAddr(host)
	if err != nil || (!requested.IsUnspecified() && requested.Unmap() != peer) {
		reply(c, 2)
		return
	}
	port, _ := strconv.Atoi(portText)
	lanes := s.UDPLanes()
	if len(lanes) == 0 {
		reply(c, 5)
		return
	}
	start := int((s.next.Add(1) - 1) % uint64(len(lanes)))
	// Prefer the session carrying the fewest UDP associations, keeping the
	// rotating start index for ties, so calls spread like TCP streams do.
	ordered := make([]UDPLane, 0, len(lanes))
	used := make([]bool, len(lanes))
	for len(ordered) < len(lanes) {
		best, bestLoad := -1, int64(0)
		for i := range lanes {
			j := (start + i) % len(lanes)
			if used[j] {
				continue
			}
			load := int64(0)
			if lanes[j].Active != nil {
				load = lanes[j].Active.Load()
			}
			if best < 0 || load < bestLoad {
				best, bestLoad = j, load
			}
		}
		used[best] = true
		ordered = append(ordered, lanes[best])
	}
	setup, finish := context.WithTimeout(parent, 8*time.Second)
	defer finish()
	for _, lane := range ordered {
		if setup.Err() != nil {
			break
		}
		if lane.Lifetime.Err() != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(setup, 3*time.Second)
		stop := context.AfterFunc(lane.Lifetime, cancel)
		remote, err := openAssociation(ctx, lane.Endpoint)
		stop()
		cancel()
		if err != nil {
			continue
		}
		if lane.Lifetime.Err() != nil {
			remote.Close()
			continue
		}
		finish()
		defer remote.Close()
		local, err := net.ListenUDP("udp", &net.UDPAddr{IP: c.LocalAddr().(*net.TCPAddr).IP})
		if err != nil {
			break
		}
		defer local.Close()
		response := udpHeader(local.LocalAddr().(*net.UDPAddr).AddrPort())
		response[0] = 5
		if _, err := c.Write(response); err != nil {
			return
		}
		c.SetDeadline(time.Time{})
		lane.Active.Add(1)
		s.active.Add(1)
		defer lane.Active.Add(-1)
		defer s.active.Add(-1)
		retire := context.AfterFunc(lane.Lifetime, func() { c.Close() })
		defer retire()
		s.pumpUDP(c, local, peer, uint16(port), remote, lane)
		return
	}
	reply(c, 5)
}

func (s *Server) pumpUDP(c net.Conn, local *net.UDPConn, peer netip.Addr, port uint16, remote *association, lane UDPLane) {
	var workers sync.WaitGroup
	var client atomic.Pointer[netip.AddrPort]
	refresh := func() { local.SetReadDeadline(time.Now().Add(2 * time.Minute)) }
	refresh()
	workers.Go(func() {
		defer c.Close()
		var buf [65535]byte
		for {
			n, src, err := local.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				return
			}
			if src.Addr().Unmap() != peer || (port != 0 && src.Port() != port) {
				continue
			}
			offset := datagramHeader(buf[:n])
			if offset == 0 {
				continue
			}
			if client.Load() == nil {
				port = src.Port()
				first := src
				client.Store(&first)
			}
			if _, err = remote.Write(buf[:n]); err != nil {
				return
			}
			refresh()
			payload := int64(n - offset)
			lane.Up.Add(payload)
			s.up.Add(payload)
		}
	})
	workers.Go(func() {
		defer c.Close()
		var buf [65535]byte
		for {
			n, err := remote.Read(buf[:])
			if err != nil {
				return
			}
			dest := client.Load()
			offset := datagramHeader(buf[:n])
			if dest == nil || offset == 0 {
				continue
			}
			if _, err = local.WriteToUDPAddrPort(buf[:n], *dest); err != nil {
				return
			}
			refresh()
			payload := int64(n - offset)
			lane.Down.Add(payload)
			s.down.Add(payload)
		}
	})
	var end [1]byte
	c.Read(end[:])
	local.Close()
	remote.Close()
	workers.Wait()
}
