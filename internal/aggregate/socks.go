package aggregate

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"time"
)

type Server struct {
	Sessions []string
	next     atomic.Uint64
}

func (s *Server) Serve(ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.handle(c)
	}
}
func (s *Server) handle(client net.Conn) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(15 * time.Second))
	var h [2]byte
	if _, err := io.ReadFull(client, h[:]); err != nil || h[0] != 5 {
		return
	}
	methods := make([]byte, int(h[1]))
	if _, err := io.ReadFull(client, methods); err != nil {
		return
	}
	noAuth := false
	for _, method := range methods {
		if method == 0 {
			noAuth = true
		}
	}
	if !noAuth {
		_, _ = client.Write([]byte{5, 0xff})
		return
	}
	if _, err := client.Write([]byte{5, 0}); err != nil {
		return
	}
	var req [4]byte
	if _, err := io.ReadFull(client, req[:]); err != nil || req[0] != 5 || req[1] != 1 {
		return
	}
	host, err := readAddr(client, req[3])
	if err != nil {
		return
	}
	var portBytes [2]byte
	if _, err = io.ReadFull(client, portBytes[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBytes[:])
	if len(s.Sessions) == 0 {
		_, _ = client.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	var upstream net.Conn
	for range s.Sessions {
		i := int((s.next.Add(1) - 1) % uint64(len(s.Sessions)))
		upstream, err = net.DialTimeout("tcp", s.Sessions[i], 4*time.Second)
		if err == nil {
			break
		}
	}
	if err != nil || upstream == nil {
		_, _ = client.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()
	_ = upstream.SetDeadline(time.Now().Add(10 * time.Second))
	if err = upstreamHandshake(upstream, host, port); err != nil {
		_, _ = client.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	_, _ = client.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	_ = client.SetDeadline(time.Time{})
	_ = upstream.SetDeadline(time.Time{})
	bridge(client, upstream)
}
func upstreamHandshake(c net.Conn, host string, port uint16) error {
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	var r [2]byte
	if _, err := io.ReadFull(c, r[:]); err != nil {
		return err
	}
	if r[1] != 0 {
		return errors.New("upstream SOCKS authentication required")
	}
	var b []byte
	ip := net.ParseIP(host)
	if ip4 := ip.To4(); ip4 != nil {
		b = append([]byte{5, 1, 0, 1}, ip4...)
	} else if ip6 := ip.To16(); ip6 != nil {
		b = append([]byte{5, 1, 0, 4}, ip6...)
	} else {
		if len(host) > 255 {
			return errors.New("hostname too long")
		}
		b = append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	}
	b = append(b, byte(port>>8), byte(port))
	if _, err := c.Write(b); err != nil {
		return err
	}
	var rep [4]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil {
		return err
	}
	if rep[1] != 0 {
		return errors.New("upstream connect failed")
	}
	if err := discardAddr(c, rep[3]); err != nil {
		return err
	}
	var p [2]byte
	_, err := io.ReadFull(c, p[:])
	return err
}
func readAddr(r io.Reader, t byte) (string, error) {
	switch t {
	case 1:
		b := make([]byte, 4)
		_, e := io.ReadFull(r, b)
		return net.IP(b).String(), e
	case 4:
		b := make([]byte, 16)
		_, e := io.ReadFull(r, b)
		return net.IP(b).String(), e
	case 3:
		var n [1]byte
		if _, e := io.ReadFull(r, n[:]); e != nil {
			return "", e
		}
		b := make([]byte, int(n[0]))
		_, e := io.ReadFull(r, b)
		return string(b), e
	default:
		return "", errors.New("unsupported address type")
	}
}
func discardAddr(r io.Reader, t byte) error {
	switch t {
	case 1:
		return discard(r, 4)
	case 4:
		return discard(r, 16)
	case 3:
		var n [1]byte
		if _, e := io.ReadFull(r, n[:]); e != nil {
			return e
		}
		return discard(r, int(n[0]))
	default:
		return errors.New("unsupported address type")
	}
}
func discard(r io.Reader, n int) error { _, e := io.CopyN(io.Discard, r, int64(n)); return e }
func bridge(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(b, a)
		if x, ok := b.(*net.TCPConn); ok {
			_ = x.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(a, b)
		if x, ok := a.(*net.TCPConn); ok {
			_ = x.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
}
