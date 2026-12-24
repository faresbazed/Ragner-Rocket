package aggregate

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestSOCKSFailoverAndCancel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	bad := func(context.Context, string) (net.Conn, error) { return nil, errors.New("mock handshake failed") }
	good := func(_ context.Context, dest string) (net.Conn, error) {
		if dest != "[::1]:80" {
			return nil, errors.New("wrong IPv6 target")
		}
		c, peer := net.Pipe()
		go func() { defer peer.Close(); io.WriteString(peer, "hi") }()
		return c, nil
	}
	s := Server{Lanes: []Dial{bad, good}}
	done := make(chan error, 1)
	go func() { done <- s.ServeContext(ctx, ln) }()
	c, e := SOCKS(Direct, ln.Addr().String(), "", "")(ctx, "[::1]:80")
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	b := make([]byte, 2)
	if _, e = io.ReadFull(c, b); e != nil || string(b) != "hi" {
		t.Fatalf("%q, %v", b, e)
	}
	stalled, e := Direct(ctx, ln.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer stalled.Close()
	cancel()
	select {
	case e = <-done:
		if !errors.Is(e, net.ErrClosed) {
			t.Error(e)
		}
	case <-time.After(time.Second):
		t.Fatal("shutdown blocked on greeting")
	}
}
