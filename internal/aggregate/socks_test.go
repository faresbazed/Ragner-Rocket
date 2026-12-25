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

// A session that stops answering must not hold a stream for the whole dial
// timeout: after hedgeDelay the next session is tried in parallel.
func TestHedgedDialSkipsStalledLane(t *testing.T) {
	old := hedgeDelay
	t.Cleanup(func() { hedgeDelay = old })
	hedgeDelay = 40 * time.Millisecond
	var failed int
	stalled := Lane{Dial: func(ctx context.Context, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}, Failed: func() { failed++ }}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	var used int
	good := Lane{Dial: func(context.Context, string) (net.Conn, error) {
		used++
		return a, nil
	}}
	start := time.Now()
	conn := dialLanes(context.Background(), []Lane{stalled, good}, "example.invalid:443")
	if conn == nil || used != 1 || time.Since(start) > time.Second {
		t.Fatalf("hedged dial failed: conn=%v used=%d elapsed=%v", conn, used, time.Since(start))
	}
	time.Sleep(20 * time.Millisecond)
	if failed != 0 {
		t.Fatal("cancelling the hedged attempt was reported as a lane failure")
	}
}

func TestDialReportsFailedLane(t *testing.T) {
	var failed int
	broken := Lane{Dial: func(context.Context, string) (net.Conn, error) { return nil, errors.New("down") }, Failed: func() { failed++ }}
	if conn := dialLanes(context.Background(), []Lane{broken}, "example.invalid:443"); conn != nil {
		t.Fatal("unexpected connection")
	}
	if failed != 1 {
		t.Fatalf("failed lane reported %d times", failed)
	}
}

// New streams prefer the least busy session, with the rotating start index
// breaking ties.
func TestRankLeastLoaded(t *testing.T) {
	loads := []int{2, 0, 2, 1}
	lanes := make([]Lane, len(loads))
	for i, n := range loads {
		n := n
		lanes[i] = Lane{Load: func() int { return n }}
	}
	got := []int{}
	for _, lane := range rank(lanes, 0) {
		got = append(got, lane.Load())
	}
	if want := []int{0, 1, 2, 2}; len(got) != len(want) || got[0] != 0 || got[1] != 1 || got[2] != 2 || got[3] != 2 {
		t.Fatalf("rank order loads = %v, want %v", got, want)
	}
	// Rotating start changes tie order only.
	got = got[:0]
	for _, lane := range rank(lanes, 2) {
		got = append(got, lane.Load())
	}
	if got[0] != 0 || got[1] != 1 || got[2] != 2 || got[3] != 2 {
		t.Fatalf("rank order with rotation = %v", got)
	}
}
