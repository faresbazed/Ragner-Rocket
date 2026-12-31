package aggregate

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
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
	conn, lane := dialLanes(context.Background(), []Lane{stalled, good}, "example.invalid:443")
	if conn == nil || lane != 1 || used != 1 || time.Since(start) > time.Second {
		t.Fatalf("hedged dial failed: conn=%v lane=%d used=%d elapsed=%v", conn, lane, used, time.Since(start))
	}
	time.Sleep(20 * time.Millisecond)
	if failed != 0 {
		t.Fatal("cancelling the hedged attempt was reported as a lane failure")
	}
}

// A dial can succeed just as cancellation arrives. Only the caller of the
// winning dial owns its connection; every late success must be closed.
func TestDialClosesLateSuccess(t *testing.T) {
	for _, mode := range []string{"hedged", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				late, peer := net.Pipe()
				defer late.Close()
				defer peer.Close()
				release := make(chan struct{})
				lanes := []Lane{{Dial: func(context.Context, string) (net.Conn, error) {
					<-release
					return late, nil
				}}}
				winner, other := net.Pipe()
				defer winner.Close()
				defer other.Close()
				if mode == "hedged" {
					lanes = append(lanes, Lane{Dial: func(context.Context, string) (net.Conn, error) { return winner, nil }})
				} else {
					time.AfterFunc(time.Second, cancel)
				}
				conn, idx := dialLanes(ctx, lanes, "example.invalid:443")
				close(release)
				synctest.Wait()
				peer.SetReadDeadline(time.Now().Add(time.Second))
				if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
					t.Fatalf("unused connection not closed: %v", err)
				}
				if mode == "canceled" {
					if conn != nil || idx != -1 {
						t.Fatal("canceled dial returned a connection")
					}
					return
				}
				if conn != winner || idx != 1 {
					t.Fatal("expected second lane to win")
				}
				if err := conn.SetDeadline(time.Time{}); err != nil {
					t.Fatalf("winning connection closed: %v", err)
				}
			})
		})
	}
}

func TestQueuedStreamUsesCurrentLanes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		generation, used := 1, 0
		s := &Server{HostLimit: 1, LiveLanes: func() []Lane {
			current := generation
			return []Lane{{Dial: func(context.Context, string) (net.Conn, error) {
				used = current
				return nil, errors.New("end of test")
			}}}
		}}
		release, err := s.gate().acquire(t.Context(), "example.invalid")
		if err != nil {
			t.Fatal(err)
		}
		client, server := net.Pipe()
		defer client.Close()
		go s.handle(t.Context(), server, nil, "")
		if err := Negotiate(client, "", ""); err != nil {
			t.Fatal(err)
		}
		go connect(client, "example.invalid:443")
		synctest.Wait() // the request is waiting for its host slot
		generation++
		release()
		synctest.Wait()
		if used != generation {
			t.Fatalf("queued dial used generation %d, want %d", used, generation)
		}
	})
}

func TestDialReportsFailedLane(t *testing.T) {
	var failed int
	broken := Lane{Dial: func(context.Context, string) (net.Conn, error) { return nil, errors.New("down") }, Failed: func() { failed++ }}
	if conn, lane := dialLanes(context.Background(), []Lane{broken}, "example.invalid:443"); conn != nil || lane != -1 {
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

// A lane carrying a bulk stream whose probe has ballooned to seconds must not
// be picked again while healthier siblings with the same stream count exist.
func TestRankPenalisesCongestedLane(t *testing.T) {
	lanes := []Lane{
		{Load: func() int { return 1 }, Rate: func() int64 { return 360 * 1024 }, Latency: func() int64 { return 5870 }},
		{Load: func() int { return 1 }, Rate: func() int64 { return 0 }, Latency: func() int64 { return 250 }},
		{Load: func() int { return 1 }, Rate: func() int64 { return 0 }, Latency: func() int64 { return 98 }},
		{Load: func() int { return 1 }, Rate: func() int64 { return 0 }, Latency: func() int64 { return -1 }},
		{Load: func() int { return 0 }, Rate: func() int64 { return 0 }, Latency: func() int64 { return 0 }},
	}
	identify := func(lane Lane) string {
		switch {
		case lane.Load() == 0:
			return "idle"
		case lane.Rate() > 0:
			return "congested"
		case lane.Latency() == 98:
			return "healthy"
		case lane.Latency() == 250:
			return "slow"
		case lane.Latency() < 0:
			return "stalled"
		}
		return "unknown"
	}
	got := make([]string, 0, len(lanes))
	for _, lane := range rank(lanes, 0) {
		got = append(got, identify(lane))
	}
	want := []string{"idle", "healthy", "slow", "congested", "stalled"}
	// The congested 5870 ms lane with 360 KB/s ranks behind the healthy and
	// slow lanes of the same load; the failed-probe lane ranks last.
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("rank order = %v, want %v", got, want)
		}
	}
}

// Lanes with a recent dial failure or stall move behind healthy lanes of the
// same stream count, and a busy lane with a lower RTT beats a slow idle one.
func TestRankStallAndRate(t *testing.T) {
	load := func(n int) func() int { return func() int { return n } }
	rtt := func(ms int64) func() int64 { return func() int64 { return ms } }
	lanes := []Lane{
		{Load: load(0), Latency: rtt(120), Stall: func() int64 { return 1 }},
		{Load: load(1), Latency: rtt(120)},
		{Load: load(1), Latency: rtt(120)},
	}
	first := rank(lanes, 0)
	if first[0].Load() == 0 {
		t.Fatal("a stalled lane with one dial failure was picked first")
	}
	if first[len(first)-1].Load() != 0 {
		t.Fatal("stalled lane should rank last against healthy siblings")
	}
	busy := []Lane{
		{Load: load(1), Rate: func() int64 { return 2 * 1024 * 1024 }, Latency: rtt(120)},
		{Load: load(1), Rate: func() int64 { return 0 }, Latency: rtt(180)},
	}
	if rank(busy, 0)[0].Rate() != 0 {
		t.Fatal("2 MB/s lane should rank behind an idle lane with similar RTT")
	}
	fresh := []Lane{{Load: load(1), Latency: rtt(0)}, {Load: load(1), Latency: rtt(5870)}}
	if rank(fresh, 0)[0].Latency() != 0 {
		t.Fatal("unmeasured lane should beat a 5.8 s lane")
	}
}

func TestRoundRobinKeepsBusySessionsInRotation(t *testing.T) {
	lanes := []Lane{{Load: func() int { return 10 }}, {Load: func() int { return 0 }}}
	var adaptive Server
	if adaptive.orderLanes(lanes, false)[0].Load() != 0 {
		t.Fatal("adaptive did not prefer idle lane")
	}
	s := Server{RoundRobin: true}
	for i, want := range []int{10, 0, 10, 0} {
		ordered := s.orderLanes(lanes, false)
		if ordered[0].Load() != want || ordered[1].Load() == want {
			t.Fatalf("wrong rotation or fallback at stream %d", i)
		}
	}
}
