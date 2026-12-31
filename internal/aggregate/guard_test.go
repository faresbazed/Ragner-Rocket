package aggregate

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// echoLane returns a dialer that connects to a net.Pipe whose far side echoes
// every byte back, the way a healthy tunnel lane does.
func echoLane(count *atomic.Int32) Dial {
	return func(context.Context, string) (net.Conn, error) {
		if count != nil {
			count.Add(1)
		}
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			io.Copy(b, b)
		}()
		return a, nil
	}
}

func startServer(t *testing.T, s *Server) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); s.ServeContext(ctx, ln) }()
	stop := func() {
		cancel()
		<-done
	}
	t.Cleanup(stop)
	return ln.Addr().String(), stop
}

// The per-host gate caps concurrent streams to one destination at 8 by
// default, serves waiters in FIFO order, and lets loopback and DNS lookups
// straight through.
func TestPerHostGate(t *testing.T) {
	var calls atomic.Int32
	s := &Server{Lanes: []Dial{echoLane(&calls)}, HostLimit: 2}
	addr, _ := startServer(t, s)
	open := func(target string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return SOCKS(Direct, addr, "", "")(ctx, target)
	}
	c1, err := open("example.invalid:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	c2, err := open("example.invalid:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	// The third stream to the same host waits for a slot.
	waiting := make(chan net.Conn, 1)
	go func() {
		c, err := open("example.invalid:443")
		if err != nil {
			waiting <- nil
			return
		}
		waiting <- c
	}()
	select {
	case c := <-waiting:
		if c != nil {
			c.Close()
		}
		t.Fatal("third stream to one host was not gated")
	case <-time.After(150 * time.Millisecond):
	}
	// A DNS lookup and a loopback destination bypass the full host gate.
	dnsConn, err := open("1.1.1.1:443")
	if err != nil {
		t.Fatalf("DNS lookup was held behind the per-host gate: %v", err)
	}
	dnsConn.Close()
	// Closing one holder hands the slot to the waiter.
	c1.Close()
	select {
	case c := <-waiting:
		if c == nil {
			t.Fatal("waiter failed after a slot was released")
		}
		c.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("waiter did not receive the released slot")
	}
}

// The gate is FIFO: two waiters are served in arrival order.
func TestPerHostGateFIFO(t *testing.T) {
	s := &Server{Lanes: []Dial{echoLane(nil)}, HostLimit: 1}
	addr, _ := startServer(t, s)
	open := func() net.Conn {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		c, err := SOCKS(Direct, addr, "", "")(ctx, "example.invalid:443")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	holder := open()
	defer holder.Close()
	order := make(chan int, 2)
	for i := range 2 {
		i := i
		go func() {
			c := open()
			order <- i
			c.Close()
		}()
		// Let each goroutine reach the gate before the next arrives.
		time.Sleep(60 * time.Millisecond)
	}
	holder.Close()
	if first, second := <-order, <-order; first != 0 || second != 1 {
		t.Fatalf("waiters served out of order: %d, %d", first, second)
	}
}

// A stream whose lane never answers is dropped after the pre-first-byte
// watchdog and retried on the next lane with the client's bytes replayed.
func TestPreFirstByteWatchdogReplays(t *testing.T) {
	oldWatchdog := preFirstByte
	preFirstByte = 40 * time.Millisecond
	t.Cleanup(func() { preFirstByte = oldWatchdog })

	var stalledDials, goodDials atomic.Int32
	stalled := func(context.Context, string) (net.Conn, error) {
		stalledDials.Add(1)
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			io.Copy(io.Discard, b) // read the request and never answer
		}()
		return a, nil
	}
	good := func(context.Context, string) (net.Conn, error) {
		goodDials.Add(1)
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			io.Copy(b, b) // echo
		}()
		return a, nil
	}
	s := &Server{Lanes: []Dial{stalled, good}, HostLimit: -1}
	addr, _ := startServer(t, s)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := SOCKS(Direct, addr, "", "")(ctx, "example.invalid:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// The SOCKS handshake may already have used the stalled lane, which is
	// fine: the request bytes are what has to be replayed.
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte("hello-watchdog")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("hello-watchdog"))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "hello-watchdog" {
		t.Fatalf("replayed request got %q (%v)", got, err)
	}
	if stalledDials.Load() != 1 || goodDials.Load() != 1 {
		t.Fatalf("dials: stalled=%d good=%d, want 1 and 1", stalledDials.Load(), goodDials.Load())
	}
}

// A server may wait for the entire upload before sending a response. The
// first-byte watchdog must account for progress, even past the replay cap.
func TestWatchdogAllowsProgressiveUpload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, app := net.Pipe()
		upstream, server := net.Pipe()
		defer app.Close()
		defer server.Close()
		var s Server
		done := make(chan attemptResult, 1)
		go func() {
			result, _, _ := s.proxyAttempt(t.Context(), client, upstream, Lane{}, nil)
			done <- result
		}()
		chunk := make([]byte, 32*1024)
		for i := 0; i <= maxReplayBytes/len(chunk); i++ {
			if _, err := app.Write(chunk); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(server, chunk); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			time.Sleep(preFirstByte * 3 / 4)
			select {
			case result := <-done:
				t.Fatalf("watchdog stopped an active upload after %d chunks: %d", i+1, result)
			default:
			}
		}
		time.Sleep(2 * preFirstByte)
		if _, err := server.Write([]byte("ok")); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(app, chunk[:2]); err != nil || string(chunk[:2]) != "ok" {
			t.Fatalf("upload response: %q (%v)", chunk[:2], err)
		}
		app.Close()
		if result := <-done; result != attemptStreamed {
			t.Fatalf("upload failed: %d", result)
		}
	})
}

func TestWatchdogBoundsBlockedReplay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, app := net.Pipe()
		upstream, server := net.Pipe()
		defer app.Close()
		defer server.Close()
		time.AfterFunc(time.Minute, func() { server.Close() })
		var s Server
		result, data, replayable := s.proxyAttempt(t.Context(), client, upstream, Lane{}, []byte("request"))
		if result != attemptStalled || !replayable || string(data) != "request" {
			t.Fatalf("blocked replay: result=%d, data=%q, replayable=%t", result, data, replayable)
		}
	})
}

// Once any response byte reached the client the stream is never replayed,
// even if the lane goes quiet right after.
func TestNoReplayAfterFirstByte(t *testing.T) {
	oldWatchdog := preFirstByte
	preFirstByte = 40 * time.Millisecond
	t.Cleanup(func() { preFirstByte = oldWatchdog })

	var secondDials atomic.Int32
	first := func(context.Context, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			buf := make([]byte, 5)
			if _, err := io.ReadFull(b, buf); err != nil {
				return
			}
			b.Write([]byte("pong!"))
			io.Copy(io.Discard, b) // then stay silent
		}()
		return a, nil
	}
	second := func(context.Context, string) (net.Conn, error) {
		secondDials.Add(1)
		return echoLane(nil)(context.Background(), "example.invalid:443")
	}
	s := &Server{Lanes: []Dial{first, second}, HostLimit: -1}
	addr, _ := startServer(t, s)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := SOCKS(Direct, addr, "", "")(ctx, "example.invalid:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	io.WriteString(c, "hello")
	got := make([]byte, 5)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "pong!" {
		t.Fatalf("first response %q (%v)", got, err)
	}
	// Well past the watchdog: the stream must stay on its lane, with no
	// replay onto the sibling.
	time.Sleep(4 * preFirstByte)
	if secondDials.Load() != 0 {
		t.Fatalf("stream replayed after a response byte was delivered (%d dials)", secondDials.Load())
	}
	c.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	var one [1]byte
	_, err = c.Read(one[:])
	if err == nil {
		t.Fatal("unexpected extra bytes")
	}
}

// errConn fails every Read with err, like a reset tunnel stream.
type errConn struct {
	net.Conn
	err error
}

func (c errConn) Read([]byte) (int, error) { return 0, c.err }

// An upstream that errors before its first byte is retried with the request
// replayed, like a stalled one.
func TestPreFirstByteUpstreamExitReplays(t *testing.T) {
	var secondDials atomic.Int32
	dying := func(context.Context, string) (net.Conn, error) {
		a, b := net.Pipe()
		b.Close()
		return errConn{Conn: a, err: errors.New("connection reset by peer")}, nil
	}
	s := &Server{Lanes: []Dial{dying, echoLane(&secondDials)}, HostLimit: -1}
	addr, _ := startServer(t, s)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := SOCKS(Direct, addr, "", "")(ctx, "example.invalid:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte("hello-again")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("hello-again"))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "hello-again" {
		t.Fatalf("replayed request got %q (%v)", got, err)
	}
	if secondDials.Load() != 1 {
		t.Fatalf("second lane dials = %d, want 1", secondDials.Load())
	}
}

// The dial hedge scales with the first lane's measured round trip, bounded to
// 0.6-3 s, and keeps the fixed default when the latency is unknown.
func TestAdaptiveHedge(t *testing.T) {
	old := hedgeDelay
	hedgeDelay = 0
	t.Cleanup(func() { hedgeDelay = old })
	rtt := func(ms int64) func() int64 { return func() int64 { return ms } }
	for _, tc := range []struct {
		ms   int64
		want time.Duration
	}{
		{0, hedgeDefault}, // unknown
		{100, hedgeMin},   // 2x100ms is below the floor
		{450, 900 * time.Millisecond},
		{2000, hedgeMax},   // 2x2s is above the ceiling
		{-1, hedgeDefault}, // failed probe
	} {
		if got := hedgeFor(Lane{Latency: rtt(tc.ms)}); got != tc.want {
			t.Errorf("hedgeFor(%d ms) = %v, want %v", tc.ms, got, tc.want)
		}
	}
	long := make(chan time.Duration, 1)
	go func() {
		stalled := Lane{Dial: func(ctx context.Context, _ string) (net.Conn, error) { <-ctx.Done(); return nil, ctx.Err() }}
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		start := time.Now()
		conn, lane := dialLanes(context.Background(), []Lane{stalled, {Dial: func(context.Context, string) (net.Conn, error) { return a, nil }}}, "example.invalid:443")
		if conn == nil || lane != 1 {
			long <- -1
			return
		}
		long <- time.Since(start)
	}()
	if elapsed := <-long; elapsed < hedgeDefault-50*time.Millisecond || elapsed > hedgeDefault+2*time.Second {
		t.Fatalf("dialLanes hedge with unknown RTT took %v, want around %v", elapsed, hedgeDefault)
	}
}

// A lane serving DNS lookups is penalised for new bulk streams but not for
// the lookups themselves.
func TestPriorityLaneRanking(t *testing.T) {
	dns := Lane{Load: func() int { return 0 }, Priority: func() int { return 1 }}
	bulk := Lane{Load: func() int { return 1 }}
	if got := rank([]Lane{dns, bulk}, 0); got[0].Load() != 1 {
		t.Fatal("bulk stream should avoid the lane carrying DNS lookups")
	}
	if got := rankFor([]Lane{dns, bulk}, 0, true); got[0].Load() != 0 {
		t.Fatal("a DNS lookup should not be pushed off its own lane")
	}
	if !isDNSFlow("1.1.1.1:443") || !isDNSFlow("8.8.8.8:53") || isDNSFlow("example.com:443") || isDNSFlow("1.1.1.1:80") {
		t.Fatal("isDNSFlow misclassified a destination")
	}
	if !bypassHost("127.0.0.1", "8080") || !bypassHost("::1", "80") || !bypassHost("localhost", "53") || bypassHost("example.com", "443") {
		t.Fatal("bypassHost misclassified a destination")
	}
}

// The watchdog scales above 400 ms of baseline RTT so a slow DNS tunnel is
// not mistaken for a stall, and is capped.
func TestWatchdogScaling(t *testing.T) {
	rtt := func(ms int64) func() int64 { return func() int64 { return ms } }
	for _, tc := range []struct {
		ms   int64
		want time.Duration
	}{
		{0, 800 * time.Millisecond},
		{300, 800 * time.Millisecond},
		{400, 800 * time.Millisecond},
		{450, 900 * time.Millisecond},
		{1200, 2400 * time.Millisecond},
		{-1, 800 * time.Millisecond},
		{5000, maxPreFirstByte},
	} {
		if got := watchdogDelay(Lane{Latency: rtt(tc.ms)}); got != tc.want {
			t.Errorf("watchdogDelay(%d ms) = %v, want %v", tc.ms, got, tc.want)
		}
	}
}

// Streams failing before any byte may be retried at most stallAttempts times.
func TestStallAttemptsBound(t *testing.T) {
	oldWatchdog := preFirstByte
	oldAttempts := stallAttempts
	preFirstByte = 25 * time.Millisecond
	stallAttempts = 2
	t.Cleanup(func() { preFirstByte = oldWatchdog; stallAttempts = oldAttempts })
	var dials atomic.Int32
	stalled := func(context.Context, string) (net.Conn, error) {
		dials.Add(1)
		a, b := net.Pipe()
		go func() { defer b.Close(); io.Copy(io.Discard, b) }()
		return a, nil
	}
	s := &Server{Lanes: []Dial{stalled, stalled, stalled}, HostLimit: -1}
	addr, _ := startServer(t, s)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, err := SOCKS(Direct, addr, "", "")(ctx, "example.invalid:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	c.Write([]byte("ping"))
	buf := make([]byte, 1)
	if _, err := c.Read(buf); err == nil {
		t.Fatal("unexpected response from stalled lanes")
	}
	if n := dials.Load(); n != 2 {
		t.Fatalf("stalled lanes dialed %d times, want %d", n, int32(stallAttempts))
	}
}
