package bond

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---- test lane plumbing ----

// pipeLane is an in-memory lane connection: the test controls exactly
// which frames reach the session reader.
type pipeLane struct {
	mu     sync.Mutex
	closed bool
	death  chan struct{}
	// written collects the session's writes.
	written chan []byte
	// fed is delivered to the session on Read.
	fed    chan []byte
	fedBuf bytes.Buffer
	fedMu  sync.Mutex
}

func newPipeLane() *pipeLane {
	return &pipeLane{death: make(chan struct{}), written: make(chan []byte, 256), fed: make(chan []byte, 256)}
}

func (p *pipeLane) Write(b []byte) (int, error) {
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	select {
	case p.written <- append([]byte(nil), b...):
		return len(b), nil
	case <-p.death:
		return 0, net.ErrClosed
	}
}

func (p *pipeLane) Read(b []byte) (int, error) {
	for {
		p.fedMu.Lock()
		n, _ := p.fedBuf.Read(b)
		p.fedMu.Unlock()
		if n > 0 {
			return n, nil
		}
		select {
		case chunk := <-p.fed:
			p.fedMu.Lock()
			p.fedBuf.Write(chunk)
			p.fedMu.Unlock()
		case <-p.death:
			return 0, net.ErrClosed
		}
	}
}

func (p *pipeLane) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	close(p.death)
	return nil
}

// feed pushes bytes towards the session's reader.
func (p *pipeLane) feed(b []byte) {
	select {
	case p.fed <- append([]byte(nil), b...):
	case <-p.death:
	}
}

// take blocks for one write from the session.
func (p *pipeLane) take(t *testing.T) []byte {
	t.Helper()
	select {
	case b := <-p.written:
		return b
	case <-time.After(2 * time.Second):
		t.Fatal("no frame written to the lane")
		return nil
	}
}

// tryTake returns the next write or nil after the timeout.
func (p *pipeLane) tryTake(d time.Duration) []byte {
	select {
	case b := <-p.written:
		return b
	case <-time.After(d):
		return nil
	}
}

func (p *pipeLane) dead() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closed
}

func (p *pipeLane) LocalAddr() net.Addr              { return bondAddr{} }
func (p *pipeLane) RemoteAddr() net.Addr             { return bondAddr{} }
func (p *pipeLane) SetDeadline(time.Time) error      { return nil }
func (p *pipeLane) SetReadDeadline(time.Time) error  { return nil }
func (p *pipeLane) SetWriteDeadline(time.Time) error { return nil }

// newTestSession returns a session with n pipe lanes and its Conn.
func newTestSession(t *testing.T, n int, cfg Config, sink StatSink) (*Conn, []*pipeLane) {
	t.Helper()
	s := newSession(cfg, sink)
	for i := 0; i < n; i++ {
		s.addLane(newPipeLane(), i, fmt.Sprintf("resolver-%d", i))
	}
	s.start()
	return newConn(s), lanePipes(s)
}

func lanePipes(s *session) []*pipeLane {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*pipeLane, 0, len(s.lanes))
	for _, l := range s.lanes {
		out = append(out, l.conn.(*pipeLane))
	}
	return out
}

// valveConn wraps a lane end so a test can freeze it (reads stop) or
// drop it mid-stream.
type valveConn struct {
	net.Conn
	frozen atomic.Bool
	done   chan struct{}
	once   sync.Once
}

func (v *valveConn) Read(b []byte) (int, error) {
	for v.frozen.Load() {
		select {
		case <-v.done:
			return 0, net.ErrClosed
		case <-time.After(10 * time.Millisecond):
		}
	}
	return v.Conn.Read(b)
}

func (v *valveConn) Close() error {
	v.once.Do(func() { close(v.done) })
	return v.Conn.Close()
}

// linkedPair runs a client session and a server session directly over
// net.Pipe lanes: client lane i is wired to server lane i.
type linkedPair struct {
	client *Conn
	server *Conn
	up     net.Conn      // the echo upstream the server relays into
	pipes  [][2]net.Conn // [client end, server end]
	valves []*valveConn  // wraps the server ends for fault injection
}

// newLinkedPair builds a client/server session pair over n net.Pipe
// lanes. The server end relays into a loopback echo upstream exactly
// like the daemon does.
func newLinkedPair(t *testing.T, n int, cfg Config, sink StatSink) *linkedPair {
	t.Helper()
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echoLn.Close() })
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	up, err := net.Dial("tcp", echoLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	srv := newSession(cfg, nil)
	cli := newSession(cfg, sink)
	p := &linkedPair{client: newConn(cli), server: newConn(srv), up: up}
	for i := 0; i < n; i++ {
		a, b := net.Pipe()
		valve := &valveConn{Conn: b, done: make(chan struct{})}
		p.pipes = append(p.pipes, [2]net.Conn{a, valve})
		p.valves = append(p.valves, valve)
		cli.addLane(a, i, fmt.Sprintf("resolver-%d", i))
		srv.addLane(valve, i, fmt.Sprintf("resolver-%d", i))
	}
	cli.start()
	srv.start()
	go relayLikeServer(p.server, up)
	t.Cleanup(func() {
		p.close()
		up.Close()
	})
	return p
}

// relayLikeServer mirrors the daemon's session relay: client stream to
// the upstream, response back, with half-close propagation.
func relayLikeServer(server *Conn, up net.Conn) {
	go func() {
		io.Copy(server, up)
		// The upstream ended: half-close the session back to the client.
		server.CloseWrite()
	}()
	buf := make([]byte, 32<<10)
	for {
		n, err := server.Read(buf)
		if n > 0 {
			if _, werr := up.Write(buf[:n]); werr != nil {
				up.Close()
				server.Close()
				return
			}
		}
		if err != nil {
			if err == io.EOF {
				if cw, ok := up.(interface{ CloseWrite() error }); ok {
					cw.CloseWrite()
				} else {
					up.Close()
				}
				return
			}
			up.Close()
			return
		}
	}
}

func (p *linkedPair) close() {
	p.client.wait()
	p.server.wait()
}

// ---- wire format ----

func TestFrameRoundTrip(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() {
		payload := make([]byte, 1000)
		rand.Read(payload)
		var buf []byte
		buf = encodeData(buf, 42, payload)
		buf = encodeAck(buf, 41, []hole{{start: 52, count: 100}, {start: 900, count: 42}})
		buf = encodeClose(buf, 1<<40)
		buf = encodePingPong(buf, framePing, 9876543210)
		buf = encodePingPong(buf, framePong, 1)
		a.Write(buf)
	}()
	read := func() frame {
		t.Helper()
		f, err := readFrame(b)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	if f := read(); f.kind != frameData || f.seq != 42 || len(f.payload) != 1000 {
		t.Fatalf("data frame = %+v", f)
	}
	if f := read(); f.kind != frameAck || f.seq != 41 || len(f.holes) != 2 || f.holes[0].start != 52 || f.holes[0].count != 100 || f.holes[1].start != 900 || f.holes[1].count != 42 {
		t.Fatalf("ack frame = %+v", f)
	}
	if f := read(); f.kind != frameClose || f.seq != 1<<40 {
		t.Fatalf("close frame = %+v", f)
	}
	if f := read(); f.kind != framePing || f.seq != 9876543210 {
		t.Fatalf("ping frame = %+v", f)
	}
	if f := read(); f.kind != framePong || f.seq != 1 {
		t.Fatalf("pong frame = %+v", f)
	}
}

func TestFrameRejectsUnknownType(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go a.Write([]byte{0x7f, 0, 0, 0, 0, 0, 0, 0, 0})
	if _, err := readFrame(b); err == nil {
		t.Fatal("unknown frame type accepted")
	}
}

func TestHelloExchange(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	var sid [16]byte
	rand.Read(sid[:])
	go func() {
		a.Write(helloClient(nil, sid))
	}()
	got, err := readClientHello(b)
	if err != nil || got != sid {
		t.Fatalf("hello = %v err=%v", got, err)
	}
	if l := len(helloClient(nil, sid)); l != clientHelloLen {
		t.Fatalf("hello length = %d", l)
	}
	go writeServerHello(a)
	if err := readServerHello(b); err != nil {
		t.Fatalf("accept = %v", err)
	}
	// A non-bond reply (a Dropbear banner) must read as ErrNotBonded.
	go func() { io.WriteString(a, "SSH-2.0-dropbear\r\n") }()
	if err := readServerHello(b); !errors.Is(err, ErrNotBonded) {
		t.Fatalf("banner reply = %v, want ErrNotBonded", err)
	}
}

// ---- reassembly ----

// TestReorderAcrossLanes delivers frames out of order and proves the
// reader only hands back contiguous bytes.
func TestReorderAcrossLanes(t *testing.T) {
	c, lanes := newTestSession(t, 2, Config{FrameSize: 100, MaxInflight: 1 << 20}, nil)
	defer c.wait()
	s := c.sess
	lanes[0].feed(encodeData(nil, 0, bytes.Repeat([]byte{1}, 100)))
	lanes[1].feed(encodeData(nil, 200, bytes.Repeat([]byte{3}, 100)))
	waitFor(t, time.Second, func() bool {
		s.recv.mu.Lock()
		defer s.recv.mu.Unlock()
		return s.recv.next == 100 && s.recv.held == 100
	})
	buf := make([]byte, 400)
	if n, err := s.readReady(buf); n != 100 || err != nil {
		t.Fatalf("read = %d %v", n, err)
	}
	lanes[0].feed(encodeData(nil, 100, bytes.Repeat([]byte{2}, 100)))
	waitFor(t, time.Second, func() bool {
		s.recv.mu.Lock()
		defer s.recv.mu.Unlock()
		return s.recv.next == 300
	})
	if n, err := s.readReady(buf); n != 200 || err != nil {
		t.Fatalf("read after gap = %d %v", n, err)
	}
}

// TestDuplicateFramesIgnored proves retransmission duplicates do not
// corrupt the stream.
func TestDuplicateFramesIgnored(t *testing.T) {
	c, lanes := newTestSession(t, 2, Config{FrameSize: 100, MaxInflight: 1 << 20}, nil)
	defer c.wait()
	s := c.sess
	lanes[0].feed(encodeData(nil, 0, []byte("hello")))
	lanes[1].feed(encodeData(nil, 0, []byte("hello"))) // duplicate on another lane
	lanes[0].feed(encodeData(nil, 5, []byte("world")))
	waitFor(t, time.Second, func() bool {
		s.recv.mu.Lock()
		defer s.recv.mu.Unlock()
		return s.recv.next == 10
	})
	var buf [64]byte
	if n, err := s.readReady(buf[:]); n != 10 || err != nil {
		t.Fatalf("read = %d %v", n, err)
	}
	if string(buf[:10]) != "helloworld" {
		t.Fatalf("stream = %q", buf[:10])
	}
}

// TestReorderCapDropsFarAheadFrame proves a frame beyond the reorder
// bound is dropped, not buffered, and the ack state stays sane.
func TestReorderCapDropsFarAheadFrame(t *testing.T) {
	c, lanes := newTestSession(t, 1, Config{FrameSize: 100, MaxInflight: 1 << 20, MaxReorder: 4096}, nil)
	defer c.wait()
	s := c.sess
	lanes[0].feed(encodeData(nil, 8192, bytes.Repeat([]byte{9}, 100)))
	lanes[0].feed(encodeData(nil, 0, []byte("hello")))
	waitFor(t, time.Second, func() bool {
		s.recv.mu.Lock()
		defer s.recv.mu.Unlock()
		return s.recv.next == 5
	})
	var buf [64]byte
	if n, err := s.readReady(buf[:]); n != 5 || err != nil {
		t.Fatalf("read = %d %v", n, err)
	}
	if string(buf[:5]) != "hello" {
		t.Fatalf("stream = %q", buf[:5])
	}
}

// ---- end-to-end over net.Pipe ----

// TestEchoLargeStream pushes a megabyte through a two-lane bonded pair
// and reads the echo back.
func TestEchoLargeStream(t *testing.T) {
	p := newLinkedPair(t, 2, Config{FrameSize: 4096, MaxInflight: 1 << 20, PingEvery: 20 * time.Millisecond}, nil)
	payload := make([]byte, 1<<20)
	rand.Read(payload)
	go func() {
		if n, err := p.client.Write(payload); n != len(payload) || err != nil {
			t.Errorf("write: %d %v", n, err)
		}
	}()
	got := make([]byte, 0, len(payload))
	buf := make([]byte, 32<<10)
	for len(got) < len(payload) {
		p.client.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, err := p.client.Read(buf)
		if n > 0 {
			got = append(got, buf[:n]...)
		}
		if err != nil {
			t.Fatalf("read failed at %d/%d: %v", len(got), len(payload), err)
		}
	}
	if sha256.Sum256(got) != sha256.Sum256(payload) {
		t.Fatal("echoed stream does not match")
	}
}

// TestLaneDeathRetransmits destroys one lane mid-stream and proves the
// stream still completes through the other lane. The payload exceeds
// the inflight window so there is always data in flight to lose.
func TestLaneDeathRetransmits(t *testing.T) {
	p := newLinkedPair(t, 2, Config{FrameSize: 4096, MaxInflight: 1 << 20, PingEvery: 20 * time.Millisecond}, nil)
	payload := make([]byte, 3<<20)
	rand.Read(payload)
	go func() {
		if _, err := p.client.Write(payload); err != nil {
			t.Errorf("write: %v", err)
		}
	}()
	// Once data is flowing, destroy lane 0 on both ends.
	waitFor(t, 2*time.Second, func() bool {
		p.client.sess.send.mu.Lock()
		defer p.client.sess.send.mu.Unlock()
		return p.client.sess.send.unacked > 0
	})
	p.pipes[0][0].Close()
	p.pipes[0][1].Close()
	got := make([]byte, 0, len(payload))
	buf := make([]byte, 32<<10)
	for len(got) < len(payload) {
		p.client.SetReadDeadline(time.Now().Add(10 * time.Second))
		n, err := p.client.Read(buf)
		if n > 0 {
			got = append(got, buf[:n]...)
		}
		if err != nil {
			t.Fatalf("read failed at %d/%d: %v", len(got), len(payload), err)
		}
	}
	if sha256.Sum256(got) != sha256.Sum256(payload) {
		t.Fatal("retransmitted stream does not match")
	}
}

// TestStalledLaneFailsOver freezes one lane (the far end stops reading
// it, like a resolver that started rate-limiting) before any traffic
// and proves the data still completes on the other lane.
func TestStalledLaneFailsOver(t *testing.T) {
	cfg := Config{
		FrameSize:   4096,
		MaxInflight: 1 << 20,
		PingEvery:   20 * time.Millisecond,
		StallFloor:  150 * time.Millisecond,
		StallCeil:   300 * time.Millisecond,
	}
	p := newLinkedPair(t, 2, cfg, nil)
	p.valves[1].frozen.Store(true)
	payload := make([]byte, 128<<10)
	rand.Read(payload)
	go func() {
		if _, err := p.client.Write(payload); err != nil {
			t.Errorf("write: %v", err)
		}
	}()
	got := make([]byte, 0, len(payload))
	buf := make([]byte, 32<<10)
	for len(got) < len(payload) {
		p.client.SetReadDeadline(time.Now().Add(10 * time.Second))
		n, err := p.client.Read(buf)
		if n > 0 {
			got = append(got, buf[:n]...)
		}
		if err != nil {
			t.Fatalf("read failed at %d/%d: %v", len(got), len(payload), err)
		}
	}
	if sha256.Sum256(got) != sha256.Sum256(payload) {
		t.Fatal("failed-over stream does not match")
	}
	// The frozen lane must have been reported stalled.
	waitFor(t, 3*time.Second, func() bool {
		for _, st := range p.client.LaneStats() {
			if st.State == "stalled" {
				return true
			}
		}
		return false
	})
}

// TestHalfCloseAndEOF checks CloseWrite and CLOSE delivery both ways:
// the echoed payload arrives, then each side's close is delivered as
// EOF to the other.
func TestHalfCloseAndEOF(t *testing.T) {
	p := newLinkedPair(t, 1, Config{FrameSize: 4096, PingEvery: time.Hour}, nil)
	if _, err := p.client.Write([]byte("payload")); err != nil {
		t.Fatal(err)
	}
	go func() {
		p.client.CloseWrite()
	}()
	buf := make([]byte, 64)
	p.client.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := p.client.Read(buf); n != 7 || err != nil || string(buf[:7]) != "payload" {
		t.Fatalf("echo = %d %v %q", n, err, buf[:n])
	}
	p.client.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := p.client.Read(buf); err != io.EOF {
		t.Fatalf("client EOF = %v", err)
	}
}

// TestAllLanesDeadFails reports ErrUnexpectedEOF to the reader and an
// error to the writer.
func TestAllLanesDeadFails(t *testing.T) {
	c, lanes := newTestSession(t, 2, Config{FrameSize: 4096}, nil)
	for _, l := range lanes {
		l.Close()
	}
	waitFor(t, 2*time.Second, func() bool { return c.sess.allLanesDead() })
	buf := make([]byte, 16)
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(buf); !errors.Is(err, io.ErrUnexpectedEOF) && err != errLaneDrain && err != errSessionClosed {
		t.Fatalf("read after lane loss = %v", err)
	}
	c.wait()
}

// TestReadDeadline exercises the net.Conn deadline plumbing.
func TestReadDeadline(t *testing.T) {
	c, _ := newTestSession(t, 1, Config{FrameSize: 4096}, nil)
	defer c.wait()
	_ = c.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	buf := make([]byte, 16)
	start := time.Now()
	if _, err := c.Read(buf); err == nil {
		t.Fatal("read blocked past the deadline")
	} else if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("deadline took %s", d)
	}
}

// TestWriteAfterClose reports the standard error.
func TestWriteAfterClose(t *testing.T) {
	c, _ := newTestSession(t, 1, Config{FrameSize: 4096, CloseLinger: time.Millisecond}, nil)
	c.Close()
	c.wait()
	if _, err := c.Write([]byte("x")); err == nil {
		t.Fatal("write after close accepted")
	}
}

// TestCleanShutdownGoroutines tears sessions down and waits for every
// tracked goroutine to return.
func TestCleanShutdownGoroutines(t *testing.T) {
	before := runtime.NumGoroutine()
	cfg := Config{FrameSize: 4096, PingEvery: 20 * time.Millisecond, CloseLinger: time.Millisecond}
	p := newLinkedPair(t, 3, cfg, nil)
	go p.client.Write(bytes.Repeat([]byte{7}, 64<<10))
	time.Sleep(50 * time.Millisecond)
	p.client.Close()
	p.close()
	waitFor(t, 5*time.Second, func() bool { return runtime.NumGoroutine() <= before+2 })
}

// TestStatsReachSink proves the per-lane telemetry reaches the engine.
func TestStatsReachSink(t *testing.T) {
	sink := &captureSink{}
	cfg := Config{FrameSize: 4096, PingEvery: 20 * time.Millisecond}
	p := newLinkedPair(t, 2, cfg, sink)
	defer p.close()
	go p.client.Write(bytes.Repeat([]byte{3}, 32<<10))
	waitFor(t, 5*time.Second, func() bool {
		sink.mu.Lock()
		defer sink.mu.Unlock()
		return len(sink.reports) >= 4
	})
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(sink.reports) < 4 {
		t.Fatalf("stats sink saw %d reports", len(sink.reports))
	}
	for _, st := range sink.reports {
		if st.Label == "" || (st.State != "active" && st.State != "stalled") {
			t.Fatalf("lane stat = %+v", st)
		}
	}
}

type captureSink struct {
	mu      sync.Mutex
	reports []LaneStat
}

func (s *captureSink) ReportBondLane(index int, stat LaneStat) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reports = append(s.reports, stat)
}

func waitFor(t *testing.T, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("condition not met within %s", d)
}

// ---- end-to-end over real TCP through the Server ----

// laneForwarder stands in for one dnstt-client instance: a listener that
// pipes every accepted connection to the bond Server.
type laneForwarder struct {
	ln     net.Listener
	target string
}

func newLaneForwarder(t *testing.T, target string) *laneForwarder {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &laneForwarder{ln: ln, target: target}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.pipe(c)
		}
	}()
	return f
}

func (f *laneForwarder) pipe(c net.Conn) {
	defer c.Close()
	up, err := net.Dial("tcp", f.target)
	if err != nil {
		return
	}
	defer up.Close()
	done := make(chan struct{}, 2)
	go func() { io.Copy(up, c); done <- struct{}{} }()
	go func() { io.Copy(c, up); done <- struct{}{} }()
	<-done
}

// echoUpstream is an upstream target that echoes bytes.
type echoUpstream struct {
	ln net.Listener
}

func newEchoUpstream(t *testing.T) *echoUpstream {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u := &echoUpstream{ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return u
}

// TestServerEndToEnd dials a bonded stream through the Server, two lane
// forwarders and an echoing upstream.
func TestServerEndToEnd(t *testing.T) {
	up := newEchoUpstream(t)
	srv := NewServer(ServerConfig{Upstream: func(context.Context) (net.Conn, error) {
		return net.Dial("tcp", up.ln.Addr().String())
	}})
	srvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(srvLn)
	defer srv.Close()

	laneA := newLaneForwarder(t, srvLn.Addr().String())
	laneB := newLaneForwarder(t, srvLn.Addr().String())

	c, err := Dial(context.Background(), ClientConfig{
		Endpoints: []string{laneA.ln.Addr().String(), laneB.ln.Addr().String()},
		Labels:    []string{"a", "b"},
		Config:    Config{FrameSize: 4096, PingEvery: 20 * time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	payload := make([]byte, 128<<10)
	rand.Read(payload)
	go func() {
		if _, err := c.Write(payload); err != nil {
			t.Errorf("write: %v", err)
		}
	}()
	got := make([]byte, 0, len(payload))
	buf := make([]byte, 16<<10)
	for len(got) < len(payload) {
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		n, err := c.Read(buf)
		if n > 0 {
			got = append(got, buf[:n]...)
		}
		if err != nil {
			t.Fatalf("read failed at %d/%d: %v", len(got), len(payload), err)
		}
	}
	if sha256.Sum256(got) != sha256.Sum256(payload) {
		t.Fatal("end-to-end stream does not match")
	}
	if srv.Sessions() != 1 {
		t.Fatalf("sessions = %d, want 1", srv.Sessions())
	}
	c.Close()
	waitFor(t, 5*time.Second, func() bool { return srv.Sessions() == 0 })
	srv.Close()
}

// TestDialFallsBackOnNonBondServer points the lanes at a server that
// answers with an SSH banner: Dial must fail with ErrNotBonded so the
// engine can fall back to the single-lane path.
func TestDialFallsBackOnNonBondServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.WriteString(c, "SSH-2.0-dropbear\r\n")
				time.Sleep(2 * time.Second)
			}()
		}
	}()
	if _, err := Dial(context.Background(), ClientConfig{
		Endpoints: []string{ln.Addr().String()},
		Config:    Config{FrameSize: 4096},
	}); !errors.Is(err, ErrNotBonded) {
		t.Fatalf("dial = %v, want ErrNotBonded", err)
	}
}

// TestProbeReportsBondAvailability checks both outcomes of the support
// probe without opening upstream connections.
func TestProbeReportsBondAvailability(t *testing.T) {
	up := newEchoUpstream(t)
	srv := NewServer(ServerConfig{Upstream: func(context.Context) (net.Conn, error) {
		return net.Dial("tcp", up.ln.Addr().String())
	}})
	srvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(srvLn)
	defer srv.Close()
	if err := Probe(context.Background(), srvLn.Addr().String(), 3*time.Second); err != nil {
		t.Fatalf("probe against bond server: %v", err)
	}
	// A probe must not hold a session: the daemon drops it once the
	// lane closes without data.
	waitFor(t, 5*time.Second, func() bool { return srv.Sessions() == 0 })

	sshLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sshLn.Close()
	go func() {
		for {
			c, err := sshLn.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.WriteString(c, "SSH-2.0-dropbear\r\n") }()
		}
	}()
	if err := Probe(context.Background(), sshLn.Addr().String(), 2*time.Second); !errors.Is(err, ErrNotBonded) {
		t.Fatalf("probe against SSH server = %v, want ErrNotBonded", err)
	}
}
