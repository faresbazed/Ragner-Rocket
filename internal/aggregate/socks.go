// Package aggregate distributes SOCKS5 streams and UDP associations over independent lanes.
package aggregate

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Dial opens a TCP stream to address (including port). Hostnames are passed
// through to the remote side; resolving them locally can leak browsing data.
type Dial func(ctx context.Context, address string) (net.Conn, error)

func Direct(ctx context.Context, address string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "tcp", address)
}

type Stats struct {
	Active  int64 `json:"active"`
	Down    int64 `json:"down"`
	Up      int64 `json:"up"`
	Running bool  `json:"running"`
}

// Lane is one usable session and what the distributor needs to choose it.
// Load reports the number of streams active on the session right now (nil
// means unknown); Rate is the recent throughput in bytes per second (nil
// means unknown); Latency is the last round-trip measurement in
// milliseconds: 0 when not measured yet, negative when the probe failed.
// Stall is an optional extra penalty (recent dial failures or stalls).
// Failed is told when a dial attempt on this lane fails or times out, so the
// owner can probe it without waiting for the next tick.
// Priority reports how many DNS priority streams the lane carries right now;
// new bulk streams rank a lane serving lookups lower (nil means none).
type Lane struct {
	Dial     Dial
	Load     func() int
	Rate     func() int64
	Latency  func() int64
	Stall    func() int64
	Failed   func()
	Priority func() int
}

// hedgeDelay overrides the adaptive hedged-dial window; zero derives it from
// the first lane's measured round trip. Tests set it directly.
var hedgeDelay time.Duration

var (
	// hedgeDefault is the hedge window when no round-trip measurement exists.
	hedgeDefault = 1200 * time.Millisecond
	// hedgeMin and hedgeMax bound the adaptive window.
	hedgeMin = 600 * time.Millisecond
	hedgeMax = 3 * time.Second
)

type Server struct {
	Sessions   []string // legacy CLI
	RoundRobin bool     // rotate the first choice without reordering by load
	Lanes      []Dial
	// LiveLanes snapshots ready sessions for a new connection only.
	LiveLanes func() []Lane
	// UDPLanes is nil for TCP-only profiles and fixed forwarders.
	UDPLanes func() []UDPLane
	// HostLimit caps concurrent TCP streams per destination host (0 uses the
	// default 8; a negative value disables the gate).
	HostLimit        int
	next             atomic.Uint64
	active, down, up atomic.Int64
	gateOnce         sync.Once
	gateLimit        int
	hostGate         *hostGate
}

func (s *Server) Stats() Stats {
	return Stats{Active: s.active.Load(), Down: s.down.Load(), Up: s.up.Load()}
}

func (s *Server) Serve(ln net.Listener) error {
	return s.ServeContext(context.Background(), ln)
}

// ServeContext owns ln and returns after all accepted sockets have closed.
func (s *Server) ServeContext(ctx context.Context, ln net.Listener) error {
	return s.serve(ctx, ln, "")
}

// Forward serves an internal fixed-destination bridge for a local engine.
func Forward(ctx context.Context, ln net.Listener, dial Dial, target string) error {
	s := Server{Lanes: []Dial{dial}}
	return s.serve(ctx, ln, target)
}

func (s *Server) serve(ctx context.Context, ln net.Listener, target string) error {
	defer ln.Close()
	lanes := s.Lanes
	if len(lanes) == 0 {
		for _, addr := range s.Sessions {
			lanes = append(lanes, SOCKS(Direct, addr, "", ""))
		}
	}
	if len(lanes) == 0 && s.LiveLanes == nil && s.UDPLanes == nil {
		return errors.New("no sessions configured")
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	// Bound simultaneous handshakes and streams (including stalled clients).
	slots := make(chan struct{}, 512)
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		select {
		case slots <- struct{}{}:
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-slots }()
				s.handle(ctx, c, toLanes(lanes), target)
			}()
		default:
			c.Close()
		}
	}
}

func toLanes(dials []Dial) []Lane {
	lanes := make([]Lane, len(dials))
	for i, d := range dials {
		lanes[i] = Lane{Dial: d}
	}
	return lanes
}

func (s *Server) handle(ctx context.Context, c net.Conn, lanes []Lane, target string) {
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	addr := target
	if target == "" {
		c.SetDeadline(time.Now().Add(12 * time.Second))
		var err error
		var command byte
		command, addr, err = request(c)
		if err != nil {
			return
		}
		if command == 3 {
			if s.UDPLanes == nil {
				reply(c, 7)
				return
			}
			s.associate(ctx, c, addr)
			return
		}
		if _, port, _ := net.SplitHostPort(addr); port == "853" {
			reply(c, 2)
			return
		}
	}
	// Name resolution is tiny but everything waits on it: DNS streams bypass
	// the per-host gate and rank lanes that are carrying lookups normally.
	priority := isDNSFlow(addr)
	if target == "" {
		host, port, _ := net.SplitHostPort(addr)
		if !priority && !bypassHost(host, port) {
			if gate := s.gate(); gate != nil {
				release, err := gate.acquire(ctx, strings.ToLower(strings.Trim(host, "[]")))
				if err != nil {
					reply(c, 5)
					return
				}
				defer release()
			}
		}
	}
	// The 12 s request-parse deadline must not expire while a stream waits in
	// the per-host queue.
	_ = c.SetDeadline(time.Time{})
	// Snapshot only once admitted: queued requests must not wake sessions
	// or retain dialers that have since reconnected.
	if s.LiveLanes != nil {
		lanes = s.LiveLanes()
	}
	if len(lanes) == 0 {
		if target == "" {
			reply(c, 5)
		}
		return
	}
	ctx = context.WithValue(ctx, priorityKey{}, priority)
	// Increment once per application stream, even when other goroutines
	// are failing over concurrently; never retry after forwarding bytes.
	ordered := s.orderLanes(lanes, priority)
	if target != "" {
		// Internal fixed-destination bridge of a local engine: plain relay.
		upstream, _ := dialLanes(ctx, ordered, addr)
		c.SetDeadline(time.Time{})
		if upstream == nil {
			return
		}
		defer upstream.Close()
		drop := context.AfterFunc(ctx, func() { upstream.Close() })
		defer drop()
		if scoped, ok := upstream.(interface{ SessionContext() context.Context }); ok {
			retire := context.AfterFunc(scoped.SessionContext(), func() { c.Close(); upstream.Close() })
			defer retire()
		}
		s.active.Add(1)
		defer s.active.Add(-1)
		done := make(chan struct{})
		go func() {
			relay(upstream, c, &s.up)
			close(done)
		}()
		relay(c, upstream, &s.down)
		<-done
		return
	}
	// A retired session can return EOF even though the application has left
	// its sending side open. Unblock both copies, including an idle client.
	s.active.Add(1)
	defer s.active.Add(-1)
	s.stream(ctx, c, ordered, addr)
}

// dnsPriorityPenalty is how many stream-equivalents a lane carrying DNS
// lookups is penalised for new bulk streams.
const dnsPriorityPenalty = 2

// laneScore estimates how much a new stream would suffer on this lane. Active
// streams dominate, so short-lived flows still spread across online sessions.
// Within the same stream count, a lane carrying bulk traffic, a slow or
// failed last probe, or a recent dial failure ranks behind its siblings:
// adding flows to a congested lane deepens the queue for every stream on it.
func laneScore(l Lane) int64 {
	return scoreLane(l, false)
}

func scoreLane(l Lane, priority bool) int64 {
	const unit = int64(1_000_000)
	load := 0
	if l.Load != nil {
		load = l.Load()
	}
	score := int64(load) * unit
	if l.Rate != nil {
		if rate := l.Rate(); rate > 0 {
			// 1 MB/s of recent traffic costs as much as two extra streams.
			score += min(2*unit, (rate/1024)*unit/1024)
		}
	}
	if l.Latency != nil {
		switch rtt := l.Latency(); {
		case rtt < 0:
			// The last probe timed out: prefer a healthy lane even if it is
			// carrying one more stream.
			score += 3 * unit
		case rtt > 0:
			// 100 ms costs one stream-equivalent, 200 ms and above two.
			score += min(2*unit, rtt*unit/100)
		}
	}
	if l.Stall != nil {
		score += l.Stall() * 2 * unit
	}
	// A lane serving DNS lookups keeps room for them: new bulk streams prefer
	// their siblings. Lookups themselves do not pay this penalty.
	if !priority && l.Priority != nil {
		if n := l.Priority(); n > 0 {
			score += int64(min(n, 4)) * dnsPriorityPenalty * unit
		}
	}
	return score
}

func (s *Server) orderLanes(lanes []Lane, priority bool) []Lane {
	start := int((s.next.Add(1) - 1) % uint64(len(lanes)))
	if s.RoundRobin {
		ordered := make([]Lane, 0, len(lanes))
		ordered = append(ordered, lanes[start:]...)
		return append(ordered, lanes[:start]...)
	}
	return rankFor(lanes, start, priority)
}

// rank orders the lanes for one stream: least congested first by laneScore,
// with the rotating start index breaking ties.
func rank(lanes []Lane, start int) []Lane {
	return rankFor(lanes, start, false)
}

// rankFor orders lanes for a bulk stream or, when priority is set, for a DNS
// lookup that ignores the priority penalty.
func rankFor(lanes []Lane, start int, priority bool) []Lane {
	ordered := make([]Lane, 0, len(lanes))
	used := make([]bool, len(lanes))
	scores := make([]int64, len(lanes))
	for i := range lanes {
		scores[i] = scoreLane(lanes[i], priority)
	}
	for len(ordered) < len(lanes) {
		best, bestScore := -1, int64(0)
		for i := range lanes {
			j := (start + i) % len(lanes)
			if used[j] {
				continue
			}
			if best < 0 || scores[j] < bestScore {
				best, bestScore = j, scores[j]
			}
		}
		used[best] = true
		ordered = append(ordered, lanes[best])
	}
	return ordered
}

// hedgeFor is how long the first lane gets to answer before the next one is
// tried in parallel: twice its measured round trip, bounded to 0.6-3 s (or
// the fixed default when no measurement exists).
func hedgeFor(l Lane) time.Duration {
	if hedgeDelay > 0 {
		return hedgeDelay
	}
	d := hedgeDefault
	if l.Latency != nil {
		if rtt := l.Latency(); rtt > 0 {
			d = time.Duration(rtt) * 2 * time.Millisecond
		}
	}
	if d < hedgeMin {
		d = hedgeMin
	}
	if d > hedgeMax {
		d = hedgeMax
	}
	return d
}

// dialLanes starts on the best session and, if it has not answered after the
// hedged-dial delay, starts the next session in parallel. The first
// connection to succeed wins and the rest are cancelled; a failed attempt
// moves on at once. A session that has gone silent therefore costs a stream
// one hedge delay instead of the whole dial timeout.
func dialLanes(ctx context.Context, lanes []Lane, addr string) (net.Conn, int) {
	overall, finish := context.WithTimeout(ctx, 30*time.Second)
	defer finish()
	type result struct {
		conn net.Conn
		lane int
	}
	// Only a direct handoff transfers ownership to the caller. A buffered
	// channel could strand a successful second dial after a winner returns.
	results := make(chan result)
	started, pending := 0, 0
	start := func() {
		i := started
		started++
		pending++
		attempt, cancel := context.WithTimeout(overall, 15*time.Second)
		go func() {
			defer cancel()
			conn, err := lanes[i].Dial(attempt, addr)
			if err != nil {
				// Cancelling a hedged attempt after another lane won is not a
				// failure of this lane, so it must not trigger a reconnect.
				if !errors.Is(attempt.Err(), context.Canceled) && lanes[i].Failed != nil {
					lanes[i].Failed()
				}
				conn = nil
			}
			select {
			case results <- result{conn, i}:
			case <-overall.Done():
				if conn != nil {
					conn.Close()
				}
			}
		}()
	}
	start()
	ticker := time.NewTicker(hedgeFor(lanes[0]))
	defer ticker.Stop()
	for pending > 0 {
		var tick <-chan time.Time
		if started < len(lanes) {
			tick = ticker.C
		}
		select {
		case <-overall.Done():
			return nil, -1
		case <-tick:
			start()
		case r := <-results:
			pending--
			if r.conn != nil {
				return r.conn, r.lane
			}
			if pending == 0 && started < len(lanes) {
				start()
			}
		}
	}
	return nil, -1
}

type counter struct {
	dst io.Writer
	n   *atomic.Int64
}

func (w counter) Write(b []byte) (int, error) {
	n, err := w.dst.Write(b)
	w.n.Add(int64(n))
	return n, err
}

// relay copies bytes in 96 KiB chunks, large enough for a high-bandwidth
// tunnel with a long round trip while staying far below what one bulk stream
// would use to monopolise a DNS lane (the buffer is reused from a pool).
var relayBuffers = sync.Pool{New: func() any {
	b := make([]byte, 96*1024)
	return &b
}}

func relay(dst, src net.Conn, n *atomic.Int64) {
	buf := relayBuffers.Get().(*[]byte)
	_, err := io.CopyBuffer(counter{dst, n}, src, *buf)
	relayBuffers.Put(buf)
	if cw, ok := dst.(interface{ CloseWrite() error }); ok && err == nil && cw.CloseWrite() == nil {
		return
	}
	dst.Close()
	src.Close()
}

func reply(c net.Conn, code byte) error {
	_, err := c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
	return err
}

var invalid = errors.New("invalid SOCKS5 exchange")

func request(c net.Conn) (byte, string, error) {
	var h [4]byte
	if _, err := io.ReadFull(c, h[:2]); err != nil || h[0] != 5 {
		return 0, "", invalid
	}
	methods := make([]byte, h[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return 0, "", err
	}
	if !bytes.Contains(methods, []byte{0}) {
		c.Write([]byte{5, 255})
		return 0, "", invalid
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return 0, "", err
	}
	if _, err := io.ReadFull(c, h[:]); err != nil || h[0] != 5 || h[2] != 0 {
		return 0, "", invalid
	}
	if h[1] != 1 && h[1] != 3 {
		reply(c, 7)
		return 0, "", invalid
	}
	command := h[1]
	host, err := address(c, h[3])
	if err != nil {
		reply(c, 8)
		return 0, "", err
	}
	if _, err := io.ReadFull(c, h[:2]); err != nil {
		return 0, "", err
	}
	port := binary.BigEndian.Uint16(h[:])
	if (command == 1 && port == 0) || host == "" || strings.ContainsAny(host, "\r\n\x00") {
		reply(c, 8)
		return 0, "", invalid
	}
	return command, net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}
func address(r io.Reader, t byte) (string, error) {
	n := 0
	switch t {
	case 1:
		n = net.IPv4len
	case 4:
		n = net.IPv6len
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", err
		}
		n = int(l[0])
	default:
		return "", invalid
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	if t == 3 {
		return string(b), nil
	}
	return net.IP(b).String(), nil
}

// Negotiate handles the SOCKS5 greeting, including optional RFC 1929 auth.
// Never transmit credentials when not configured or accept a weaker method.
func Negotiate(c net.Conn, user, pass string) error {
	method := byte(0)
	if user != "" {
		if len(user) > 255 || len(pass) == 0 || len(pass) > 255 {
			return invalid
		}
		method = 2
	}
	if _, err := c.Write([]byte{5, 1, method}); err != nil {
		return err
	}
	var resp [2]byte
	if _, err := io.ReadFull(c, resp[:]); err != nil {
		return err
	}
	if resp != [2]byte{5, method} {
		return errors.New("SOCKS5 method refused")
	}
	if method == 2 {
		b := append([]byte{1, byte(len(user))}, user...)
		b = append(b, byte(len(pass)))
		b = append(b, pass...)
		if _, err := c.Write(b); err != nil {
			return err
		}
		if _, err := io.ReadFull(c, resp[:]); err != nil {
			return err
		}
		if resp != [2]byte{1, 0} {
			return errors.New("SOCKS5 login refused")
		}
	}
	return nil
}

func SOCKS(base Dial, endpoint, user, pass string) Dial {
	return func(ctx context.Context, addr string) (net.Conn, error) {
		c, err := base(ctx, endpoint)
		if err != nil {
			return nil, err
		}
		stop := context.AfterFunc(ctx, func() { c.Close() })
		defer stop()
		if err = Negotiate(c, user, pass); err == nil {
			err = connect(c, addr)
		}
		if err != nil {
			c.Close()
			return nil, err
		}
		return c, nil
	}
}
func connect(c net.Conn, addr string) error {
	host, p, err := net.SplitHostPort(addr)
	if err != nil {
		return invalid
	}
	port, err := strconv.Atoi(p)
	if err != nil || port < 1 || port > 65535 || len(host) == 0 || len(host) > 255 {
		return invalid
	}
	req := []byte{5, 1, 0}
	ip := net.ParseIP(host)
	if v4 := ip.To4(); v4 != nil {
		req = append(append(req, 1), v4...)
	} else if ip != nil {
		req = append(append(req, 4), ip.To16()...)
	} else {
		req = append(append(req, 3, byte(len(host))), host...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err = c.Write(req); err != nil {
		return err
	}
	var h [4]byte
	if _, err = io.ReadFull(c, h[:]); err != nil {
		return err
	}
	if h[0] != 5 || h[1] != 0 || h[2] != 0 {
		return invalid
	}
	if _, err = address(c, h[3]); err != nil {
		return err
	}
	_, err = io.ReadFull(c, h[:2])
	return err
}
