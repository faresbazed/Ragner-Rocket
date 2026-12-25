package engine

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/faresbazed/Ragner-Rocket/internal/aggregate"
)

// A scope owns a group of resources which must stop together. SSH, engine
// processes and the Xray forwarder share a lane scope, never the parent's.
type scope struct {
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func newScope(parent context.Context) *scope {
	ctx, cancel := context.WithCancel(parent)
	return &scope{ctx: ctx, cancel: cancel}
}
func (s *scope) watch(f func()) {
	s.wg.Go(func() { defer s.cancel(); f() })
}
func (s *scope) Close()                { s.cancel(); s.wg.Wait() }
func (s *scope) Done() <-chan struct{} { return s.ctx.Done() }

type Run struct {
	*scope
	server   aggregate.Server
	lanes    []*session
	port     int
	woken    atomic.Int32
	autoPing atomic.Bool
}

// Port is the internal loopback SOCKS5 bridge port the VPN adapter forwards
// to. It is chosen automatically when the profile does not name one.
func (r *Run) Port() int { return r.port }

type laneRun struct {
	*scope
	health, ping probe
	udpEndpoint  string
	stderr       *ring
	hostKey      atomic.Value
}

// seenHostKey is the SSH key this lane was given, when the profile did not pin
// one. The dashboard shows it so it can be pinned.
func (r *laneRun) seenHostKey() string {
	if v, ok := r.hostKey.Load().(string); ok {
		return v
	}
	return ""
}

// diagnostic returns the tail of the last engine output, so a failure can say
// what the core actually reported instead of only that it failed.
func (r *laneRun) diagnostic() string {
	if r.stderr == nil {
		return ""
	}
	return r.stderr.tail()
}

// A session retains its identity and counters across attempts. Only the
// supervisor for this session may publish or retire the current dialer.
// Sessions beyond the first stay on standby until traffic needs them.
type session struct {
	mu               sync.Mutex
	id               int
	resolver         string
	state            string
	pingMs           *int64
	current          aggregate.Dial
	udp              *aggregate.UDPLane
	manual           chan struct{}
	nudge            chan struct{}
	start            chan struct{}
	woken            atomic.Bool
	up, down, active atomic.Int64
	hostKey          atomic.Value
	rateMu           sync.Mutex
	rateBps          int64
	rateAt           time.Time
	rateBytes        int64
	failUntil        atomic.Int64
}

// wake lets a standby session begin its first connection attempt.
func (s *session) wake() bool {
	if !s.woken.CompareAndSwap(false, true) {
		return false
	}
	close(s.start)
	return true
}

// noteFailure wakes the health monitor early when a stream could not be
// dialed through this session, and makes the scheduler avoid the lane for a
// short while so new streams do not keep falling into it.
func (s *session) noteFailure() {
	s.failUntil.Store(time.Now().Add(5 * time.Second).UnixNano())
	select {
	case s.nudge <- struct{}{}:
	default:
	}
}

// sampleRate updates and returns the session's recent throughput (bytes per
// second) as an exponentially weighted average of the bytes carried since the
// previous sample. It is called by Stats and when a new stream is placed, so
// it stays fresh without a per-session timer.
func (s *session) sampleRate(now time.Time) int64 {
	total := s.up.Load() + s.down.Load()
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	if s.rateAt.IsZero() {
		s.rateAt, s.rateBytes = now, total
		return 0
	}
	elapsed := now.Sub(s.rateAt).Seconds()
	if elapsed < 0.1 {
		return s.rateBps
	}
	instant := int64(float64(total-s.rateBytes) / elapsed)
	if instant < 0 {
		instant = 0
	}
	if s.rateBps == 0 {
		s.rateBps = instant
	} else {
		s.rateBps = (s.rateBps + instant) / 2
	}
	s.rateAt, s.rateBytes = now, total
	return s.rateBps
}

// busy reports whether the lane is moving real traffic right now. Health and
// auto-ping probes are skipped while it is: a probe competes for the same DNS
// resolver queue and a busy lane is alive by definition.
func (s *session) busy(now time.Time) bool {
	return s.sampleRate(now) >= 80*1024
}

// latency returns the last measured round trip in milliseconds (0 unknown,
// negative when the probe failed).
func (s *session) latency() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pingMs == nil {
		return 0
	}
	return *s.pingMs
}

// stall is the scheduler's extra penalty for a lane that recently failed a
// dial or timed out a probe.
func (s *session) stall() int64 {
	if time.Now().UnixNano() < s.failUntil.Load() {
		return 1
	}
	return 0
}

// learnedHostKey is the SSH key the current generation was given, kept on the
// session so it outlives the lane that learned it.
func (s *session) learnedHostKey() string {
	if v, ok := s.hostKey.Load().(string); ok {
		return v
	}
	return ""
}

type Stats struct {
	aggregate.Stats
	UDPEnabled   bool        `json:"udpEnabled"`
	Lanes        []LaneStats `json:"lanes"`
	Online       int         `json:"online"`
	Reconnecting int         `json:"reconnecting"`
	Standby      int         `json:"standby"`
	AutoPing     bool        `json:"autoPing"`
}
type LaneStats struct {
	ID       int    `json:"id"`
	State    string `json:"state"`
	Resolver string `json:"resolver,omitempty"`
	HostKey  string `json:"hostKey,omitempty"`
	PingMs   *int64 `json:"pingMs"`
	Up       int64  `json:"up"`
	Down     int64  `json:"down"`
	Active   int64  `json:"active"`
}

func (r *Run) Stats() Stats {
	st := Stats{UDPEnabled: r.UDPEnabled(), AutoPing: r.autoPing.Load(), Lanes: make([]LaneStats, 0, len(r.lanes))}
	st.Running = r.ctx.Err() == nil
	now := time.Now()
	for _, s := range r.lanes {
		s.sampleRate(now)
		s.mu.Lock()
		l := LaneStats{ID: s.id, Resolver: s.resolver, State: s.state, Up: s.up.Load(), Down: s.down.Load(), Active: s.active.Load(), HostKey: s.learnedHostKey()}
		if s.pingMs != nil {
			v := *s.pingMs
			l.PingMs = &v
		}
		s.mu.Unlock()
		switch l.State {
		case "online":
			st.Online++
		case "reconnecting":
			st.Reconnecting++
		case "standby":
			st.Standby++
		}
		st.Up += l.Up
		st.Down += l.Down
		st.Active += l.Active
		st.Lanes = append(st.Lanes, l)
	}
	return st
}

// liveLanes is asked for the sessions able to take a new stream. Every call
// also lets the pool widen to match the traffic it is carrying, the way the
// fast tunnel clients do: one session carries the first stream and more join
// as parallel streams arrive, up to the configured count.
func (r *Run) liveLanes() []aggregate.Lane {
	r.ensureWidth()
	now := time.Now()
	live := make([]aggregate.Lane, 0, len(r.lanes))
	for _, s := range r.lanes {
		s.mu.Lock()
		if s.current != nil {
			live = append(live, aggregate.Lane{
				Dial:    s.current,
				Load:    func() int { return int(s.active.Load()) },
				Rate:    func() int64 { return s.sampleRate(time.Now()) },
				Latency: s.latency,
				Stall:   s.stall,
				Failed:  s.noteFailure,
			})
			s.sampleRate(now)
		}
		s.mu.Unlock()
	}
	return live
}

// ensureWidth wakes standby sessions until there is at least one per active
// stream (or, while nothing is online, at least one more candidate).
func (r *Run) ensureWidth() {
	if len(r.lanes) < 2 {
		return
	}
	active, online, woken := 0, 0, int(r.woken.Load())
	for _, s := range r.lanes {
		active += int(s.active.Load())
		s.mu.Lock()
		st := s.state
		s.mu.Unlock()
		if st == "online" {
			online++
		}
	}
	want := active + 1
	if online == 0 {
		want = woken + 1
	}
	if want > len(r.lanes) {
		want = len(r.lanes)
	}
	for _, s := range r.lanes {
		if woken >= want {
			break
		}
		if r.wake(s) {
			woken++
		}
	}
}

func (r *Run) wake(s *session) bool {
	if s.wake() {
		r.woken.Add(1)
		return true
	}
	return false
}

// wakeNext brings in the next standby session, if any is left.
func (r *Run) wakeNext() bool {
	for _, s := range r.lanes {
		if r.wake(s) {
			return true
		}
	}
	return false
}

func (r *Run) UDPEnabled() bool { return r.server.UDPLanes != nil }
func (r *Run) liveUDPLanes() []aggregate.UDPLane {
	r.ensureWidth()
	live := make([]aggregate.UDPLane, 0, len(r.lanes))
	for _, s := range r.lanes {
		s.mu.Lock()
		if s.udp != nil {
			live = append(live, *s.udp)
		}
		s.mu.Unlock()
	}
	return live
}

// Ping queues a measurement on the requested session (zero means all).
// Coalesce clicks so UI calls never block on a network operation.
func (r *Run) Ping(id int) error {
	if err := r.ctx.Err(); err != nil {
		return err
	}
	if id < 0 || id > len(r.lanes) {
		return errors.New("unknown session")
	}
	for _, s := range r.lanes {
		if id != 0 && s.id != id {
			continue
		}
		if !s.queuePing() && id != 0 {
			return errors.New("session is not online")
		}
	}
	return nil
}

func (s *session) queuePing() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current == nil {
		return false
	}
	select {
	case s.manual <- struct{}{}:
	default:
	}
	return true
}

func (r *Run) SetAutoPing(on bool) {
	if !r.autoPing.Swap(on) && on {
		_ = r.Ping(0)
	}
}

// A slot gets its own copy of the plan. Resolver assignments are stable
// across restarts, including the transport flag for mixed UDP/DoH lists.
func (q plan) forSession(index int) (plan, string) {
	if len(q.resolvers) == 0 {
		return q, ""
	}
	v := q.resolvers[index%len(q.resolvers)]
	q.Resolver, q.resolverFlag = v.address, v.flag
	return q, v.display()
}

func (r *Run) startSessions(q plan, certPath string) error {
	r.autoPing.Store(q.AutoPing)
	first := make(chan error, q.Sessions)
	ready := make(chan struct{})
	signalReady := sync.OnceFunc(func() { close(ready) })
	r.lanes = make([]*session, q.Sessions)
	for i := range r.lanes {
		lanePlan, label := q.forSession(i)
		s := &session{id: i + 1, state: "standby", resolver: label, manual: make(chan struct{}, 1), nudge: make(chan struct{}, 1), start: make(chan struct{})}
		r.lanes[i] = s
		r.wg.Go(func() { s.supervise(r, lanePlan, certPath, first, signalReady) })
	}
	// Connect with the first session straight away. More sessions join on
	// demand, or as soon as this one fails, instead of making startup wait
	// for every server handshake.
	r.wake(r.lanes[0])
	var firstError error
	reported := 0
	for {
		select {
		case <-r.Done():
			return r.ctx.Err()
		case <-ready:
			return r.ctx.Err()
		case err := <-first:
			reported++
			if err == nil {
				return r.ctx.Err()
			}
			if firstError == nil {
				firstError = err
			}
			// Every session that was tried has failed and no standby is left.
			if reported >= int(r.woken.Load()) && r.Stats().Online == 0 {
				if !r.wakeNext() {
					return firstError
				}
			}
		}
	}
}

func (s *session) publish(state string, dial aggregate.Dial, lane *laneRun) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state, s.current, s.pingMs = state, dial, nil
	s.udp = nil
	if lane != nil {
		if key := lane.seenHostKey(); key != "" {
			s.hostKey.Store(key)
		}
	}
	if lane != nil && lane.udpEndpoint != "" {
		s.udp = &aggregate.UDPLane{Lifetime: lane.ctx, Endpoint: lane.udpEndpoint, Up: &s.up, Down: &s.down, Active: &s.active}
	}
	select {
	case <-s.manual:
	default:
	}
}
func (s *session) supervise(r *Run, q plan, certPath string, first chan<- error, signalReady func()) {
	defer s.publish("stopped", nil, nil)
	select {
	case <-s.start:
	case <-r.Done():
		return
	}
	backoff := 500 * time.Millisecond
	for r.ctx.Err() == nil {
		lane := &laneRun{scope: newScope(r.ctx)}
		ctx, cancel := context.WithTimeout(lane.ctx, 50*time.Second)
		dial, err := lane.startLane(ctx, q, s.id-1, certPath)
		if err == nil {
			err = ctx.Err()
		}
		cancel()
		if err == nil {
			s.publish("online", s.track(lane.ctx, dial), lane)
			signalReady()
			if r.autoPing.Load() {
				s.queuePing()
			}
		} else {
			s.publish("reconnecting", nil, nil)
			// Replace the lost capacity from a standby session right away.
			r.wakeNext()
		}
		if first != nil {
			if err != nil {
				err = fmt.Errorf("session %d: %w", s.id, err)
			}
			first <- err
			first = nil
		}
		if err == nil {
			started := time.Now()
			s.monitor(r, lane)
			s.publish("reconnecting", nil, nil)
			if time.Since(started) >= time.Minute {
				backoff = 500 * time.Millisecond
			}
		}
		// Reap this generation before starting another on the same slot.
		lane.Close()
		select {
		case <-r.Done():
			return
		case <-time.After(backoff + rand.N(backoff/5)):
		}
		backoff = min(15*time.Second, 2*backoff)
	}
}

func (s *session) monitor(r *Run, lane *laneRun) {
	health := time.NewTicker(20 * time.Second)
	auto := time.NewTicker(15 * time.Second)
	defer health.Stop()
	defer auto.Stop()
	failures := 0
	for {
		check := lane.health
		measure := true
		select {
		case <-lane.Done():
			return
		case <-s.nudge:
			// A stream just failed on this session; check it now instead of
			// waiting for the next scheduled tick.
			measure = false
		case <-health.C:
			// While the lane is moving traffic, the traffic itself proves it is
			// alive. A separate probe would only queue behind it on the resolver.
			if s.busy(time.Now()) {
				failures = 0
				continue
			}
			measure = false
		case <-auto.C:
			if !r.autoPing.Load() || s.busy(time.Now()) {
				continue
			}
		case <-s.manual:
		}
		// Xray has an on-demand upstream; use an actual tunneled request for
		// latency. An unavailable external site must not tear down its engine.
		external := measure && lane.ping != nil
		if external {
			check = lane.ping
		}
		if check == nil {
			continue
		}
		before := s.up.Load() + s.down.Load()
		ms, err := timedProbe(lane.ctx, 8*time.Second, check)
		if err != nil && !measure && s.up.Load()+s.down.Load() > before {
			// The lane started carrying data while the probe was in flight; a
			// slow DNS tunnel is then expected to delay the probe. Count the
			// lane as alive instead of tearing down a working connection.
			err = nil
			ms = 1
		}
		if measure {
			s.mu.Lock()
			s.pingMs = &ms
			s.mu.Unlock()
		}
		if !external {
			if err == nil {
				failures = 0
			} else {
				failures++
				if failures >= 2 {
					return
				}
			}
		}
	}
}

// Account only application sockets, not probes, DNS or engine handshakes.
// Dials in flight and streams belong to the generation that created them.
func (s *session) track(lifetime context.Context, dial aggregate.Dial) aggregate.Dial {
	return func(ctx context.Context, target string) (net.Conn, error) {
		if err := lifetime.Err(); err != nil {
			return nil, err
		}
		attempt, cancel := context.WithCancel(ctx)
		stop := context.AfterFunc(lifetime, cancel)
		conn, err := dial(attempt, target)
		stop()
		cancel()
		if err != nil {
			// A hedged dial cancelled because a sibling won is not this
			// session's failure; a real error or timeout is.
			if lifetime.Err() == nil && !errors.Is(err, context.Canceled) {
				s.noteFailure()
			}
			return nil, err
		}
		if err = lifetime.Err(); err != nil {
			conn.Close()
			return nil, err
		}
		s.active.Add(1)
		return &sessionConn{Conn: conn, s: s, lifetime: lifetime}, nil
	}
}

type sessionConn struct {
	net.Conn
	s        *session
	lifetime context.Context
	once     sync.Once
}

func (c *sessionConn) SessionContext() context.Context { return c.lifetime }
func (c *sessionConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.s.up.Add(int64(n))
	return n, err
}
func (c *sessionConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.s.down.Add(int64(n))
	return n, err
}
func (c *sessionConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}
func (c *sessionConn) Close() (err error) {
	c.once.Do(func() { c.s.active.Add(-1); err = c.Conn.Close() })
	return err
}
