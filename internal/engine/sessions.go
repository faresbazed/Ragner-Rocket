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
	autoPing atomic.Bool
}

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
type session struct {
	mu               sync.Mutex
	id               int
	resolver         string
	state            string
	pingMs           *int64
	current          aggregate.Dial
	udp              *aggregate.UDPLane
	manual           chan struct{}
	up, down, active atomic.Int64
	hostKey          atomic.Value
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
	for _, s := range r.lanes {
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
		}
		st.Up += l.Up
		st.Down += l.Down
		st.Active += l.Active
		st.Lanes = append(st.Lanes, l)
	}
	return st
}
func (r *Run) liveLanes() []aggregate.Dial {
	live := make([]aggregate.Dial, 0, len(r.lanes))
	for _, s := range r.lanes {
		s.mu.Lock()
		if s.current != nil {
			live = append(live, s.current)
		}
		s.mu.Unlock()
	}
	return live
}

func (r *Run) UDPEnabled() bool { return r.server.UDPLanes != nil }
func (r *Run) liveUDPLanes() []aggregate.UDPLane {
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
		s := &session{id: i + 1, state: "starting", resolver: label, manual: make(chan struct{}, 1)}
		r.lanes[i] = s
		r.wg.Go(func() { s.supervise(r, lanePlan, certPath, first, signalReady) })
	}
	// Give fast peers time to join the first round, but don't let a stalled
	// resolver block a healthy session for the entire startup timeout.
	var grace <-chan time.Time
	var firstError error
	for remaining := q.Sessions; remaining > 0; {
		select {
		case <-r.Done():
			return r.ctx.Err()
		case <-ready:
			// A fast retry may become ready before a slow peer's initial attempt.
			ready = nil
			grace = time.After(350 * time.Millisecond)
		case err := <-first:
			remaining--
			if err != nil && firstError == nil {
				firstError = err
			}
		case <-grace:
			return r.ctx.Err()
		}
	}
	if r.Stats().Online == 0 && grace == nil {
		return firstError
	}
	return r.ctx.Err()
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
	backoff := time.Second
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
				backoff = time.Second
			}
		}
		// Reap this generation before starting another on the same slot.
		lane.Close()
		select {
		case <-r.Done():
			return
		case <-time.After(backoff + rand.N(backoff/5)):
		}
		backoff = min(25*time.Second, 2*backoff)
	}
}

func (s *session) monitor(r *Run, lane *laneRun) {
	health := time.NewTicker(25 * time.Second)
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
		case <-health.C:
			measure = false
		case <-auto.C:
			if !r.autoPing.Load() {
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
		ms, err := timedProbe(lane.ctx, 8*time.Second, check)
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
