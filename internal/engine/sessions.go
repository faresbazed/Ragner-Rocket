package engine

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/faresbazed/Ragner-Rocket/internal/aggregate"
	"github.com/faresbazed/Ragner-Rocket/internal/bond"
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
	// demand counts streams that asked for a lane and have not started
	// dialling yet; ensureWidth scales the pool from active + dialing +
	// demand so concurrent streams spread over online and waking lanes.
	demand    atomic.Int64
	congested atomic.Bool
	// noBond is set when the server's SlowDNS entry did not answer the
	// ragnar-bond handshake; every lane then keeps using the pooled
	// resolver path for the rest of the run.
	noBond atomic.Bool
}

// Port is the internal loopback SOCKS5 bridge port the VPN adapter forwards
// to. It is chosen automatically when the profile does not name one.
func (r *Run) Port() int { return r.port }

type laneRun struct {
	dnsStats *dnsStats
	*scope
	health, ping probe
	ssh          *sshTransport
	// Failure reports, including late results from hedged dials, belong to
	// this connection only. A replacement starts with a clean health record.
	nudge       chan struct{}
	failUntil   atomic.Int64
	suspect     atomic.Bool
	udpEndpoint string
	stderr      *ring
	hostKey     atomic.Value
	// Latest KCP queue signal from the patched dnstt-client
	// ("kcp window N (srtt Xms, baseline Yms)").
	srttMs, baseMs, srttAt atomic.Int64
	// bond holds the per-resolver instances when this generation runs
	// ragnar-bond; nil on every non-bonded lane.
	bond *bondLanes
}

// observeKCP records the KCP smoothed RTT and its baseline from the patched
// dnstt-client's window log line, so the session pool can tell when the
// resolver's queue is inflated.
func (r *laneRun) observeKCP(line string) {
	r.dnsStats.observe(line, -1)
	i := strings.Index(line, "kcp window ")
	if i < 0 {
		return
	}
	var window, srtt, base int
	if n, err := fmt.Sscanf(line[i:], "kcp window %d (srtt %dms, baseline %dms)", &window, &srtt, &base); err != nil || n != 3 {
		return
	}
	r.srttMs.Store(int64(srtt))
	r.baseMs.Store(int64(base))
	r.srttAt.Store(time.Now().UnixNano())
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
	start            chan struct{}
	woken            atomic.Bool
	up, down, active atomic.Int64
	// dialing counts stream dials currently assigned to this lane, so a lane
	// that is still connecting still counts as loaded when the next stream is
	// placed.
	dialing atomic.Int64
	// priority counts DNS lookup streams active on the lane; bulk streams
	// steer away from a lane that is serving them.
	priority atomic.Int64
	// Recent remote measurement for routing, separate from the dashboard's
	// last requested ping. Protected by mu.
	probeMs   int64
	probeAt   time.Time
	lane      atomic.Pointer[laneRun]
	hostKey   atomic.Value
	rateMu    sync.Mutex
	rateBps   int64
	rateAt    time.Time
	rateBytes int64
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
func (l *laneRun) noteFailure() {
	if l == nil {
		return
	}
	l.failUntil.Store(time.Now().Add(5 * time.Second).UnixNano())
	select {
	case l.nudge <- struct{}{}:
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

// busy reports a high recent application rate. Buffered uploads alone do
// not show that SSH is still receiving data from the server.
func (s *session) busy(now time.Time) bool {
	return s.sampleRate(now) >= 80*1024
}

// latency returns the last measured round trip in milliseconds (0 unknown,
// negative when the probe failed).
func (s *session) latency() int64 {
	s.mu.Lock()
	ms, at := s.probeMs, s.probeAt
	s.mu.Unlock()
	if !at.IsZero() && time.Since(at) <= time.Minute {
		return ms
	}
	// A stale ping must not outweigh current KCP measurements.
	if l := s.lane.Load(); l != nil {
		if v := l.srttMs.Load(); v > 0 && time.Since(time.Unix(0, l.srttAt.Load())) <= windowFreshFor {
			return v
		}
	}
	return 0
}

// stall is the scheduler's extra penalty for a lane that recently failed a
// dial or timed out a probe.
func (s *session) stall() int64 {
	if l := s.lane.Load(); l != nil && (l.suspect.Load() || time.Now().UnixNano() < l.failUntil.Load()) {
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
	DNS      []DNSStat `json:"dns,omitempty"`
	ID       int       `json:"id"`
	State    string    `json:"state"`
	Resolver string    `json:"resolver,omitempty"`
	HostKey  string    `json:"hostKey,omitempty"`
	PingMs   *int64    `json:"pingMs"`
	Up       int64     `json:"up"`
	Down     int64     `json:"down"`
	Active   int64     `json:"active"`
	// Bond carries the per-resolver breakdown when this lane runs
	// ragnar-bond: state, round trip, throughput and active share of
	// each independent DNS path.
	Bond []bond.LaneStat `json:"bond,omitempty"`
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
		if lane := s.lane.Load(); lane != nil {
			l.DNS = lane.dnsStats.snapshot()
			if lane.bond != nil {
				l.Bond = lane.bond.collector.stats()
			}
		}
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
	r.demand.Add(1)
	r.ensureWidth()
	now := time.Now()
	live := make([]aggregate.Lane, 0, len(r.lanes))
	var suspect []aggregate.Lane
	healthy := false
	var release sync.Once
	done := func() { release.Do(func() { r.demand.Add(-1) }) }
	for _, s := range r.lanes {
		s.mu.Lock()
		cur, generation := s.current, s.lane.Load()
		st := s.state
		s.mu.Unlock()
		online := cur != nil
		// A woken session that is still connecting is a valid candidate: its
		// dial waits for it to come online, so concurrent streams spread over
		// waking lanes instead of piling onto the first online one.
		waking := !online && s.woken.Load() && st != "reconnecting" && st != "stopped"
		if !online && !waking {
			continue
		}
		sess := s
		dial := cur
		if !online {
			dial = sess.awaitOnline
		}
		candidate := aggregate.Lane{
			Dial: func(ctx context.Context, addr string) (net.Conn, error) {
				done()
				sess.dialing.Add(1)
				defer sess.dialing.Add(-1)
				return dial(ctx, addr)
			},
			Load:     func() int { return int(sess.active.Load() + sess.dialing.Load()) },
			Rate:     func() int64 { return sess.sampleRate(time.Now()) },
			Latency:  sess.latency,
			Stall:    sess.stall,
			Failed:   generation.noteFailure,
			Priority: func() int { return int(sess.priority.Load()) },
		}
		if generation != nil && generation.suspect.Load() {
			suspect = append(suspect, candidate)
		} else {
			live = append(live, candidate)
			healthy = healthy || online
		}
		sess.sampleRate(now)
	}
	// Keep a last route while a replacement is still starting. Both modes
	// skip a failed transport check once there is a healthy sibling.
	if !healthy {
		live = append(live, suspect...)
	}
	if len(live) == 0 {
		done()
	}
	return live
}

// awaitOnline is the dialer of a waking session: it waits until the session
// publishes its connection, then dials through it. It fails fast if the
// session went back to reconnecting instead.
func (s *session) awaitOnline(ctx context.Context, addr string) (net.Conn, error) {
	t := time.NewTicker(20 * time.Millisecond)
	defer t.Stop()
	for {
		s.mu.Lock()
		cur, st := s.current, s.state
		s.mu.Unlock()
		if cur != nil {
			return cur(ctx, addr)
		}
		if st == "reconnecting" || st == "stopped" {
			return nil, errors.New("session is not online")
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-t.C:
		}
	}
}

// ensureWidth wakes standby sessions until there is one per stream that is
// active or being dialled (or, while nothing is online, at least one more
// candidate). Counting dials in progress and pending assignments is what
// spreads parallel streams over several lanes: an already-connected lane
// count alone misses streams that are all still connecting.
func (r *Run) ensureWidth() {
	if len(r.lanes) < 2 {
		return
	}
	busy, online, woken := 0, 0, 0
	for _, s := range r.lanes {
		busy += int(s.active.Load()) + int(s.dialing.Load())
		s.mu.Lock()
		cur, st := s.current, s.state
		s.mu.Unlock()
		if cur != nil || st == "online" {
			online++
		}
		if s.woken.Load() {
			woken++
		}
	}
	want := busy + int(r.demand.Load())
	// While the resolver queue is inflated, do not wake extra lanes.
	if r.congested.Load() && online > 0 && want > online {
		want = online
	}
	if online == 0 && want < woken+1 {
		want = woken + 1
	}
	if want < 1 {
		want = 1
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

// Adaptive SlowDNS pools or bonds all resolvers. RagnarDNS and Slipstream
// assign each session a single resolver, wrapping around the list.
func (q plan) forSession(index int) (plan, string) {
	if len(q.resolvers) == 0 {
		return q, ""
	}
	if q.dns && q.SessionMode != ragnarDNSMode && len(q.resolvers) > 1 {
		q.Resolver, q.resolverFlag = q.resolvers[0].address, q.resolvers[0].flag
		if q.bond {
			return q, fmt.Sprintf("%s +%d bonded", q.resolvers[0].display(), len(q.resolvers)-1)
		}
		return q, fmt.Sprintf("%s +%d", q.resolvers[0].display(), len(q.resolvers)-1)
	}
	i := index % len(q.resolvers)
	v := q.resolvers[i]
	if q.dns {
		q.resolvers = q.resolvers[i : i+1]
	}
	q.Resolver, q.resolverFlag = v.address, v.flag
	return q, v.display()
}

func (r *Run) startSessions(q plan, certPath string) error {
	r.autoPing.Store(q.AutoPing)
	first := make(chan error, q.Sessions)
	ready := make(chan struct{})
	signalReady := sync.OnceFunc(func() { close(ready) })
	// The lane table must exist before the congestion watcher starts:
	// its first tick can arrive while this loop is still filling it.
	r.lanes = make([]*session, q.Sessions)
	for i := range r.lanes {
		lanePlan, label := q.forSession(i)
		s := &session{id: i + 1, state: "standby", resolver: label, manual: make(chan struct{}, 1), start: make(chan struct{})}
		r.lanes[i] = s
		r.wg.Go(func() { s.supervise(r, lanePlan, certPath, first, signalReady) })
	}
	r.wg.Go(r.watchCongestion)
	// Connect with the first session straight away. More sessions join on
	// demand, or as soon as this one fails, instead of making startup wait
	// for every server handshake.
	r.wake(r.lanes[0])
	if q.dns && q.SessionMode == ragnarDNSMode {
		for _, lane := range r.lanes[1:] {
			r.wake(lane)
		}
	}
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
	s.probeMs, s.probeAt = 0, time.Time{}
	s.udp = nil
	s.lane.Store(lane)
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
		lane := &laneRun{scope: newScope(r.ctx), nudge: make(chan struct{}, 1)}
		ctx, cancel := context.WithTimeout(lane.ctx, 50*time.Second)
		dial, err := lane.startLane(ctx, q, s.id-1, certPath, &r.noBond)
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
			if r.ctx.Err() == nil && r.Stats().Online == 0 {
				r.wakeNext()
			}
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
	// SSH can verify the remote end, including window updates during an
	// upload. Other transports use a local health probe and their own
	// transport watchdog; never retire them on an external site's failure.
	progress := func() int64 { return s.up.Load() + s.down.Load() }
	if lane.ssh != nil {
		progress = lane.ssh.received.Load
	}
	lastProgress := progress()
	lastCheck := time.Now()
	health := time.NewTicker(20 * time.Second)
	auto := time.NewTicker(15 * time.Second)
	defer health.Stop()
	defer auto.Stop()
	var retry <-chan time.Time
	for {
		check := lane.health
		measure := true
		select {
		case <-lane.Done():
			return
		case <-lane.nudge:
			// Coalesce bursts of failed streams on the same transport.
			if retry != nil {
				continue
			}
			measure = false
		case <-retry:
			retry = nil
			measure = false
		case <-health.C:
			now := time.Now()
			if retry != nil {
				continue
			}
			if !lane.suspect.Load() {
				if current := progress(); current != lastProgress && s.busy(now) {
					lastProgress = current
					lastCheck = now
					continue
				}
				// Thin idle keepalives under load, but never suspend them forever.
				if r.congested.Load() && s.active.Load()+s.dialing.Load() == 0 && now.Sub(lastCheck) < time.Minute {
					continue
				}
			}
			measure = false
		case <-auto.C:
			if !r.autoPing.Load() || retry != nil || s.busy(time.Now()) {
				continue
			}
			if r.congested.Load() && s.active.Load() == 0 {
				continue
			}
		case <-s.manual:
		}
		external := measure && lane.ping != nil
		if external {
			check = lane.ping
		}
		if check == nil {
			continue
		}
		before := progress()
		ms, err := timedProbe(lane.ctx, 8*time.Second, check)
		// Local SOCKS checks do not measure the remote trip. An SSH
		// keepalive does, so a successful recheck supersedes a failed ping.
		if measure || lane.ssh != nil && err == nil {
			s.mu.Lock()
			if measure {
				s.pingMs = &ms
			}
			if external || err == nil {
				s.probeMs, s.probeAt = ms, time.Now()
			}
			s.mu.Unlock()
		}
		if external {
			continue
		}
		lastCheck = time.Now()
		current := progress()
		// Incoming data during a slow probe or between failed probes proves
		// the transport is live, but isn't a round-trip measurement.
		alive := err == nil || current != before || lane.suspect.Load() && current != lastProgress
		lastProgress = current
		if alive {
			lane.suspect.Store(false)
			retry = nil
			continue
		}
		if lane.suspect.Swap(true) {
			return
		}
		if lane.ssh != nil {
			retry = time.After(2 * time.Second)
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
			// aggregate reports real failures once via the generation's Failed
			// callback, excluding cancellations when another attempt wins.
			return nil, err
		}
		if err = lifetime.Err(); err != nil {
			conn.Close()
			return nil, err
		}
		s.active.Add(1)
		priority := aggregate.PriorityOf(ctx)
		if priority {
			s.priority.Add(1)
		}
		return &sessionConn{Conn: conn, s: s, lifetime: lifetime, priority: priority}, nil
	}
}

type sessionConn struct {
	net.Conn
	s        *session
	lifetime context.Context
	priority bool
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
	c.once.Do(func() {
		c.s.active.Add(-1)
		if c.priority {
			c.s.priority.Add(-1)
		}
		err = c.Conn.Close()
	})
	return err
}
