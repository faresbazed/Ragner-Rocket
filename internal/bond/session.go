package bond

import (
	"errors"
	"io"
	"net"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Config tunes one bond session. The zero value applies the defaults.
type Config struct {
	// FrameSize splits Write payloads into sequenced frames (16 KiB).
	FrameSize int
	// MaxInflight caps this direction's unacknowledged bytes (1 MiB).
	MaxInflight int
	// MaxReorder caps the receive-side out-of-order buffer (2 MiB); it
	// must be at least the peer's MaxInflight.
	MaxReorder int
	// QueuePerLane caps the data bytes parked in one lane's write queue
	// (256 KiB) before the scheduler stops choosing it.
	QueuePerLane int
	// PingEvery is the per-lane round-trip probe interval (2 s).
	PingEvery time.Duration
	// StallFloor and StallCeil clamp the stall window, which scales with
	// the lane's own round trip (4× RTT, clamped to 2 s .. 15 s).
	StallFloor, StallCeil time.Duration
	// CloseLinger bounds the drain after a close (3 s).
	CloseLinger time.Duration
}

func (c *Config) frameSize() int {
	if c.FrameSize <= 0 {
		return 16 << 10
	}
	return min(c.FrameSize, maxPayload)
}
func (c *Config) maxInflight() int {
	if c.MaxInflight <= 0 {
		return 1 << 20
	}
	return c.MaxInflight
}
func (c *Config) maxReorder() int {
	if c.MaxReorder <= 0 {
		return 2 << 20
	}
	return max(c.MaxReorder, c.maxInflight())
}
func (c *Config) queuePerLane() int {
	if c.QueuePerLane <= 0 {
		return 256 << 10
	}
	return c.QueuePerLane
}
func (c *Config) pingEvery() time.Duration {
	if c.PingEvery <= 0 {
		return 2 * time.Second
	}
	return c.PingEvery
}
func (c *Config) stallAfter(rtt time.Duration) time.Duration {
	floor, ceil := c.StallFloor, c.StallCeil
	if floor <= 0 {
		floor = 2 * time.Second
	}
	if ceil <= 0 {
		ceil = 15 * time.Second
	}
	if ceil < floor {
		floor, ceil = ceil, floor
	}
	d := 4 * rtt
	if d < floor {
		d = floor
	}
	if d > ceil {
		d = ceil
	}
	return d
}
func (c *Config) closeLinger() time.Duration {
	if c.CloseLinger <= 0 {
		return 3 * time.Second
	}
	return c.CloseLinger
}

// LaneStat is one lane's live state, mirrored into the engine's
// per-resolver session view.
type LaneStat struct {
	Label    string  `json:"label"`
	State    string  `json:"state"` // active | stalled | dead
	RTTMs    int64   `json:"rttMs"`
	AckBps   int64   `json:"ackBps"`
	Inflight int64   `json:"inflight"`
	Share    float64 `json:"share"` // 0..1 of this direction's throughput
}

// StatSink receives per-lane telemetry on every housekeeping tick while
// the session lives. index is the lane's resolver index, stable across
// lanes that never came up.
type StatSink interface {
	ReportBondLane(index int, stat LaneStat)
}

var (
	errSessionClosed = net.ErrClosed
	errLaneDrain     = errors.New("ragnar-bond: every lane is gone")
)

// pending is one sent-but-unacknowledged DATA frame.
type pending struct {
	frame  []byte // full wire frame, shared by every in-flight copy
	start  uint64
	size   int
	laneID int       // lane the newest copy was queued on
	sentAt time.Time // when the newest copy was queued
}

// recvSide reassembles the peer's data direction.
type recvSide struct {
	mu     sync.Mutex
	next   uint64            // next contiguous byte expected
	unseen map[uint64][]byte // out-of-order payloads by start
	held   int               // bytes parked in unseen
	ready  [][]byte          // contiguous payloads awaiting Read
	readyB int               // bytes in ready
	eofSeq uint64
	eof    bool
	err    error
	cap    int
	signal chan struct{}
}

// sendSide tracks this direction's unacknowledged frames.
type sendSide struct {
	mu         sync.Mutex
	next       uint64
	frames     map[uint64]*pending
	unacked    int
	closed     bool // CloseWrite happened
	closeFrame []byte
	err        error
	room       chan struct{}
}

type lane struct {
	id     int // resolver index, used for statistics routing
	label  string
	conn   net.Conn
	data   chan []byte
	ctl    chan []byte
	queued atomic.Int64 // data bytes parked on this lane

	state    atomic.Int32 // laneActive / laneStalled / laneDead
	rttUs    atomic.Int64
	lastPong atomic.Int64 // unix micro of the latest pong
	lastRead atomic.Int64 // unix micro of the latest frame from the peer
	ackAt    atomic.Int64 // unix micro of the latest ack covering this lane
	acked    atomic.Int64 // cumulative acked bytes since the last tick
	ackedAt  atomic.Int64 // window start for the rate estimate
	ackBps   atomic.Int64
}

const (
	laneActive = iota
	laneStalled
	laneDead
)

// session carries one bonded byte stream over one or more lanes. Both
// roles run the same machinery: the client dials its lanes, the daemon
// accepts them.
type session struct {
	cfg Config

	mu    sync.Mutex
	lanes []*lane

	recv recvSide
	send sendSide

	sink   StatSink
	closed atomic.Bool
	done   chan struct{}
	wg     sync.WaitGroup
	ctlSeq atomic.Uint64
	// awaitHello marks a client session: every lane reader consumes the
	// daemon's accept handshake before frame parsing starts.
	awaitHello bool
	// helloOk closes once one lane's accept arrived; helloErr carries a
	// non-bond reply so Dial can fall back quickly. allDead closes when
	// every lane died before any accept arrived.
	helloOk  chan struct{}
	allDead  chan struct{}
	deadMu   sync.Mutex
	helloErr atomic.Value
}

func newSession(cfg Config, sink StatSink) *session {
	s := &session{cfg: cfg, done: make(chan struct{}), sink: sink, helloOk: make(chan struct{}), allDead: make(chan struct{})}
	s.send.room = make(chan struct{}, 1)
	s.send.frames = make(map[uint64]*pending)
	s.recv.signal = make(chan struct{}, 1)
	s.recv.unseen = make(map[uint64][]byte)
	s.recv.cap = cfg.maxReorder()
	return s
}

// addLane registers a live connection as a session lane and takes
// ownership of conn. The handshake must already have been exchanged.
func (s *session) addLane(conn net.Conn, index int, label string) *lane {
	l := &lane{
		id:    index,
		label: label,
		conn:  conn,
		data:  make(chan []byte, max(4, s.cfg.queuePerLane()/max(1, s.cfg.frameSize())+1)),
		ctl:   make(chan []byte, 16),
	}
	now := time.Now().UnixMicro()
	l.lastPong.Store(now)
	l.lastRead.Store(now)
	l.ackAt.Store(now)
	l.ackedAt.Store(now)
	s.mu.Lock()
	s.lanes = append(s.lanes, l)
	s.mu.Unlock()
	s.wg.Add(2)
	go func() { defer s.wg.Done(); s.laneWriter(l) }()
	go func() { defer s.wg.Done(); s.laneReader(l) }()
	return l
}

func (s *session) start() {
	s.wg.Add(1)
	go func() { defer s.wg.Done(); s.housekeep() }()
}

// ---- receive side ----

// deliver stores one received payload and reports the ack state.
func (r *recvSide) deliver(start uint64, payload []byte) (ack uint64, holes []hole, drop bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if start < r.next {
		return r.next, nil, false // already delivered: duplicate
	}
	if _, ok := r.unseen[start]; ok {
		return r.next, nil, false // duplicate copy of a parked frame
	}
	if r.err != nil || (r.eof && start >= r.eofSeq) {
		return r.next, nil, true
	}
	if start != r.next && r.held+len(payload) > r.cap {
		// The peer must not exceed its inflight window; drop and let
		// retransmission recover rather than fail the session.
		return r.next, nil, true
	}
	r.unseen[start] = payload
	r.held += len(payload)
	for {
		chunk, ok := r.unseen[r.next]
		if !ok {
			break
		}
		delete(r.unseen, r.next)
		r.held -= len(chunk)
		r.ready = append(r.ready, chunk)
		r.readyB += len(chunk)
		r.next += uint64(len(chunk))
	}
	if r.eof && r.next > r.eofSeq {
		r.next = r.eofSeq
		r.err = errFrame
	}
	return r.next, holesOf(r), false
}

// holesOf lists the parked out-of-order ranges, earliest first.
func holesOf(r *recvSide) []hole {
	if len(r.unseen) == 0 {
		return nil
	}
	starts := make([]uint64, 0, len(r.unseen))
	for start := range r.unseen {
		starts = append(starts, start)
	}
	sort.Slice(starts, func(i, j int) bool { return starts[i] < starts[j] })
	holes := make([]hole, 0, len(starts))
	for _, start := range starts {
		if n := len(r.unseen[start]); n > 0 {
			holes = append(holes, hole{start: start, count: uint32(n)})
		}
		if len(holes) == maxHoles {
			break
		}
	}
	return holes
}

// readReady drains reassembled bytes without blocking. It returns
// io.EOF once the peer closed and every byte was delivered, a fatal
// error, or (0, nil) when the caller should wait for more frames.
func (s *session) readReady(b []byte) (int, error) {
	s.recv.mu.Lock()
	n := recvFill(&s.recv, b)
	eof := s.recv.eof && s.recv.readyB == 0
	err := s.recv.err
	s.recv.mu.Unlock()
	if n > 0 {
		return n, nil
	}
	if err != nil {
		return 0, err
	}
	if eof {
		return 0, io.EOF
	}
	if s.closed.Load() || s.allLanesDead() {
		// Nothing more can arrive on any lane.
		s.recv.mu.Lock()
		if s.recv.err == nil && !s.recv.eof {
			s.recv.err = io.ErrUnexpectedEOF
		}
		err = s.recv.err
		s.recv.mu.Unlock()
		if err != nil {
			return 0, err
		}
	}
	return 0, nil
}

func recvFill(r *recvSide, b []byte) int {
	total := 0
	for len(b) > 0 && r.readyB > 0 {
		chunk := r.ready[0]
		n := copy(b, chunk)
		total += n
		b = b[n:]
		if n < len(chunk) {
			r.ready[0] = chunk[n:]
			r.readyB -= n
			break
		}
		r.ready = r.ready[1:]
		r.readyB -= len(chunk)
	}
	return total
}

func (s *session) allLanesDead() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.lanes) == 0 {
		return true
	}
	for _, l := range s.lanes {
		if l.state.Load() != laneDead {
			return false
		}
	}
	return true
}

func (s *session) wakeReaders() {
	select {
	case s.recv.signal <- struct{}{}:
	default:
	}
}

// ---- send side ----

// write splits b into frames and queues them across lanes. It returns
// once every frame is queued, like a kernel TCP write. abort, when
// closed, interrupts a blocked writer with a deadline error.
func (s *session) write(b []byte, abort <-chan struct{}) (int, error) {
	total := len(b)
	for len(b) > 0 {
		s.send.mu.Lock()
		for s.send.unacked >= s.cfg.maxInflight() && s.send.err == nil && !s.send.closed {
			s.send.mu.Unlock()
			select {
			case <-s.send.room:
			case <-abort:
				return total - len(b), os.ErrDeadlineExceeded
			case <-s.done:
			}
			s.send.mu.Lock()
			continue
		}
		if s.send.err != nil {
			err := s.send.err
			s.send.mu.Unlock()
			return total - len(b), err
		}
		if s.send.closed {
			s.send.mu.Unlock()
			return total - len(b), errSessionClosed
		}
		n := min(len(b), s.cfg.frameSize())
		start := s.send.next
		s.send.next += uint64(n)
		rec := &pending{frame: encodeData(nil, start, b[:n]), start: start, size: n, sentAt: time.Now()}
		s.send.frames[start] = rec
		s.send.unacked += n
		s.send.mu.Unlock()
		if err := s.enqueueData(rec, -1, abort); err != nil {
			return total - len(b) - n, err
		}
		b = b[n:]
	}
	return total, nil
}

// enqueueData parks the frame on a lane, waiting while every queue is
// full (backpressure). exclude keeps retransmissions off their origin.
func (s *session) enqueueData(rec *pending, exclude int, abort <-chan struct{}) error {
	for {
		l := s.pickLane(exclude)
		if l != nil {
			select {
			case l.data <- rec.frame:
				l.queued.Add(int64(rec.size))
				s.send.mu.Lock()
				rec.laneID = l.id
				rec.sentAt = time.Now()
				s.send.mu.Unlock()
				return nil
			default:
			}
		}
		s.mu.Lock()
		dead := len(s.lanes) == 0
		s.mu.Unlock()
		if dead || s.allLanesDead() {
			s.failSend(errLaneDrain)
			return s.sendErr()
		}
		select {
		case <-s.done:
			err := s.sendErr()
			if err == nil {
				err = errLaneDrain
			}
			return err
		case <-abort:
			return os.ErrDeadlineExceeded
		case <-time.After(time.Millisecond):
		}
	}
}

// pickLane chooses the lane whose queue will drain first: the round
// trip plus the bytes ahead of this frame over the lane's recent
// acknowledged rate. Stalled lanes are heavily penalised but still
// eligible when nothing else exists; lanes whose queue is over the cap
// are skipped entirely.
func (s *session) pickLane(exclude int) *lane {
	s.mu.Lock()
	defer s.mu.Unlock()
	var best *lane
	var bestCost int64
	for _, l := range s.lanes {
		if l.id == exclude || l.state.Load() == laneDead {
			continue
		}
		queued := l.queued.Load()
		if queued >= int64(s.cfg.queuePerLane()) {
			continue
		}
		rate := l.ackBps.Load()
		if rate < 16<<10 {
			rate = 16 << 10
		}
		cost := l.rttUs.Load() + (queued+int64(s.cfg.frameSize()))*1_000_000/rate
		if l.state.Load() == laneStalled {
			cost += s.cfg.stallAfter(time.Duration(l.rttUs.Load())*time.Microsecond).Microseconds() * 4
		}
		if best == nil || cost < bestCost {
			best, bestCost = l, cost
		}
	}
	if best == nil {
		// Every remaining lane is dead or over its queue cap: fall
		// back to the least-queued lane that is not dead.
		for _, l := range s.lanes {
			if l.id == exclude || l.state.Load() == laneDead {
				continue
			}
			if best == nil || l.queued.Load() < best.queued.Load() {
				best = l
			}
		}
	}
	return best
}

// enqueueCtl parks a small control frame, preferring one lane. It never
// blocks: control frames are advisory except for PONG replies, which
// the next PING recovers. Active lanes are preferred so an
// acknowledgement is not parked behind a stalled lane's blocked writer.
func (s *session) enqueueCtl(frame []byte, preferred *lane) bool {
	s.mu.Lock()
	lanes := append([]*lane(nil), s.lanes...)
	s.mu.Unlock()
	try := func(l *lane) bool {
		if l == nil || l.state.Load() != laneActive {
			return false
		}
		select {
		case l.ctl <- frame:
			return true
		default:
			return false
		}
	}
	if preferred != nil && try(preferred) {
		return true
	}
	seq := int(s.ctlSeq.Add(1))
	for i := 0; i < len(lanes); i++ {
		if try(lanes[(seq+i)%len(lanes)]) {
			return true
		}
	}
	// Every active lane's control queue is full: a stalled-but-alive
	// lane is better than dropping the frame.
	for _, l := range lanes {
		if l.state.Load() == laneDead {
			continue
		}
		select {
		case l.ctl <- frame:
			return true
		default:
		}
	}
	return false
}

// processAck frees frames the peer acknowledged and wakes writers.
func (s *session) processAck(ack uint64, holes []hole) {
	s.send.mu.Lock()
	var freed int
	credited := -1
	for start, rec := range s.send.frames {
		if rec.start+uint64(rec.size) <= ack {
			delete(s.send.frames, start)
			s.send.unacked -= rec.size
			freed += rec.size
			credited = rec.laneID
			continue
		}
		for _, h := range holes {
			if h.start <= rec.start && rec.start+uint64(rec.size) <= h.start+uint64(h.count) {
				delete(s.send.frames, start)
				s.send.unacked -= rec.size
				freed += rec.size
				credited = rec.laneID
				break
			}
		}
	}
	s.wakeWriters()
	s.send.mu.Unlock()
	if freed > 0 && credited >= 0 {
		s.mu.Lock()
		var l *lane
		for _, cand := range s.lanes {
			if cand.id == credited {
				l = cand
				break
			}
		}
		s.mu.Unlock()
		if l != nil {
			l.acked.Add(int64(freed))
			l.ackAt.Store(time.Now().UnixMicro())
		}
	}
}

func (s *session) wakeWriters() {
	select {
	case s.send.room <- struct{}{}:
	default:
	}
}

func (s *session) sendErr() error {
	s.send.mu.Lock()
	defer s.send.mu.Unlock()
	return s.send.err
}

// closeWrite half-closes this direction: the peer sees EOF once every
// queued byte has been delivered.
func (s *session) closeWrite() {
	s.send.mu.Lock()
	if s.send.closed {
		s.send.mu.Unlock()
		return
	}
	s.send.closed = true
	final := s.send.next
	s.send.closeFrame = encodeClose(nil, final)
	frame := s.send.closeFrame
	s.wakeWriters()
	s.send.mu.Unlock()
	s.mu.Lock()
	lanes := append([]*lane(nil), s.lanes...)
	s.mu.Unlock()
	for _, l := range lanes {
		if l.state.Load() == laneDead {
			continue
		}
		select {
		case l.ctl <- frame:
		default:
		}
	}
}

// drain waits until this direction is fully acknowledged or the linger
// expires.
func (s *session) drain(after time.Duration) {
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	deadline := time.NewTimer(after)
	defer deadline.Stop()
	for {
		s.send.mu.Lock()
		done := s.send.closed && s.send.unacked == 0
		s.send.mu.Unlock()
		if done {
			return
		}
		select {
		case <-deadline.C:
			return
		case <-s.done:
			return
		case <-tick.C:
		}
	}
}

// failSend aborts this direction; pending Writes return err.
func (s *session) failSend(err error) {
	s.send.mu.Lock()
	if s.send.err == nil {
		s.send.err = err
	}
	s.wakeWriters()
	s.send.mu.Unlock()
	s.wakeReaders()
}

// teardown closes the session: lane connections, goroutines, readers.
func (s *session) teardown() {
	if !s.closed.CompareAndSwap(false, true) {
		return
	}
	close(s.done)
	s.mu.Lock()
	lanes := append([]*lane(nil), s.lanes...)
	s.mu.Unlock()
	for _, l := range lanes {
		l.conn.Close()
		l.state.Store(laneDead)
		l.queued.Store(0)
	}
	s.failSend(errSessionClosed)
	s.recv.mu.Lock()
	if s.recv.err == nil {
		s.recv.err = errSessionClosed
	}
	s.recv.mu.Unlock()
	s.wakeReaders()
}

// laneDead marks one lane gone and retransmits its unacknowledged frames
// on the remaining lanes. The receiver deduplicates, so a frame that
// actually arrived is harmless; only the bandwidth is spent again.
func (s *session) laneDead(l *lane) {
	if l.state.Swap(laneDead) == laneDead {
		return
	}
	l.queued.Store(0)
	l.conn.Close()
	s.retransmitFrom(l)
	if s.allLanesDead() {
		s.failSend(errLaneDrain)
		s.recv.mu.Lock()
		if s.recv.err == nil && !s.recv.eof {
			s.recv.err = io.ErrUnexpectedEOF
		}
		s.recv.mu.Unlock()
		s.allDeadOnce()
	}
	s.wakeReaders()
}

// allDeadOnce wakes Dial when every lane died during handshaking.
func (s *session) allDeadOnce() {
	s.deadMu.Lock()
	select {
	case <-s.allDead:
	default:
		close(s.allDead)
	}
	s.deadMu.Unlock()
}

// retransmitFrom moves the frames last queued on one lane to the others.
func (s *session) retransmitFrom(from *lane) {
	s.send.mu.Lock()
	var move []*pending
	for _, rec := range s.send.frames {
		if rec.laneID == from.id {
			move = append(move, rec)
		}
	}
	frame, sent := s.send.closeFrame, s.send.closed
	s.send.mu.Unlock()
	for _, rec := range move {
		_ = s.enqueueData(rec, from.id, nil)
	}
	if sent {
		s.mu.Lock()
		lanes := append([]*lane(nil), s.lanes...)
		s.mu.Unlock()
		for _, l := range lanes {
			if l.id != from.id && l.state.Load() != laneDead {
				select {
				case l.ctl <- frame:
				default:
				}
			}
		}
	}
}

// ---- lane goroutines ----

func (s *session) laneWriter(l *lane) {
	for {
		var frame []byte
		var data bool
		select {
		case <-s.done:
			return
		case frame = <-l.ctl:
		case frame = <-l.data:
			data = true
		}
		if data {
			l.queued.Add(-int64(len(frame) - 13))
		}
		l.conn.SetWriteDeadline(time.Now().Add(5 * time.Minute))
		if _, err := l.conn.Write(frame); err != nil {
			s.laneDead(l)
			return
		}
	}
}

func (s *session) laneReader(l *lane) {
	defer s.laneDead(l)
	if s.awaitHello {
		if err := readServerHello(l.conn); err != nil {
			if s.helloErr.Load() == nil {
				s.helloErr.Store(err)
			}
			return
		}
		s.helloArrived()
	}
	for {
		fr, err := readFrame(l.conn)
		if err != nil {
			return
		}
		l.lastRead.Store(time.Now().UnixMicro())
		switch fr.kind {
		case frameData:
			ack, holes, drop := s.recv.deliver(fr.seq, fr.payload)
			s.wakeReaders()
			if !drop || len(holes) > 0 || ack > 0 {
				s.enqueueCtl(encodeAck(nil, ack, holes), nil)
			}
		case frameAck:
			s.processAck(fr.seq, fr.holes)
		case frameClose:
			s.recv.mu.Lock()
			s.recv.eof, s.recv.eofSeq = true, fr.seq
			if s.recv.next > fr.seq {
				s.recv.err = errFrame
			}
			s.recv.mu.Unlock()
			s.wakeReaders()
		case framePing:
			s.enqueueCtl(encodePingPong(nil, framePong, fr.seq), l)
		case framePong:
			now := time.Now()
			l.lastPong.Store(now.UnixMicro())
			if rtt := now.UnixMicro() - int64(fr.seq); rtt >= 0 {
				for {
					old := l.rttUs.Load()
					updated := rtt
					if old != 0 {
						updated = (old*7 + rtt) / 8
					}
					if l.rttUs.CompareAndSwap(old, updated) {
						break
					}
				}
			}
		}
	}
}

func binary64(b []byte) uint64 {
	return uint64(b[0])<<56 | uint64(b[1])<<48 | uint64(b[2])<<40 | uint64(b[3])<<32 | uint64(b[4])<<24 | uint64(b[5])<<16 | uint64(b[6])<<8 | uint64(b[7])
}
func binary32(b []byte) uint32 {
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

// ---- housekeeping ----

// housekeep pings lanes, detects stalls, estimates per-lane rates,
// retransmits around stalled lanes and reports statistics until the
// session ends.
func (s *session) housekeep() {
	tick := time.NewTicker(s.cfg.pingEvery())
	defer tick.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-tick.C:
		}
		now := time.Now()
		s.mu.Lock()
		lanes := append([]*lane(nil), s.lanes...)
		s.mu.Unlock()

		// Stall detection from each lane's own progress evidence.
		for _, l := range lanes {
			if l.state.Load() == laneDead {
				continue
			}
			rtt := time.Duration(l.rttUs.Load()) * time.Microsecond
			stallAfter := s.cfg.stallAfter(rtt).Microseconds()
			last := max(l.lastPong.Load(), l.lastRead.Load(), l.ackAt.Load())
			idle := now.UnixMicro() - last
			if idle > stallAfter {
				if l.state.CompareAndSwap(laneActive, laneStalled) {
					s.retransmitFrom(l)
				}
			} else if l.state.CompareAndSwap(laneStalled, laneActive) {
				// Recovered: nothing else to do.
			}
		}

		// Per-lane ping and rate estimate.
		totalBps := int64(0)
		for _, l := range lanes {
			if l.state.Load() != laneDead {
				s.enqueueCtl(encodePingPong(nil, framePing, uint64(now.UnixMicro())), l)
			}
			at, acked := l.ackedAt.Swap(now.UnixMicro()), l.acked.Swap(0)
			elapsed := max(now.UnixMicro()-at, 1)
			instant := acked * 1_000_000 / elapsed
			for {
				old := l.ackBps.Load()
				updated := instant
				if old > 0 {
					updated = (old*3 + instant) / 4
				}
				if l.ackBps.CompareAndSwap(old, updated) {
					break
				}
			}
			if l.state.Load() != laneDead {
				totalBps += l.ackBps.Load()
			}
		}

		// Retransmit frames still unacknowledged on stalled lanes.
		s.send.mu.Lock()
		var resend []*pending
		for _, rec := range s.send.frames {
			owner := s.laneByID(rec.laneID)
			if owner != nil && owner.state.Load() == laneStalled && now.Sub(rec.sentAt) > s.cfg.stallAfter(time.Duration(owner.rttUs.Load())*time.Microsecond)/2 {
				resend = append(resend, rec)
			}
		}
		s.send.mu.Unlock()
		for _, rec := range resend {
			_ = s.enqueueData(rec, rec.laneID, nil)
		}

		// Report per-lane statistics.
		if s.sink != nil {
			s.send.mu.Lock()
			inflight := make(map[int]int64)
			for _, rec := range s.send.frames {
				inflight[rec.laneID] += int64(rec.size)
			}
			s.send.mu.Unlock()
			for _, l := range lanes {
				state := "active"
				switch l.state.Load() {
				case laneDead:
					state = "dead"
				case laneStalled:
					state = "stalled"
				}
				share := 0.0
				if totalBps > 0 {
					share = float64(l.ackBps.Load()) / float64(totalBps)
				}
				s.sink.ReportBondLane(l.id, LaneStat{
					Label:    l.label,
					State:    state,
					RTTMs:    l.rttUs.Load() / 1000,
					AckBps:   l.ackBps.Load(),
					Inflight: inflight[l.id],
					Share:    share,
				})
			}
		}
	}
}

func (s *session) laneByID(id int) *lane {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range s.lanes {
		if l.id == id {
			return l
		}
	}
	return nil
}

// nextLaneIndex hands the next joining lane a fresh stats index.
func (s *session) nextLaneIndex() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	index := 0
	for _, l := range s.lanes {
		if l.id >= index {
			index = l.id + 1
		}
	}
	return index
}

// helloArrived records that the daemon accepted at least one lane.
func (s *session) helloArrived() {
	select {
	case <-s.helloOk:
	default:
		close(s.helloOk)
	}
}

// errHello reports the first non-bond reply seen while handshaking.
func (s *session) errHello() error {
	if v, ok := s.helloErr.Load().(error); ok {
		return v
	}
	return nil
}
