package bond

import (
	"net"
	"os"
	"sync"
	"time"
)

// Conn is the bonded byte stream: a net.Conn striped over the session's
// lanes. Writes return once the frames are queued (TCP-like), reads
// deliver reassembled contiguous bytes, CloseWrite half-closes this
// direction and Close tears the session down after a short drain.
type Conn struct {
	sess *session

	readDeadline  deadline
	writeDeadline deadline

	closeOnce sync.Once
}

func newConn(s *session) *Conn { return &Conn{sess: s} }

func (c *Conn) Read(b []byte) (int, error) {
	for {
		n, err := c.sess.readReady(b)
		if n > 0 || err != nil {
			return n, err
		}
		select {
		case <-c.readDeadline.wait():
			return 0, os.ErrDeadlineExceeded
		case <-c.sess.done:
		case <-c.sess.recv.signal:
		}
	}
}

func (c *Conn) Write(b []byte) (int, error) {
	return c.sess.write(b, c.writeDeadline.wait())
}

func (c *Conn) CloseWrite() error {
	c.sess.closeWrite()
	return nil
}

// Close half-closes this direction and tears the session down after a
// drain, without blocking the caller.
func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		c.sess.closeWrite()
		go func() {
			// The floor is the configured linger; the tail may take
			// longer to acknowledge, bounded so a stuck peer cannot
			// hold the teardown forever.
			c.sess.drain(c.sess.cfg.closeLinger(), 30*time.Second)
			c.sess.teardown()
		}()
	})
	return nil
}

// wait tears the session down and blocks until its goroutines finish.
// Used by tests; production code relies on teardown closing lanes.
func (c *Conn) wait() {
	c.sess.teardown()
	c.sess.wg.Wait()
}

func (c *Conn) LocalAddr() net.Addr  { return bondAddr{} }
func (c *Conn) RemoteAddr() net.Addr { return bondAddr{} }

func (c *Conn) SetDeadline(t time.Time) error {
	c.readDeadline.set(t)
	c.writeDeadline.set(t)
	return nil
}
func (c *Conn) SetReadDeadline(t time.Time) error {
	c.readDeadline.set(t)
	return nil
}
func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.writeDeadline.set(t)
	return nil
}

// LaneStats snapshots the lanes' current state and round trips.
func (c *Conn) LaneStats() []LaneStat {
	s := c.sess
	s.mu.Lock()
	lanes := append([]*lane(nil), s.lanes...)
	s.mu.Unlock()
	stats := make([]LaneStat, 0, len(lanes))
	for _, l := range lanes {
		state := "active"
		switch l.state.Load() {
		case laneDead:
			state = "dead"
		case laneStalled:
			state = "stalled"
		}
		stats = append(stats, LaneStat{Label: l.label, State: state, RTTMs: l.rttUs.Load() / 1000, AckBps: l.ackBps.Load()})
	}
	return stats
}

type bondAddr struct{}

func (bondAddr) Network() string { return "ragnar-bond" }
func (bondAddr) String() string  { return "ragnar-bond" }

// deadline is a resettable one-shot channel that closes at time t.
type deadline struct {
	mu    sync.Mutex
	timer *time.Timer
	ch    chan struct{}
}

func (d *deadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	if d.ch != nil {
		select {
		case <-d.ch:
		default:
			close(d.ch)
		}
	}
	if t.IsZero() {
		d.ch = nil
		return
	}
	ch := make(chan struct{})
	d.ch = ch
	delay := time.Until(t)
	if delay <= 0 {
		close(ch)
		return
	}
	d.timer = time.AfterFunc(delay, func() { close(ch) })
}

func (d *deadline) wait() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ch == nil {
		return neverCh
	}
	return d.ch
}

// neverCh never fires: it stands in for "no deadline set".
var neverCh = make(chan struct{})
