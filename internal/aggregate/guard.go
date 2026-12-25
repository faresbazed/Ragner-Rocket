package aggregate

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"
)

// Priority marks a stream as a DNS lookup path (name resolution). The pool
// keeps those lookups off lanes that are busy with bulk downloads and lets
// them through the per-host connection gate.
type priorityKey struct{}

// WithPriority marks ctx as carrying a DNS priority stream.
func WithPriority(ctx context.Context) context.Context {
	return context.WithValue(ctx, priorityKey{}, true)
}

// PriorityOf reports whether ctx was marked with WithPriority.
func PriorityOf(ctx context.Context) bool {
	ok, _ := ctx.Value(priorityKey{}).(bool)
	return ok
}

// dnsHosts are the DoH endpoints the Windows and Android resolvers dial, plus
// the public DNS providers common apps use over HTTPS. Port 53 is always
// handled as DNS too.
var dnsHosts = map[string]bool{
	"1.1.1.1": true, "1.0.0.1": true, "cloudflare-dns.com": true, "one.one.one.one": true,
	"8.8.8.8": true, "8.8.4.4": true, "dns.google": true,
	"9.9.9.9": true, "149.112.112.112": true, "dns.quad9.net": true,
	"208.67.222.222": true, "208.67.220.220": true, "dns.opendns.com": true,
}

// isDNSFlow reports whether a destination is a DNS lookup path: plain DNS on
// port 53 or one of the DoH resolvers. Those streams are tiny but every page
// load waits on them, so they bypass the per-host gate and get priority on the
// least loaded lane.
func isDNSFlow(address string) bool {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	switch port {
	case "53":
		return true
	case "443":
		return dnsHosts[strings.Trim(strings.ToLower(host), "[]")]
	}
	return false
}

// bypassHost reports whether a destination is local control traffic that must
// never wait behind the per-host connection gate.
func bypassHost(host, port string) bool {
	if port == "53" {
		return true
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// perHostDefault is how many TCP streams one application destination may hold
// at once. Browsers and download managers open dozens of streams to one host;
// on a DNS tunnel those tiny stalled streams starve every other flow on the
// lane, so the rest wait in a FIFO queue.
const perHostDefault = 8

type gateWaiter struct {
	ch      chan struct{}
	granted bool
}

// hostGate caps concurrent streams per destination host with a FIFO queue.
type hostGate struct {
	limit  int
	mu     sync.Mutex
	active map[string]int
	queues map[string][]*gateWaiter
}

func newHostGate(limit int) *hostGate {
	return &hostGate{limit: limit, active: map[string]int{}, queues: map[string][]*gateWaiter{}}
}

// acquire reserves a slot for host and returns the function that releases it.
// Waiters are served in arrival order.
func (g *hostGate) acquire(ctx context.Context, host string) (func(), error) {
	g.mu.Lock()
	if g.active[host] < g.limit && len(g.queues[host]) == 0 {
		g.active[host]++
		g.mu.Unlock()
		return func() { g.release(host) }, nil
	}
	w := &gateWaiter{ch: make(chan struct{}, 1)}
	g.queues[host] = append(g.queues[host], w)
	g.mu.Unlock()
	select {
	case <-w.ch:
		return func() { g.release(host) }, nil
	case <-ctx.Done():
		g.mu.Lock()
		if w.granted {
			// The slot was handed to us as we gave up: pass it on.
			g.mu.Unlock()
			g.release(host)
		} else {
			q := g.queues[host]
			for i, other := range q {
				if other == w {
					g.queues[host] = append(q[:i], q[i+1:]...)
					break
				}
			}
			if len(g.queues[host]) == 0 {
				delete(g.queues, host)
			}
			g.mu.Unlock()
		}
		return nil, ctx.Err()
	}
}

func (g *hostGate) release(host string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if q := g.queues[host]; len(q) > 0 {
		w := q[0]
		if len(q) == 1 {
			delete(g.queues, host)
		} else {
			g.queues[host] = q[1:]
		}
		w.granted = true
		w.ch <- struct{}{}
		return
	}
	if g.active[host] <= 1 {
		delete(g.active, host)
	} else {
		g.active[host]--
	}
}

// gate returns the server's per-host gate, creating it on first use. A
// negative HostLimit turns the gate off.
func (s *Server) gate() *hostGate {
	s.gateOnce.Do(func() {
		limit := s.HostLimit
		switch {
		case limit < 0:
			limit = 0
		case limit == 0:
			limit = perHostDefault
		}
		if limit > 0 {
			s.hostGate = newHostGate(limit)
		}
	})
	return s.hostGate
}

// Tunables for the pre-first-byte stall watchdog and its replay buffer. Tests
// shorten them; production uses the defaults.
var (
	// preFirstByte is how long a new stream waits for its first downstream
	// byte after the client has sent data.
	preFirstByte = 800 * time.Millisecond
	// maxPreFirstByte bounds the scaled watchdog on high-RTT DNS tunnels.
	maxPreFirstByte = 4 * time.Second
	// stallAttempts is the number of lanes one stream may try before the
	// first response byte arrives.
	stallAttempts = 3
	// maxReplayBytes caps the client bytes kept for a retry. Larger uploads
	// stop being replayable and the stream continues normally on its lane.
	maxReplayBytes = 256 * 1024
)

// watchdogDelay scales the 800 ms pre-first-byte watchdog for slow lanes: if
// the lane's baseline RTT is already over 400 ms (a SlowDNS resolver), the
// wait becomes at least two round trips so a slow tunnel is not mistaken for
// a stalled one.
func watchdogDelay(l Lane) time.Duration {
	d := preFirstByte
	if l.Latency != nil {
		if rtt := l.Latency(); rtt > int64(preFirstByte/2/time.Millisecond) {
			scaled := time.Duration(rtt) * 2 * time.Millisecond
			if scaled > d {
				d = scaled
			}
			if d > maxPreFirstByte {
				d = maxPreFirstByte
			}
		}
	}
	return d
}
