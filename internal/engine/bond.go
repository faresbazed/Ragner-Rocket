package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/faresbazed/Ragner-Rocket/internal/aggregate"
	"github.com/faresbazed/Ragner-Rocket/internal/bond"
)

// bondLanes owns one dnstt-client process per configured resolver, each
// carrying an independent DNS path, and the state the pool needs to
// stripe one stream across them.
type bondLanes struct {
	endpoints []string
	labels    []string
	kcp       []*kcpCell
	collector *bondCollector
}

// kcpCell mirrors the patched dnstt-client's KCP telemetry for one
// resolver instance ("kcp window N (srtt Xms, baseline Yms)").
type kcpCell struct {
	srttMs, baseMs, at atomic.Int64
}

// bondCollector merges per-resolver reports from every live bond
// session into the snapshot the session view shows.
type bondCollector struct {
	mu     sync.Mutex
	acc    []bondAcc
	kcp    []*kcpCell
	labels []string
	snap   atomic.Pointer[[]bond.LaneStat]
}

type bondAcc struct {
	active, stalled, dead int
	rttMinMs              int64
	bps                   int64
	reports               int
}

func newBondCollector(labels []string, kcp []*kcpCell) *bondCollector {
	c := &bondCollector{labels: labels, kcp: kcp, acc: make([]bondAcc, len(labels))}
	empty := make([]bond.LaneStat, len(labels))
	for i, l := range labels {
		empty[i] = bond.LaneStat{Label: l, State: "idle"}
	}
	c.snap.Store(&empty)
	return c
}

// ReportBondLane merges one session's lane report into the window.
func (c *bondCollector) ReportBondLane(index int, st bond.LaneStat) {
	if index < 0 || index >= len(c.acc) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	a := &c.acc[index]
	switch st.State {
	case "active":
		a.active++
	case "stalled":
		a.stalled++
	case "dead":
		a.dead++
	}
	if st.RTTMs > 0 && (a.rttMinMs == 0 || st.RTTMs < a.rttMinMs) {
		a.rttMinMs = st.RTTMs
	}
	a.bps += st.AckBps
	a.reports++
}

// watch snapshots and resets the accumulator once a second. Sessions
// report on their own housekeeping tick, so the window holds about one
// round of reports.
func (c *bondCollector) watch(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			c.mu.Lock()
			snap := make([]bond.LaneStat, len(c.acc))
			total := int64(0)
			for i := range c.acc {
				if c.acc[i].bps > 0 {
					total += c.acc[i].bps
				}
			}
			for i := range c.acc {
				a := &c.acc[i]
				st := bond.LaneStat{Label: c.labels[i], AckBps: a.bps, RTTMs: a.rttMinMs}
				switch {
				case a.active > 0:
					st.State = "active"
				case a.stalled > 0:
					st.State = "stalled"
				case a.dead > 0:
					st.State = "dead"
				default:
					st.State = "idle"
				}
				// With no session report this window, the KCP
				// telemetry of the instance is still live state.
				if st.RTTMs == 0 && c.kcp[i] != nil {
					if rtt := c.kcp[i].srttMs.Load(); rtt > 0 {
						st.RTTMs = rtt
					}
				}
				if total > 0 && a.bps > 0 {
					st.Share = float64(a.bps) / float64(total)
				}
				snap[i] = st
				*a = bondAcc{}
			}
			c.mu.Unlock()
			c.snap.Store(&snap)
		}
	}
}

// stats returns the last published per-resolver snapshot.
func (c *bondCollector) stats() []bond.LaneStat {
	if s := c.snap.Load(); s != nil {
		return *s
	}
	return nil
}

// observeKCPFor records one instance's KCP window line.
func (r *laneRun) observeKCPFor(cell *kcpCell, line string) {
	i := strings.Index(line, "kcp window ")
	if i < 0 {
		return
	}
	var window, srtt, base int
	if n, err := fmt.Sscanf(line[i:], "kcp window %d (srtt %dms, baseline %dms)", &window, &srtt, &base); err != nil || n != 3 {
		return
	}
	cell.srttMs.Store(int64(srtt))
	cell.baseMs.Store(int64(base))
	cell.at.Store(time.Now().UnixNano())
	// The lane's own latency fallback is the fastest resolver.
	if prev := r.srttMs.Load(); prev == 0 || int64(srtt) < prev {
		r.srttMs.Store(int64(srtt))
		r.baseMs.Store(int64(base))
		r.srttAt.Store(time.Now().UnixNano())
	}
}

// resolverArgsFor builds the single-resolver flags for one bond lane's
// dnstt-client: every instance carries exactly one DNS path so the
// lanes stay independent.
func resolverArgsFor(res resolver) []string {
	if res.flag == "-doh" {
		return []string{"-doh", res.address}
	}
	return []string{"-udp", res.address}
}

// bondLabels names the resolvers for the session statistics.
func bondLabels(resolvers []resolver) []string {
	labels := make([]string, len(resolvers))
	for i, res := range resolvers {
		labels[i] = res.display()
	}
	return labels
}

// openBondLanes starts one dnstt-client per resolver and proves the
// server's ragnar-bond is reachable before the session commits to the
// bonded path. A failed probe marks the run so the pool falls back to
// the Phase 2 pooled resolver list without trying again this run.
func (r *laneRun) openBondLanes(ctx context.Context, q plan, noBond *atomic.Bool) (*bondLanes, error) {
	resolvers := q.resolvers
	instanceCtx, cancel := context.WithCancel(r.ctx)
	// On every failure the instances die with this cancel; once the
	// lanes are up they live with the lane scope, which is their
	// parent.
	committed := false
	defer func() {
		if !committed {
			cancel()
		}
	}()
	launch := func(i int, ring *ring) (string, error) {
		args := append(resolverArgsFor(resolvers[i]), "-pubkey", q.Pubkey, q.NS, "")
		return r.launchRing(instanceCtx, "dnstt-client", func(port int) ([]string, []byte) {
			args[len(args)-1] = local(port)
			return args, nil
		}, false, ring)
	}
	cells := make([]*kcpCell, len(resolvers))
	rings := make([]*ring, len(resolvers))
	for i := range resolvers {
		cells[i] = &kcpCell{}
		cell := cells[i]
		rings[i] = &ring{}
		rings[i].onLine = func(line string) { r.observeKCPFor(cell, line) }
	}
	collector := newBondCollector(bondLabels(resolvers), cells)
	// Instance 0 doubles as the support probe: its lane is the one that
	// carries the bond handshake to the panel's daemon.
	ep, err := launch(0, rings[0])
	if err != nil {
		return nil, err
	}
	probeCtx, probeCancel := context.WithTimeout(ctx, 6*time.Second)
	probeErr := bond.Probe(probeCtx, ep, 6*time.Second)
	probeCancel()
	if probeErr != nil {
		// An un-upgraded server must not break the connection: tear
		// the instances down and let the caller fall back to the
		// Phase 2 pooled path, which stripes queries across every
		// resolver inside one client.
		noBond.Store(true)
		return nil, nil
	}
	b := &bondLanes{endpoints: []string{ep}, labels: bondLabels(resolvers), kcp: cells, collector: collector}
	for i := 1; i < len(resolvers); i++ {
		ep, err := launch(i, rings[i])
		if err != nil {
			return nil, err
		}
		b.endpoints = append(b.endpoints, ep)
	}
	committed = true
	r.watch(func() { collector.watch(instanceCtx) })
	return b, nil
}

// bondDialer turns the lanes into one striped stream: every connection
// the transport above opens becomes one bond session across all
// resolvers.
func (r *laneRun) bondDialer(b *bondLanes) aggregate.Dial {
	return func(ctx context.Context, _ string) (net.Conn, error) {
		return bond.Dial(ctx, bond.ClientConfig{
			Endpoints: b.endpoints,
			Labels:    b.labels,
			Verified:  true,
			Sink:      b.collector,
		})
	}
}

// bondBridge reserves the fixed-destination loopback listener the
// direct Xray relay dials instead of a single dnstt-client: every
// relayed connection is striped across all resolvers.
func (r *laneRun) bondBridge(b *bondLanes) (string, error) {
	ln, err := listen(0)
	if err != nil {
		return "", errors.New("cannot reserve a bond bridge port")
	}
	dial := r.bondDialer(b)
	r.watch(func() { aggregate.Forward(r.ctx, ln, dial, "ragnar-bond") })
	return ln.Addr().String(), nil
}
