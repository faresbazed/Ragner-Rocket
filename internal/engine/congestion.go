package engine

import "time"

// windowSample is one lane's latest KCP queue signal from the patched
// dnstt-client ("kcp window N (srtt Xms, baseline Yms)") plus whether the
// lane recently failed a dial or probe.
type windowSample struct {
	srtt, base int64
	at         time.Time
	stalled    bool
}

const (
	// congestionHold is how long queue inflation must persist across lanes
	// before the pool starts throttling.
	congestionHold = 10 * time.Second
	// congestionCalm is how long the path must stay quiet before the pool
	// restores normal waking and keepalives.
	congestionCalm = 15 * time.Second
	// windowFreshFor bounds how long a KCP window log line is evidence.
	windowFreshFor = 20 * time.Second
	checkEvery     = 5 * time.Second
)

// congestionTracker decides when a single resolver shows sustained queue
// inflation across lanes. While congested the pool stops waking extra lanes
// and drops idle-lane keepalives; it restores by itself once RTT recovers.
type congestionTracker struct {
	inflatedSince time.Time
	calmSince     time.Time
	congested     bool
}

func (t *congestionTracker) evaluate(now time.Time, samples []windowSample) bool {
	observed, inflated := 0, 0
	for _, s := range samples {
		fresh := !s.at.IsZero() && now.Sub(s.at) <= windowFreshFor
		if !fresh && !s.stalled {
			continue
		}
		observed++
		// Inflated means the smoothed RTT is more than twice its baseline
		// (and at least 100 ms above it), or the lane just failed.
		if s.stalled || s.base > 0 && s.srtt > s.base*2 && s.srtt > s.base+100 {
			inflated++
		}
	}
	bad := observed > 0 && inflated > 0 && inflated*2 >= observed
	switch {
	case bad:
		t.calmSince = time.Time{}
		if t.inflatedSince.IsZero() {
			t.inflatedSince = now
		}
		if now.Sub(t.inflatedSince) >= congestionHold {
			t.congested = true
		}
	case t.congested:
		if t.calmSince.IsZero() {
			t.calmSince = now
		}
		if now.Sub(t.calmSince) >= congestionCalm {
			t.congested, t.inflatedSince, t.calmSince = false, time.Time{}, time.Time{}
		}
	default:
		t.inflatedSince = time.Time{}
	}
	return t.congested
}

// windowSample snapshots this session's lane telemetry.
func (s *session) windowSample() windowSample {
	sample := windowSample{stalled: s.stall() > 0}
	if l := s.lane.Load(); l != nil {
		if at := l.srttAt.Load(); at > 0 {
			sample.at = time.Unix(0, at)
			sample.srtt, sample.base = l.srttMs.Load(), l.baseMs.Load()
		}
	}
	return sample
}

// watchCongestion feeds the pool's lanes into the congestion tracker until
// the run stops.
func (r *Run) watchCongestion() {
	ticker := time.NewTicker(checkEvery)
	defer ticker.Stop()
	tracker := &congestionTracker{}
	samples := make([]windowSample, 0, len(r.lanes))
	for {
		select {
		case <-r.Done():
			return
		case now := <-ticker.C:
			samples = samples[:0]
			for _, s := range r.lanes {
				samples = append(samples, s.windowSample())
			}
			r.congested.Store(tracker.evaluate(now, samples))
		}
	}
}
