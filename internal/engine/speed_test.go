package engine

import (
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/faresbazed/Ragner-Rocket/internal/aggregate"
)

// SlowDNS gives every session its own DNS tunnel, so Xray muxing must be off
// there even when a saved profile still says mux:true; a direct Xray link
// keeps the old mux behaviour.
func TestSlowDNSDisablesMux(t *testing.T) {
	link := "vless://" + id + "@fares.cc.cd:443?security=tls&type=ws&path=/ragnar-vless&host=fares.cc.cd&sni=fares.cc.cd"
	p := Profile{Mode: "slowdns-xray", Sessions: 4, Link: link, Mux: true, NS: "ns.example.org", Resolver: "1.1.1.1", Pubkey: strings.Repeat("a", 64)}
	q, err := prepare(p)
	if err != nil {
		t.Fatal(err)
	}
	if q.Sessions != 4 || q.peer.mux != 0 || q.Mux {
		t.Fatalf("SlowDNS mux was not disabled: sessions=%d peer.mux=%d mux=%v", q.Sessions, q.peer.mux, q.Mux)
	}
	cfg := q.peer.config(34001, "127.0.0.1:34002", false)
	if bytes.Contains(cfg, []byte(`"mux"`)) {
		t.Fatalf("mux is still in the SlowDNS outbound: %s", cfg)
	}
	validateXray(t, "slowdns-nomux", cfg)

	plain, err := prepare(Profile{Mode: "xray", Sessions: 4, Link: link, Mux: true})
	if err != nil {
		t.Fatal(err)
	}
	if plain.Sessions != 1 || plain.peer.mux != 4 {
		t.Fatalf("direct Xray mux was changed: sessions=%d peer.mux=%d", plain.Sessions, plain.peer.mux)
	}
}

// Four concurrent streams on four sessions must not pile onto one lane the
// way they did when only already-connected streams were counted.
func TestConcurrentStreamsSpreadAcrossLanes(t *testing.T) {
	f := newSSHLaneServer(t)
	p := f.profile(t, 4)
	r := run(t, p)

	const streams = 4
	var wg sync.WaitGroup
	ids := make(chan byte, streams)
	errs := make(chan error, streams)
	ready := make(chan net.Conn, streams)
	for range streams {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			c, err := aggregate.SOCKS(aggregate.Direct, local(p.Port), "", "")(ctx, "example.invalid:443")
			if err != nil {
				errs <- err
				return
			}
			ready <- c
		}()
	}
	// Read from every stream only after all four dials were started, so the
	// streams overlap before any lane counts an established stream.
	wg.Wait()
	close(ready)
	close(errs)
	for err := range errs {
		t.Fatalf("dial failed: %v", err)
	}
	for c := range ready {
		c.SetDeadline(time.Now().Add(5 * time.Second))
		var b [1]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			c.Close()
			t.Fatalf("stream response: %v", err)
		}
		ids <- b[0]
		c.Close()
	}
	close(ids)
	distinct := map[byte]int{}
	for id := range ids {
		distinct[id]++
	}
	if len(distinct) < 2 {
		t.Fatalf("all %d concurrent streams used the same lane: %v", streams, distinct)
	}
	t.Logf("concurrent streams used %d lanes: %v", len(distinct), distinct)
	if st := r.Stats(); st.Online < 2 {
		t.Fatalf("online lanes did not grow for parallel streams: %+v", st)
	}
}

// DNS lookups are marked priority so the pool keeps them off busy lanes.
func TestDNSStreamsArePriority(t *testing.T) {
	f := newSSHLaneServer(t)
	p := f.profile(t, 2)
	r := run(t, p)
	c := dial(t, p.Port, "1.1.1.1:443")
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	var b [1]byte
	if _, err := io.ReadFull(c, b[:]); err != nil {
		t.Fatal(err)
	}
	total := int64(0)
	for _, s := range r.lanes {
		total += s.priority.Load()
	}
	if total != 1 {
		t.Fatalf("DNS stream priority counters = %d, want 1", total)
	}
	c.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		total = 0
		for _, s := range r.lanes {
			total += s.priority.Load()
		}
		if total == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("DNS stream priority was not released")
}

// Several resolvers are pooled inside one dnstt-client; a single resolver
// keeps the plain one-resolver arguments.
func TestResolverPooling(t *testing.T) {
	list, err := parseResolvers("1.1.1.1, 8.8.8.8, https://doh.example.org/dns-query", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 {
		t.Fatalf("parsed %d resolvers", len(list))
	}
	// Newline-separated lists work too.
	nl, err := parseResolvers("1.1.1.1\n8.8.8.8", true)
	if err != nil || len(nl) != 2 {
		t.Fatalf("newline resolvers: %v %v", nl, err)
	}
	q := plan{Profile: Profile{Mode: "slowdns"}, dns: true, resolvers: list}
	args := strings.Join(resolverArgs(q), " ")
	if !strings.Contains(args, "-udp 1.1.1.1:53,8.8.8.8:53") || !strings.Contains(args, "-doh https://doh.example.org/dns-query") {
		t.Fatalf("pooled resolver args = %q", args)
	}
	lane, label := q.forSession(0)
	if lane.Resolver != list[0].address || !strings.Contains(label, "+2") {
		t.Fatalf("pooled session label = %q (%q)", label, lane.Resolver)
	}
	// One resolver: zero-overhead single path, and Slipstream still rotates.
	single := plan{Profile: Profile{Mode: "slowdns"}, dns: true, resolvers: list[:1]}
	if got := resolverArgs(single); len(got) != 2 || got[0] != "-udp" || got[1] != "1.1.1.1:53" {
		t.Fatalf("single resolver args = %v", got)
	}
	slip := plan{resolvers: list}
	second, secondLabel := slip.forSession(1)
	if second.Resolver != list[1].address || secondLabel != list[1].display() {
		t.Fatalf("slipstream rotation = %q %q", second.Resolver, secondLabel)
	}
}

// The congestion tracker holds throttling until queue inflation has persisted
// across lanes, and restores once the path goes quiet.
func TestCongestionShrinkAndRestore(t *testing.T) {
	tr := &congestionTracker{}
	at := func(srtt, base int64) windowSample { return windowSample{srtt: srtt, base: base} }
	now := time.Unix(1000, 0)
	hot := []windowSample{at(900, 300), at(1100, 350)}
	hot[0].at, hot[1].at = now, now
	if tr.evaluate(now, hot) {
		t.Fatal("congested before inflation was sustained")
	}
	now = now.Add(11 * time.Second)
	hot[0].at, hot[1].at = now, now
	if !tr.evaluate(now, hot) {
		t.Fatal("sustained queue inflation was not detected")
	}
	// Calm samples must stay calm for 15 s before restoring.
	cold := []windowSample{at(350, 300), at(380, 320)}
	now = now.Add(time.Second)
	cold[0].at, cold[1].at = now, now
	if !tr.evaluate(now, cold) {
		t.Fatal("congestion cleared immediately")
	}
	now = now.Add(10 * time.Second)
	cold[0].at, cold[1].at = now, now
	if !tr.evaluate(now, cold) {
		t.Fatal("congestion cleared before the calm period")
	}
	now = now.Add(6 * time.Second)
	cold[0].at, cold[1].at = now, now
	if tr.evaluate(now, cold) {
		t.Fatal("congestion did not restore after the path calmed")
	}
}

// While congested the pool does not wake extra lanes; once the path recovers
// the usual width-on-demand resumes.
func TestCongestedPoolDoesNotWake(t *testing.T) {
	r := &Run{scope: newScope(t.Context())}
	defer r.Close()
	first := &session{id: 1, start: make(chan struct{}), manual: make(chan struct{}, 1)}
	second := &session{id: 2, start: make(chan struct{}), manual: make(chan struct{}, 1)}
	first.publish("online", aggregate.Direct, nil)
	r.lanes = []*session{first, second}
	r.wake(first)
	first.dialing.Store(1) // one stream is dialing on the only online lane
	r.congested.Store(true)
	r.demand.Store(1) // and another stream is waiting for a lane
	r.ensureWidth()
	if second.woken.Load() {
		t.Fatal("a standby lane was woken while the resolver queue was congested")
	}
	r.congested.Store(false)
	r.ensureWidth()
	if !second.woken.Load() {
		t.Fatal("standby lane was not woken after congestion cleared")
	}
}
