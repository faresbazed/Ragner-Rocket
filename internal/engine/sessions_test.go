package engine

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/faresbazed/Ragner-Rocket/internal/aggregate"
)

func TestResolverRotation(t *testing.T) {
	list, err := parseResolvers("127.0.0.1, https://resolver.example.org/dns-query, [::1]:5353", true)
	if err != nil {
		t.Fatal(err)
	}
	q := plan{resolvers: list}
	want := []resolver{{"-udp", "127.0.0.1:53"}, {"-doh", "https://resolver.example.org/dns-query"}, {"-udp", "[::1]:5353"}}
	for i := range 32 {
		lane, label := q.forSession(i)
		if actual := (resolver{lane.resolverFlag, lane.Resolver}); actual != want[i%3] || label != want[i%3].display() {
			t.Errorf("session %d: %+v", i+1, actual)
		}
	}
	if list[1].display() != "https://resolver.example.org" {
		t.Fatal("resolver path visible")
	}
	for _, bad := range []string{"", "127.0.0.1,", "host:0", "host:65536", "https://example.org:bad/path", "https://demo@example.org/dns-query", "https://example.org/dns-query?data=demo", strings.Repeat("host,", 32) + "host"} {
		if _, err := parseResolvers(bad, true); err == nil {
			t.Errorf("accepted invalid resolver list %q", bad)
		}
	}
	if _, err := parseResolvers("https://resolver.example.org/dns-query", false); err == nil {
		t.Fatal("Slipstream accepted DoH")
	}
}

func TestSessionPingAndHealth(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &Run{scope: newScope(t.Context())}
		defer r.Close()
		var hits [2]int
		for i := range 2 {
			slot := &session{id: i + 1, manual: make(chan struct{}, 1)}
			slot.publish("online", aggregate.Direct, nil)
			r.lanes = append(r.lanes, slot)
			lane := &laneRun{scope: newScope(r.ctx), health: func(ctx context.Context) error {
				if i == 0 {
					<-ctx.Done()
					return ctx.Err()
				}
				return nil
			}, ping: func(context.Context) error {
				hits[i]++
				if i == 0 {
					return errors.New("measurement failed")
				}
				return nil
			}}
			r.wg.Go(func() { slot.monitor(r, lane); lane.Close(); slot.publish("reconnecting", nil, nil) })
		}
		if r.Ping(3) == nil || r.Ping(-1) == nil {
			t.Fatal("invalid session accepted")
		}
		if err := r.Ping(2); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		before := r.Stats()
		if before.Lanes[0].PingMs != nil || before.Lanes[1].PingMs == nil || *before.Lanes[1].PingMs < 1 {
			t.Fatalf("individual ping: %+v", before)
		}
		r.SetAutoPing(true)
		synctest.Wait()
		time.Sleep(16 * time.Second)
		synctest.Wait()
		st := r.Stats()
		if hits != [2]int{2, 3} || !st.AutoPing || st.Online != 2 || st.Lanes[0].PingMs == nil || *st.Lanes[0].PingMs != -1 {
			t.Fatalf("auto ping: %v %+v", hits, st)
		}
		r.SetAutoPing(false)
		time.Sleep(20 * time.Second)
		synctest.Wait()
		if hits != [2]int{2, 3} || r.Stats().Online != 2 {
			t.Fatal("one timeout restarted session, or auto-ping kept running")
		}
		time.Sleep(23 * time.Second)
		synctest.Wait()
		st = r.Stats()
		if st.Online != 1 || st.Reconnecting != 1 || st.Lanes[0].PingMs != nil || r.Ping(1) == nil || r.Ping(0) != nil {
			t.Fatalf("stalled session: %+v", st)
		}
	})
}

func TestPartialStartupAndStop(t *testing.T) {
	live := newListener(t)
	proxy := aggregate.Server{Lanes: []aggregate.Dial{aggregate.Direct}}
	go proxy.ServeContext(t.Context(), live)
	closed := newListener(t)
	p := Profile{Mode: "local", Port: freePort(t), Endpoints: []string{closed.Addr().String(), live.Addr().String()}, AutoPing: true}
	closed.Close()
	r := run(t, p)
	st := r.Stats()
	if st.Online != 1 || st.Reconnecting != 1 || !st.Running || st.Lanes[0].State != "reconnecting" || !st.AutoPing {
		t.Fatalf("partial startup: %+v", st)
	}
	r.Close()
	if st := r.Stats(); st.Running || st.Online != 0 || st.Reconnecting != 0 || r.Ping(0) == nil {
		t.Fatalf("disconnect during backoff: %+v", st)
	}
	p.Endpoints = make([]string, 32)
	for i := range p.Endpoints {
		p.Endpoints[i] = live.Addr().String()
	}
	full := run(t, p)
	until := time.Now().Add(3 * time.Second)
	for full.Stats().Online != 32 && time.Now().Before(until) {
		time.Sleep(5 * time.Millisecond)
	}
	if st := full.Stats(); st.Online != 32 {
		t.Fatalf("32 sessions: %+v", st)
	}
}

func TestRetiredSessionUnblocksIdleClient(t *testing.T) {
	r := &Run{scope: newScope(t.Context())}
	defer r.Close()
	ln := newListener(t)
	slot := &session{id: 1}
	r.lanes = []*session{slot}
	lifetime, retire := context.WithCancel(r.ctx)
	defer retire()
	a, b := net.Pipe()
	defer b.Close()
	slot.publish("online", slot.track(lifetime, func(context.Context, string) (net.Conn, error) { return a, nil }), nil)
	r.server.LiveLanes = r.liveLanes
	r.watch(func() { r.server.ServeContext(r.ctx, ln) })
	client := dial(t, portOf(ln), "example.invalid:443")
	b.Close()
	if _, err := client.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("expected half close, got %v", err)
	}
	if r.Stats().Active != 1 {
		t.Fatal("application stream closed prematurely")
	}
	slot.publish("reconnecting", nil, nil)
	retire()
	until := time.Now().Add(2 * time.Second)
	for r.Stats().Active != 0 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if st := r.Stats(); st.Active != 0 || !st.Running || st.Reconnecting != 1 {
		t.Fatalf("retired: %+v", st)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if c, err := aggregate.SOCKS(aggregate.Direct, ln.Addr().String(), "", "")(ctx, "example.invalid:443"); err == nil {
		c.Close()
		t.Fatal("unavailable session accepted new stream")
	} else if ctx.Err() != nil {
		t.Fatal("client blocked with no working sessions")
	}
}

func TestProfileFirstHop(t *testing.T) {
	ln, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		var data [512]byte
		n, addr, err := ln.ReadFrom(data[:])
		if err != nil || n != 17 {
			return
		}
		data[2] |= 0x80
		ln.WriteTo(data[:n], addr)
	}()
	p := Profile{Mode: "slowdns", Resolver: ln.LocalAddr().String() + ", invalid.example.org", Host: "example.invalid"}
	if ms, err := PingProfile(t.Context(), p); err != nil || ms < 1 {
		t.Fatalf("resolver: %d %v", ms, err)
	}
	proxy := newListener(t)
	p = Profile{Mode: "ssh", Host: "example.invalid", Proxy: "http://" + proxy.Addr().String()}
	if ms, err := PingProfile(t.Context(), p); err != nil || ms < 1 {
		t.Fatalf("proxy: %d %v", ms, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if ms, err := PingProfile(ctx, p); err == nil || ms != -1 {
		t.Fatalf("cancel: %d %v", ms, err)
	}
}

// A slow handshake must not hide a peer that has already recovered on retry.
func TestRecoveryDuringStartup(t *testing.T) {
	slow := newListener(t)
	retry := newListener(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	// The first request gets an invalid SOCKS greeting; later requests work.
	go func() {
		c, err := retry.Accept()
		if err != nil {
			return
		}
		c.Close()
		proxy := aggregate.Server{Lanes: []aggregate.Dial{aggregate.Direct}}
		proxy.ServeContext(ctx, retry)
	}()
	p := Profile{Mode: "local", Port: freePort(t), Endpoints: []string{slow.Addr().String(), retry.Addr().String()}}
	start := time.Now()
	r, err := Start(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if st := r.Stats(); st.Online != 1 || st.Lanes[1].State != "online" || time.Since(start) < time.Second {
		t.Fatalf("expected backoff, recovery and a pending sibling: %+v", st)
	}
}
