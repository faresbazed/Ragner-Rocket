package engine

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/faresbazed/Ragner-Rocket/internal/aggregate"
	"golang.org/x/crypto/ssh"
)

// sshLaneServer accepts SSH logins and echoes data on each forwarded channel,
// announcing which login carries the channel with a leading id byte.
type sshLaneServer struct {
	ln     net.Listener
	signer ssh.Signer
	logins atomic.Int32
	reject atomic.Int32
}

func newSSHLaneServer(t *testing.T) *sshLaneServer {
	t.Helper()
	ln := newListener(t)
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	f := &sshLaneServer{ln: ln, signer: signer}
	cfg := &ssh.ServerConfig{PasswordCallback: func(meta ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
		if meta.User() != "demo" || string(pass) != "demo" {
			return nil, errors.New("wrong account")
		}
		n := f.logins.Add(1)
		if n <= f.reject.Load() {
			return nil, errors.New("login refused")
		}
		return nil, nil
	}}
	cfg.AddHostKey(signer)
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer raw.Close()
				conn, chans, reqs, err := ssh.NewServerConn(raw, cfg)
				if err != nil {
					return
				}
				defer conn.Close()
				login := byte(f.logins.Load())
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					if ch.ChannelType() != "direct-tcpip" {
						ch.Reject(ssh.Prohibited, "unexpected channel")
						continue
					}
					stream, requests, err := ch.Accept()
					if err != nil {
						return
					}
					go ssh.DiscardRequests(requests)
					go func() {
						defer stream.Close()
						if _, err := stream.Write([]byte{login}); err != nil {
							return
						}
						io.Copy(stream, stream)
					}()
				}
			}()
		}
	}()
	return f
}

func (f *sshLaneServer) profile(t *testing.T, sessions int) Profile {
	t.Helper()
	return Profile{Mode: "ssh", Sessions: sessions, Port: freePort(t), Username: "demo", Password: "demo", Host: "127.0.0.1", SSHPort: portOf(f.ln), Fingerprint: ssh.FingerprintSHA256(f.signer.PublicKey())}
}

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

// Auto-ping and health probes must not compete with active traffic: while a
// lane is moving real bytes, neither timer sends a probe through it.
func TestBusyLaneSkipsProbes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &Run{scope: newScope(t.Context())}
		defer r.Close()
		slot := &session{id: 1, manual: make(chan struct{}, 1)}
		slot.publish("online", aggregate.Direct, nil)
		r.lanes = []*session{slot}
		var health, ping atomic.Int32
		lane := &laneRun{scope: newScope(r.ctx),
			health: func(context.Context) error { health.Add(1); return nil },
			ping:   func(context.Context) error { ping.Add(1); return nil },
		}
		r.wg.Go(func() { slot.monitor(r, lane); lane.Close(); slot.publish("reconnecting", nil, nil) })
		r.SetAutoPing(true)
		synctest.Wait()
		if n := ping.Load(); n != 1 {
			t.Fatalf("manual auto-ping on enable = %d, want 1", n)
		}
		// Put the lane at roughly 200 KB/s, which halves to 100 KB/s on the
		// next sample, so both probe timers see it as busy.
		slot.sampleRate(time.Now())
		time.Sleep(500 * time.Millisecond)
		slot.up.Add(100 * 1024)
		if rate := slot.sampleRate(time.Now()); rate < 80*1024 {
			t.Fatalf("test lane rate = %d, want busy", rate)
		}
		time.Sleep(16 * time.Second)
		synctest.Wait()
		if n := ping.Load(); n != 1 {
			t.Fatalf("auto-ping probed a busy lane: %d", n)
		}
		if n := health.Load(); n != 0 {
			t.Fatalf("health check probed a busy lane: %d", n)
		}
		if st := r.Stats(); st.Online != 1 {
			t.Fatalf("busy lane left the pool: %+v", st)
		}
	})
}

// A probe that times out while the lane is still delivering bytes is a slow
// DNS tunnel, not a dead session: the lane must stay online.
func TestSlowProbeWhileTrafficMovesKeepsLane(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &Run{scope: newScope(t.Context())}
		defer r.Close()
		slot := &session{id: 1}
		slot.publish("online", aggregate.Direct, nil)
		r.lanes = []*session{slot}
		lane := &laneRun{scope: newScope(r.ctx), health: func(ctx context.Context) error {
			slot.up.Add(1)
			<-ctx.Done()
			return ctx.Err()
		}}
		r.wg.Go(func() { slot.monitor(r, lane); lane.Close(); slot.publish("reconnecting", nil, nil) })
		synctest.Wait()
		time.Sleep(41 * time.Second)
		synctest.Wait()
		if st := r.Stats(); st.Online != 1 {
			t.Fatalf("lane was retired while bytes were moving: %+v", st)
		}
	})
}

// When SSH stops replying, a local writer can fill the channel and tunnel
// buffers. Those bytes must neither mask a timeout nor skip the next check.
func TestSilentSSHStopsTakingStreamsAndRetires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &Run{scope: newScope(t.Context())}
		defer r.Close()
		first, other := &session{id: 1}, &session{id: 2}
		r.lanes = []*session{first, other}
		var probes atomic.Int32
		lane := &laneRun{scope: newScope(r.ctx), ssh: &sshTransport{}, nudge: make(chan struct{}, 1)}
		lane.health = func(ctx context.Context) error {
			probes.Add(1)
			first.up.Add(128 * 1024)
			<-ctx.Done()
			return ctx.Err()
		}
		first.active.Store(1)
		first.publish("online", aggregate.Direct, lane)
		other.publish("online", aggregate.Direct, &laneRun{})
		for _, slot := range r.lanes {
			slot.woken.Store(true)
		}
		r.wg.Go(func() { first.monitor(r, lane); lane.Close(); first.publish("reconnecting", nil, nil) })
		synctest.Wait()
		first.sampleRate(time.Now())
		time.Sleep(time.Second)
		first.up.Add(1024 * 1024)
		first.sampleRate(time.Now())
		time.Sleep(28 * time.Second)
		synctest.Wait()
		if routes := r.liveLanes(); len(routes) != 1 || routes[0].Load() != 0 || probes.Load() != 1 {
			t.Fatalf("wanted only the healthy session after a timeout: %d routes, %d checks", len(routes), probes.Load())
		}
		other.publish("reconnecting", nil, nil)
		if routes := r.liveLanes(); len(routes) != 1 || routes[0].Load() != 1 {
			t.Fatal("lost the last available route after only one failed probe")
		}
		other.publish("online", aggregate.Direct, &laneRun{})
		time.Sleep(10 * time.Second)
		synctest.Wait()
		if st := r.Stats(); probes.Load() != 2 || st.Online != 1 || st.Lanes[0].State != "reconnecting" || st.Up == 0 {
			t.Fatalf("stalled upload did not recover independently: %d checks, %+v", probes.Load(), st)
		}
	})
}

// Failed user pings stay visible, but a delayed keepalive or further SSH
// data must prevent a busy connection from being discarded or sidelined.
func TestSSHProgressDuringSlowPing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &Run{scope: newScope(t.Context())}
		defer r.Close()
		slot := &session{id: 1, manual: make(chan struct{}, 1)}
		r.lanes = []*session{slot}
		lane := &laneRun{scope: newScope(r.ctx), ssh: &sshTransport{}}
		var probes atomic.Int32
		lane.health = func(ctx context.Context) error {
			if probes.Add(1) == 1 {
				time.Sleep(350 * time.Millisecond)
				return nil
			}
			lane.ssh.received.Add(64) // server window adjustment
			<-ctx.Done()
			return ctx.Err()
		}
		slot.publish("online", aggregate.Direct, lane)
		r.wg.Go(func() { slot.monitor(r, lane); lane.Close() })
		slot.queuePing()
		time.Sleep(time.Second)
		slot.queuePing()
		time.Sleep(49 * time.Second)
		synctest.Wait()
		if probes.Load() < 4 || slot.stall() != 0 || lane.ctx.Err() != nil || slot.latency() != 350 {
			t.Fatalf("live session penalized after a slow probe: checks=%d rtt=%d", probes.Load(), slot.latency())
		}
		if ping := r.Stats().Lanes[0].PingMs; ping == nil || *ping != -1 {
			t.Fatal("dashboard should still report the requested ping timeout")
		}
		time.Sleep(12 * time.Second)
		if slot.latency() != 0 {
			t.Fatal("old measurement still influencing stream routing")
		}
	})
}

func TestCongestedIdleSSHStillChecksAndRejoins(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &Run{scope: newScope(t.Context())}
		defer r.Close()
		r.congested.Store(true)
		slot := &session{id: 1}
		lane := &laneRun{scope: newScope(r.ctx), ssh: &sshTransport{}}
		var probes atomic.Int32
		lane.health = func(ctx context.Context) error {
			if probes.Add(1) == 1 {
				<-ctx.Done()
				return ctx.Err()
			}
			return nil
		}
		slot.publish("online", aggregate.Direct, lane)
		r.wg.Go(func() { slot.monitor(r, lane); lane.Close() })
		synctest.Wait()
		time.Sleep(69 * time.Second)
		synctest.Wait()
		if probes.Load() != 1 || slot.stall() == 0 {
			t.Fatal("idle session was never checked under sustained congestion")
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if probes.Load() != 2 || slot.stall() != 0 || lane.ctx.Err() != nil {
			t.Fatal("a recovered session was not restored after a successful recheck")
		}
	})
}

func TestPartialStartupAndStop(t *testing.T) {
	f := newSSHLaneServer(t)
	f.reject.Store(1) // The first session fails; the next configured session takes over.
	p := f.profile(t, 2)
	r := run(t, p)
	st := r.Stats()
	if st.Online != 1 || st.Reconnecting != 1 || st.Standby != 0 || !st.Running {
		t.Fatalf("partial startup: %+v", st)
	}
	// The failed session retries after its short backoff and rejoins the pool.
	deadline := time.Now().Add(3 * time.Second)
	for r.Stats().Online < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if st := r.Stats(); st.Online != 2 || st.Reconnecting != 0 {
		t.Fatalf("failed session did not recover: %+v", st)
	}
	r.Close()
	if st := r.Stats(); st.Running || st.Online != 0 || st.Reconnecting != 0 || r.Ping(0) == nil {
		t.Fatalf("disconnect during backoff: %+v", st)
	}
}

// Startup connects the first session and returns without waiting for every
// configured session to finish its handshake.
func TestStartIsFastWithManySessions(t *testing.T) {
	f := newSSHLaneServer(t)
	p := f.profile(t, 8)
	start := time.Now()
	r := run(t, p)
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("startup waited for every session: %v", elapsed)
	}
	if st := r.Stats(); st.Online != 1 || st.Standby != 7 {
		t.Fatalf("expected one online and seven standby sessions: %+v", st)
	}
}

// Width follows traffic: one session carries the first stream, and standby
// sessions join as parallel streams arrive, up to the configured count.
func TestWidthFollowsTraffic(t *testing.T) {
	f := newSSHLaneServer(t)
	p := f.profile(t, 4)
	r := run(t, p)
	var conns []net.Conn
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	open := func() {
		c := dial(t, p.Port, "example.invalid:443")
		conns = append(conns, c)
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		var id [1]byte
		if _, err := io.ReadFull(c, id[:]); err != nil {
			t.Fatal(err)
		}
	}
	open() // Carries the first stream on the first session.
	for want := 2; want <= 3; want++ {
		open()
		deadline := time.Now().Add(3 * time.Second)
		for r.Stats().Online < want && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if r.Stats().Online < want {
			t.Fatalf("online sessions did not grow to %d: %+v", want, r.Stats())
		}
	}
	if st := r.Stats(); st.Online != 3 || st.Standby != 1 {
		t.Fatalf("width after three streams: %+v", st)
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

// A slow handshake must not delay a healthy sibling, and a failed session
// recovers in the background without disturbing the one that replaced it.
func TestRecoveryDuringStartup(t *testing.T) {
	f := newSSHLaneServer(t)
	f.reject.Store(1)
	p := f.profile(t, 2)
	start := time.Now()
	r := run(t, p)
	if st := r.Stats(); st.Online != 1 || st.Lanes[1].State != "online" || time.Since(start) > 1500*time.Millisecond {
		t.Fatalf("expected fast failover to the second session: %+v after %v", st, time.Since(start))
	}
	deadline := time.Now().Add(3 * time.Second)
	for r.Stats().Online < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if st := r.Stats(); st.Online != 2 || st.Lanes[0].State != "online" {
		t.Fatalf("expected the first session to recover: %+v", st)
	}
}
