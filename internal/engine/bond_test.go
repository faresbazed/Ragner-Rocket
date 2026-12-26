package engine

import (
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faresbazed/Ragner-Rocket/internal/aggregate"
	"github.com/faresbazed/Ragner-Rocket/internal/bond"
)

// Bonding needs two independent resolvers; with one resolver the pool
// bypasses it with zero overhead, and it never arms for Slipstream.
func TestSlowDNSBondBypassedWithOneResolver(t *testing.T) {
	base := Profile{Mode: "slowdns", Sessions: 2, Bond: true, NS: "ns.example.org", Resolver: "1.1.1.1", Pubkey: strings.Repeat("a", 64), Username: "demo", Password: "demo"}
	q, err := prepare(base)
	if err != nil {
		t.Fatal(err)
	}
	if q.bond {
		t.Fatal("bonding was armed with a single resolver")
	}
	// With two resolvers it arms.
	base.Resolver = "1.1.1.1, 8.8.8.8"
	if q, err = prepare(base); err != nil || !q.bond {
		t.Fatalf("bonding not armed with two resolvers: %v", err)
	}
	// Off by default.
	base.Bond = false
	if q, err = prepare(base); err != nil || q.bond {
		t.Fatalf("bonding armed by default: %v", err)
	}
}

// The bonded session label names the resolver count.
func TestSlowDNSBondSessionLabel(t *testing.T) {
	q, err := prepare(Profile{Mode: "slowdns", Sessions: 2, Bond: true, NS: "ns.example.org", Resolver: "1.1.1.1, 8.8.8.8", Pubkey: strings.Repeat("a", 64), Username: "demo", Password: "demo"})
	if err != nil {
		t.Fatal(err)
	}
	if _, label := q.forSession(0); !strings.Contains(label, "bonded") || !strings.Contains(label, "+1") {
		t.Fatalf("bonded label = %q", label)
	}
	// Without bonding the pooled label is unchanged.
	q.bond = false
	if _, label := q.forSession(0); strings.Contains(label, "bonded") || !strings.Contains(label, "+1") {
		t.Fatalf("pooled label = %q", label)
	}
}

// Every bond instance carries exactly one resolver.
func TestBondResolverArgsFor(t *testing.T) {
	list, err := parseResolvers("1.1.1.1, https://doh.example.org/dns-query", true)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(resolverArgsFor(list[0]), " "); got != "-udp 1.1.1.1:53" {
		t.Fatalf("udp instance args = %v", got)
	}
	if got := strings.Join(resolverArgsFor(list[1]), " "); got != "-doh https://doh.example.org/dns-query" {
		t.Fatalf("doh instance args = %v", got)
	}
}

// The collector merges session reports into one per-resolver snapshot.
func TestBondCollectorMergesReports(t *testing.T) {
	cells := []*kcpCell{{}, {}}
	c := newBondCollector([]string{"a", "b"}, cells)
	c.ReportBondLane(0, bond.LaneStat{State: "active", RTTMs: 40, AckBps: 100})
	c.ReportBondLane(1, bond.LaneStat{State: "active", RTTMs: 80, AckBps: 300})
	// A stalled session on resolver a must not outrank the live one.
	c.ReportBondLane(0, bond.LaneStat{State: "stalled"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.watch(ctx)
	var snap []bond.LaneStat
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if snap = c.stats(); len(snap) == 2 && snap[0].State != "idle" && snap[1].State != "idle" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(snap) != 2 || snap[0].State == "idle" || snap[1].State == "idle" {
		t.Fatalf("snapshot = %+v", snap)
	}
	if snap[0].State != "active" {
		t.Fatalf("resolver a state = %q, want active", snap[0].State)
	}
	if snap[1].Share < 0.74 || snap[1].Share > 0.76 {
		t.Fatalf("resolver b share = %f, want 0.75", snap[1].Share)
	}
	if snap[0].RTTMs != 40 || snap[1].RTTMs != 80 {
		t.Fatalf("round trips = %d %d", snap[0].RTTMs, snap[1].RTTMs)
	}
}

// fakeDNS is a stand-in dnstt-client: it listens on the port the engine
// hands it, logs its arguments and bridges every accepted connection to
// the address in bridge.txt next to it. A bond server (or the SSH
// backend, for the fallback case) then sits behind the engine the way
// dnstt-server and HAProxy do in production.
type fakeDNS struct {
	dir     string
	argsLog atomic.Pointer[string]
}

func startFakeDNS(t *testing.T, bridge string) *fakeDNS {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake dnstt-client bridge needs a unix shell")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 is needed for the fake dnstt-client bridge")
	}
	dir := t.TempDir()
	f := &fakeDNS{dir: dir}
	script := `import os, socket, sys, threading

port = int(sys.argv[-1].rsplit(":", 1)[1])
base = os.path.dirname(os.path.abspath(sys.argv[0]))
up = open(os.path.join(base, "bridge.txt")).read().strip()
host, upport = up.rsplit(":", 1)
with open(os.path.join(base, "args.log"), "a") as log:
    log.write(" ".join(sys.argv) + "\n")

def pump(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            b.sendall(d)
    except OSError:
        pass
    finally:
        for c in (a, b):
            try:
                c.close()
            except OSError:
                pass

srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(128)
sys.stderr.write("effective MTU 1232\n")
sys.stderr.flush()
while True:
    c, _ = srv.accept()
    u = socket.create_connection((host, int(upport)))
    threading.Thread(target=pump, args=(c, u), daemon=True).start()
    threading.Thread(target=pump, args=(u, c), daemon=True).start()
`
	if err := os.WriteFile(filepath.Join(dir, "fakednstt.py"), []byte(script), 0o644); err != nil {
		t.Fatal(err)
	}
	wrapper := "#!/bin/sh\nexec python3 \"$(dirname \"$0\")/fakednstt.py\" \"$@\"\n"
	if err := os.WriteFile(filepath.Join(dir, "dnstt-client"), []byte(wrapper), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bridge.txt"), []byte(bridge), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RAGNAR_ENGINE_DIR", dir)
	t.Cleanup(func() { os.Remove(f.args()) })
	return f
}

func (f *fakeDNS) rebridge(t *testing.T, bridge string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.dir, "bridge.txt"), []byte(bridge), 0o644); err != nil {
		t.Fatal(err)
	}
}

// args returns everything every dnstt-client instance was launched with.
func (f *fakeDNS) args() string {
	b, err := os.ReadFile(filepath.Join(f.dir, "args.log"))
	if err != nil {
		return ""
	}
	return string(b)
}

// echoTarget is the permitted destination behind the SSH fixture.
func echoTarget(t *testing.T, ctx context.Context) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return ln.Addr().String()
}

// TestSlowDNSBondEndToEnd runs SSH over bonded lanes through the fake
// dnstt bridge and a real ragnar-bond session, then checks the pool
// statistics expose one entry per resolver.
func TestSlowDNSBondEndToEnd(t *testing.T) {
	ctx := t.Context()
	target := echoTarget(t, ctx)
	p := Profile{Mode: "slowdns", Sessions: 1, Bond: true, NS: "t.example.org", Resolver: "1.1.1.1, 8.8.8.8", Pubkey: strings.Repeat("a", 64)}
	sshAddr := tunnelBackend(t, ctx, &p, target)

	// The bond daemon in front of the SSH backend.
	srv := bond.NewServer(bond.ServerConfig{Upstream: func(context.Context) (net.Conn, error) {
		return net.Dial("tcp", sshAddr)
	}})
	srvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	go srv.Serve(srvLn)

	fake := startFakeDNS(t, srvLn.Addr().String())
	p.Username, p.Password = "demo", "demo"
	r, err := Start(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)

	deadline := time.Now().Add(15 * time.Second)
	c := dialWithDeadline(t, r.Port(), target, deadline)
	if _, err := io.WriteString(c, "hello bond"); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, len("hello bond"))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "hello bond" {
		t.Fatalf("echo = %q %v", buf, err)
	}
	c.Close()

	// The per-resolver statistics must show both independent lanes.
	deadline = time.Now().Add(5 * time.Second)
	var lanes []bond.LaneStat
	for time.Now().Before(deadline) {
		stats := r.Stats()
		if len(stats.Lanes) > 0 && len(stats.Lanes[0].Bond) == 2 {
			lanes = stats.Lanes[0].Bond
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if len(lanes) != 2 {
		t.Fatalf("per-resolver stats = %+v", lanes)
	}
	for i, want := range []string{"1.1.1.1", "8.8.8.8"} {
		if !strings.Contains(lanes[i].Label, want) {
			t.Fatalf("lane %d label = %q", i, lanes[i].Label)
		}
	}
	// Every instance carried exactly one resolver.
	if got := fake.args(); strings.Contains(got, "1.1.1.1:53,8.8.8.8:53") {
		t.Fatalf("a bond instance was launched with pooled resolvers: %q", got)
	}
}

// TestSlowDNSBondFallsBackWhenUnsupported points the lanes at an SSH
// backend with no ragnar-bond: the probe must fail, the pool must fall
// back to the Phase 2 pooled resolver list, and the tunnel must work.
func TestSlowDNSBondFallsBackWhenUnsupported(t *testing.T) {
	ctx := t.Context()
	target := echoTarget(t, ctx)
	p := Profile{Mode: "slowdns", Sessions: 1, Bond: true, NS: "t.example.org", Resolver: "1.1.1.1, 8.8.8.8", Pubkey: strings.Repeat("a", 64)}
	sshAddr := tunnelBackend(t, ctx, &p, target)

	fake := startFakeDNS(t, sshAddr)
	p.Username, p.Password = "demo", "demo"
	r, err := Start(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)

	deadline := time.Now().Add(20 * time.Second)
	c := dialWithDeadline(t, r.Port(), target, deadline)
	if _, err := io.WriteString(c, "fallback"); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, len("fallback"))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "fallback" {
		t.Fatalf("echo = %q %v", buf, err)
	}
	c.Close()

	// The run fell back to one pooled instance covering both resolvers,
	// and marked the server so later lanes skip the probe.
	if got := fake.args(); !strings.Contains(got, "-udp 1.1.1.1:53,8.8.8.8:53") {
		t.Fatalf("pooled fallback args missing: %q", got)
	}
	if !r.noBond.Load() {
		t.Fatal("the run did not remember the unsupported server")
	}
}

func dialWithDeadline(t *testing.T, port int, addr string, deadline time.Time) net.Conn {
	t.Helper()
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithDeadline(context.Background(), deadline)
		c, err := aggregate.SOCKS(aggregate.Direct, local(port), "", "")(ctx, addr)
		cancel()
		if err == nil {
			return c
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("could not dial through the tunnel in time")
	return nil
}
