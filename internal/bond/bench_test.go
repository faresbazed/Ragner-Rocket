package bond

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// This file is the Phase 2 vs Phase 3 benchmark harness. It is skipped
// unless RAGNAR_BOND_BENCH=1 and the two patched dnstt binaries are
// provided:
//
//	RAGNAR_DNSTT_CLIENT=... RAGNAR_DNSTT_SERVER=... RAGNAR_BOND_BENCH=1 \
//	    go test -count=1 -timeout 30m -run TestBondBenchmark -v ./internal/bond
//
// scripts/bond_bench.py builds both binaries from the pinned dnstt
// commit with the panel's and the client's patches and runs this.

// resolverSpec describes one simulated independent DNS resolver.
type resolverSpec struct {
	name   string
	capBps float64 // response-byte cap per second
	rtt    time.Duration
	jitter time.Duration
}

// fakeResolver forwards DNS queries to the real dnstt-server with a
// fixed RTT plus jitter and a token-bucket cap on response bytes: the
// way a rate-limited resolver behaves in the field.
type fakeResolver struct {
	spec       resolverSpec
	listen     *net.UDPConn // the resolver endpoint clients send to
	forward    *net.UDPConn // the socket that talks to dnstt-server
	serverAddr *net.UDPAddr
	queries    atomic.Int64
	bytesOut   atomic.Int64
	drops      atomic.Int64
	pendingMu  sync.Mutex
	pending    map[uint16]*net.UDPAddr
	stop       chan struct{}
}

func startFakeResolver(t *testing.T, spec resolverSpec, server *net.UDPAddr) *fakeResolver {
	t.Helper()
	listen, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	forward, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &fakeResolver{
		spec:       spec,
		listen:     listen.(*net.UDPConn),
		forward:    forward.(*net.UDPConn),
		serverAddr: server,
		pending:    make(map[uint16]*net.UDPAddr),
		stop:       make(chan struct{}),
	}
	t.Cleanup(func() {
		close(r.stop)
		listen.Close()
		forward.Close()
	})
	go r.clientLoop()
	go r.serverLoop()
	return r
}

func (r *fakeResolver) addr() string { return r.listen.LocalAddr().String() }

func (r *fakeResolver) jitterDelay() time.Duration {
	d := r.spec.rtt / 2
	if r.spec.jitter > 0 {
		j := time.Now().UnixNano() % int64(2*r.spec.jitter+1)
		d += time.Duration(j) - r.spec.jitter
	}
	if d < 0 {
		d = 0
	}
	return d
}

// clientLoop receives queries from the tunnel client and forwards them
// to the dnstt-server after half the RTT.
func (r *fakeResolver) clientLoop() {
	buf := make([]byte, 65536)
	for {
		n, from, err := r.listen.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n < 2 {
			continue
		}
		txid := binary.BigEndian.Uint16(buf[:2])
		query := append([]byte(nil), buf[:n]...)
		addr := *from
		r.pendingMu.Lock()
		r.pending[txid] = &addr
		r.pendingMu.Unlock()
		r.queries.Add(1)
		go func() {
			select {
			case <-time.After(r.jitterDelay()):
			case <-r.stop:
				return
			}
			r.forward.WriteToUDP(query, r.serverAddr)
		}()
	}
}

// serverLoop receives the dnstt-server's responses and sends them back
// to the client after the second half of the RTT, under the byte cap.
// The cap models a real rate-limited resolver: small control responses
// pass at once, payload-bearing responses wait briefly for tokens and
// are dropped past that, which dnstt's KCP recovers by retransmission
// while its round-trip estimate stays sane.
func (r *fakeResolver) serverLoop() {
	buf := make([]byte, 65536)
	// A resolver that rate limits: a small token burst, a bounded wait
	// for tokens and a drop beyond that, so dnstt's KCP sees bounded
	// queueing delay and recovers the drops by retransmission instead
	// of an unbounded queue poisoning its round-trip estimate.
	var bucketMu sync.Mutex
	tokens := min(r.spec.capBps, 64<<10)
	last := time.Now()
	take := func(n int) bool {
		deadline := time.Now().Add(150 * time.Millisecond)
		for {
			bucketMu.Lock()
			now := time.Now()
			tokens += now.Sub(last).Seconds() * r.spec.capBps
			if tokens > 64<<10 {
				tokens = 64 << 10
			}
			last = now
			if float64(n) <= tokens {
				tokens -= float64(n)
				bucketMu.Unlock()
				return true
			}
			bucketMu.Unlock()
			if time.Now().After(deadline) {
				return false
			}
			time.Sleep(2 * time.Millisecond)
		}
	}
	for {
		n, _, err := r.forward.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n < 2 {
			continue
		}
		txid := binary.BigEndian.Uint16(buf[:2])
		r.pendingMu.Lock()
		to := r.pending[txid]
		delete(r.pending, txid)
		r.pendingMu.Unlock()
		if to == nil {
			continue
		}
		reply := append([]byte(nil), buf[:n]...)
		r.bytesOut.Add(int64(n))
		go func() {
			select {
			case <-time.After(r.jitterDelay()):
			case <-r.stop:
				return
			}
			if n < 512 {
				r.listen.WriteToUDP(reply, to)
			} else if take(n) {
				r.listen.WriteToUDP(reply, to)
			} else {
				r.drops.Add(1)
			}
		}()
	}
}

// benchOrigin serves fixed-size downloads to any connected flow.
type benchOrigin struct {
	ln     net.Listener
	served atomic.Int64
}

func startOrigin(t *testing.T) *benchOrigin {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	o := &benchOrigin{ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(30 * time.Minute))
				line, err := bufio.NewReader(c).ReadString('\n')
				if err != nil {
					return
				}
				var n int
				if _, err := fmt.Sscanf(line, "GET %d\n", &n); err != nil {
					return
				}
				chunk := make([]byte, 128<<10)
				sent := 0
				for sent < n {
					w := min(len(chunk), n-sent)
					if _, err := c.Write(chunk[:w]); err != nil {
						return
					}
					sent += w
				}
				o.served.Add(int64(n))
			}()
		}
	}()
	return o
}

func (o *benchOrigin) addr() string { return o.ln.Addr().String() }

// benchStack is one full data path under test.
type benchStack struct {
	t         *testing.T
	resolvers []*fakeResolver
	endpoints []string // the dnstt-client local listeners
	bonded    bool
}

// buildStack starts dnstt-server plus one dnstt-client per resolver.
// When bonded is true the server forwards to an in-process ragnar-bond
// whose upstream is the origin (the production path minus HAProxy);
// otherwise it forwards to the origin directly (the Phase 2 path).
func buildStack(t *testing.T, specs []resolverSpec, o *benchOrigin, bonded bool, dir string) *benchStack {
	t.Helper()
	clientBin := os.Getenv("RAGNAR_DNSTT_CLIENT")
	serverBin := os.Getenv("RAGNAR_DNSTT_SERVER")
	if clientBin == "" || serverBin == "" {
		t.Skip("RAGNAR_DNSTT_CLIENT and RAGNAR_DNSTT_SERVER must point to the patched binaries")
	}
	st := &benchStack{t: t, bonded: bonded}

	target := o.addr()
	if bonded {
		srv := NewServer(ServerConfig{Upstream: func(context.Context) (net.Conn, error) {
			return net.Dial("tcp", o.addr())
		}})
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { srv.Close() })
		go srv.Serve(ln)
		target = ln.Addr().String()
	}

	// dnstt-server on a free UDP port, forwarding every decoded stream
	// to the target.
	key := filepath.Join(dir, "server.key")
	pub := filepath.Join(dir, "server.pub")
	if out, err := exec.Command(serverBin, "-gen-key", "-privkey-file", key, "-pubkey-file", pub).CombinedOutput(); err != nil {
		t.Fatalf("gen-key: %v: %s", err, out)
	}
	pubBytes, err := os.ReadFile(pub)
	if err != nil {
		t.Fatal(err)
	}
	nsDomain := "t.example.org"
	probe, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	serverPort := probe.LocalAddr().(*net.UDPAddr).Port
	probe.Close()
	srvCmd := exec.Command(serverBin, "-udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(serverPort)),
		"-mtu", "1440", "-mtu-mode", "auto", "-privkey-file", key, nsDomain, target)
	srvCmd.Dir = dir
	if err := srvCmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srvCmd.Process.Kill(); srvCmd.Wait() })

	server := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: serverPort}
	for _, spec := range specs {
		st.resolvers = append(st.resolvers, startFakeResolver(t, spec, server))
	}

	// dnstt-client: one per resolver when bonded, one pooled otherwise.
	startClient := func(resolverList string) string {
		reserve, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := reserve.Addr().(*net.TCPAddr).Port
		reserve.Close()
		endpoint := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		cmd := exec.Command(clientBin, "-udp", resolverList, "-pubkey", strings.TrimSpace(string(pubBytes)), nsDomain, endpoint)
		cmd.Dir = dir
		stderr, err := cmd.StderrPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
		ready := make(chan error, 1)
		go func() {
			sc := bufio.NewScanner(stderr)
			for sc.Scan() {
				if strings.Contains(sc.Text(), "effective MTU") {
					ready <- nil
					go func() { sc.Scan() }()
					return
				}
			}
			ready <- fmt.Errorf("dnstt-client exited before its listener was up")
		}()
		select {
		case err := <-ready:
			if err != nil {
				t.Fatalf("dnstt-client startup: %v", err)
			}
		case <-time.After(15 * time.Second):
			t.Fatal("dnstt-client startup timed out")
		}
		return endpoint
	}
	if bonded {
		for _, r := range st.resolvers {
			st.endpoints = append(st.endpoints, startClient(r.addr()))
		}
	} else {
		var list []string
		for _, r := range st.resolvers {
			list = append(list, r.addr())
		}
		st.endpoints = []string{startClient(strings.Join(list, ","))}
	}
	return st
}

// runFlow opens one download through the stack. When warm is set the
// result is discarded (KCP ramps and the resolver buckets settle).
func runFlow(st *benchStack, size int, warm bool) (time.Duration, error) {
	var c net.Conn
	var err error
	if st.bonded {
		c, err = Dial(context.Background(), ClientConfig{
			Endpoints: st.endpoints,
			Verified:  true,
			Config:    Config{FrameSize: 16 << 10},
		})
	} else {
		var d net.Dialer
		c, err = d.DialContext(context.Background(), "tcp", st.endpoints[0])
	}
	if err != nil {
		return 0, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Minute))
	if _, err := io.WriteString(c, fmt.Sprintf("GET %d\n", size)); err != nil {
		return 0, err
	}
	start := time.Now()
	got := 0
	buf := make([]byte, 64<<10)
	for got < size {
		n, rerr := c.Read(buf)
		got += n
		if rerr != nil {
			return 0, rerr
		}
	}
	if warm {
		return 0, nil
	}
	return time.Since(start), nil
}

// measure runs one scenario: after a warm-up, every flow downloads the
// same fixed size; the aggregate throughput is total bytes over the
// slowest flow's window.
func measure(t *testing.T, st *benchStack, flows, sizeMB int) float64 {
	size := sizeMB << 20
	runFlow(st, 4<<20, true)
	runFlow(st, 4<<20, true)
	results := make(chan time.Duration, flows)
	var wg sync.WaitGroup
	for range flows {
		wg.Add(1)
		go func() {
			defer wg.Done()
			elapsed, err := runFlow(st, size, false)
			if err != nil {
				t.Errorf("flow failed: %v", err)
				results <- 0
				return
			}
			results <- elapsed
		}()
	}
	wg.Wait()
	close(results)
	var slowest time.Duration
	for d := range results {
		if d > slowest {
			slowest = d
		}
	}
	if slowest <= 0 {
		return 0
	}
	return float64(flows) * float64(size) / slowest.Seconds()
}

// TestBondBenchmark compares Phase 2 resolver pooling against Phase 3
// ragnar-bond on two independent rate-limited resolvers, single-flow
// and multi-flow, symmetric and asymmetric.
func TestBondBenchmark(t *testing.T) {
	if os.Getenv("RAGNAR_BOND_BENCH") == "" {
		t.Skip("set RAGNAR_BOND_BENCH=1 (and RAGNAR_DNSTT_CLIENT / RAGNAR_DNSTT_SERVER) to run the benchmark")
	}
	mb := 6
	if v := os.Getenv("RAGNAR_BENCH_MB"); v != "" {
		fmt.Sscanf(v, "%d", &mb)
	}
	runs := 2
	if v := os.Getenv("RAGNAR_BENCH_RUNS"); v != "" {
		fmt.Sscanf(v, "%d", &runs)
	}
	sym := []resolverSpec{
		{name: "A", capBps: 550 << 10, rtt: 30 * time.Millisecond, jitter: 5 * time.Millisecond},
		{name: "B", capBps: 550 << 10, rtt: 30 * time.Millisecond, jitter: 5 * time.Millisecond},
	}
	asym := []resolverSpec{
		{name: "A", capBps: 600 << 10, rtt: 25 * time.Millisecond, jitter: 4 * time.Millisecond},
		{name: "B", capBps: 400 << 10, rtt: 60 * time.Millisecond, jitter: 12 * time.Millisecond},
	}
	type scenario struct {
		name  string
		specs []resolverSpec
		bond  bool
		flows int
	}
	scenarios := []scenario{
		{"single resolver A", sym[:1], false, 1},
		{"single resolver B", sym[1:], false, 1},
		{"phase2 pooling sym", sym, false, 1},
		{"phase2 pooling sym", sym, false, 4},
		{"phase3 bond sym", sym, true, 1},
		{"phase3 bond sym", sym, true, 4},
		{"phase2 pooling asym", asym, false, 1},
		{"phase2 pooling asym", asym, false, 4},
		{"phase3 bond asym", asym, true, 1},
		{"phase3 bond asym", asym, true, 4},
	}
	o := startOrigin(t)
	t.Logf("%-24s %5s %8s %12s", "scenario", "flows", "MB/flow", "KB/s")
	for _, sc := range scenarios {
		sc := sc
		t.Run(fmt.Sprintf("%s/%d-flow", sc.name, sc.flows), func(t *testing.T) {
			dir := t.TempDir()
			st := buildStack(t, sc.specs, o, sc.bond, dir)
			best := 0.0
			for run := 1; run <= runs; run++ {
				bps := measure(t, st, sc.flows, mb)
				if bps > best {
					best = bps
				}
				t.Logf("run %d: %.0f KB/s", run, bps/1024)
			}
			var qps []string
			for _, r := range st.resolvers {
				qps = append(qps, fmt.Sprintf("%s=%dq/%ddrop/%dKB", r.spec.name, r.queries.Load(), r.drops.Load(), r.bytesOut.Load()/1024))
			}
			t.Logf("RESULT %-24s %5d %8d %12.0f  (%s)", sc.name, sc.flows, mb, best/1024, strings.Join(qps, " "))
		})
	}
}
