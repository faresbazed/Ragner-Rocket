#!/usr/bin/env python3
"""Apply the Ragnar Turbo client tuning to upstream dnstt-client source.

The Ragnar-Panel SlowDNS server runs a patched "Turbo" dnstt-server: large
KCP window (2048 default, -kcp-window 8000 on the live VPS), aggressive
no-delay, immediate ACKs and large smux buffers. The stock dnstt-client built
from the same upstream release still advertises a KCP window of 64 packets
and 128-packet queues, so every SlowDNS lane is capped at 64 packets in flight
per round trip. On a 150 ms resolver that is roughly 40-80 KB/s per lane no
matter how fast the server is.

This patch brings the client in line with the server it talks to:

  * turbotunnel.QueueSize 128 -> 1024 (send/receive queues sized for the
    larger in-flight window).
  * KCP SetNoDelay(1, 10, 2, 1), SetACKNoDelay(true), SetWriteDelay(false),
    matching the panel's Turbo server.
  * Adaptive KCP window: starts at 128 packets, grows to 512 while the
    connection's smoothed RTT stays near its baseline, and backs off to 64
    when RTT inflation shows queueing on the resolver. A smoothed RTT more
    than twice its baseline halves the window in one step. Flags:
      -kcp-window N      largest window (default 512; 0 keeps the stock 64)
      -kcp-min-window N  smallest window (default 64)
  * smux per-stream buffer 1 MB -> 2 MB and session receive buffer -> 8 MB
    so concurrent SSH channels do not head-of-line block each other.
  * Multi-resolver query pool: -udp, -dot and/or -doh accept a comma-separated
    list. Statistics, ranking and automatic EDNS use per-path tracking;
    queries rotate over the
    resolvers with a per-resolver in-flight cap, a resolver that errors
    backs off exponentially, and answers from any resolver are accepted.
  * DoH transport: 32 -> 64 concurrent senders for the larger window.

The patch fails loudly if any anchor in the upstream source is missing.
It is applied by scripts/engines.py (Windows build) and
scripts/android_engines.py (Android build) to the pinned dnstt source.
"""
from pathlib import Path
import re
import sys
import shutil

UPSTREAM = 'dnstt v1.20260501.0 (net2share/dnstt)'


def _sub_once(text, pattern, repl, label, flags=0):
    """Replace the single occurrence of pattern. A string repl is inserted
    literally (no backslash or group expansion); a callable receives the match."""
    fn = repl if callable(repl) else (lambda _m: repl)
    updated, count = re.subn(pattern, fn, text, count=1, flags=flags)
    if count != 1:
        raise ValueError(f'dnstt patch anchor missing: {label}')
    return updated


def patch_imports(text):
    return _sub_once(
        text,
        r'\t"sync"\n\t"time"\n',
        '\t"sync"\n\t"sync/atomic"\n\t"time"\n',
        'sync/atomic import',
    )


def patch_consts(text):
    return _sub_once(
        text,
        r'const QueueSize = 128\b',
        'const QueueSize = 1024 // Ragnar Turbo client: queues for the adaptive KCP window',
        'turbotunnel QueueSize',
    )


RESOLVER_OPTIONS = '''\t// Ragnar Turbo client: one resolver keeps the upstream single path with
\t// no extra framing; a comma-separated list of -udp, -dot or -doh resolvers (or
\t// multiple flags together) is pooled and queries stripe across all of them.
\tif pollMS < 20 || pollMS > 1000 || pollMaxMS < pollMS || pollMaxMS > 10000 || pollLimit < 1 || pollLimit > 64 {
\t\tlog.Fatal("invalid polling settings")
\t}
\tremoteAddr, pconn, err := openResolvers(udpAddr, dohURL, dotAddr, utlsClientHelloID)
\tif err != nil {
\t\tfmt.Fprintln(os.Stderr, err)
\t\tos.Exit(1)
\t}

\tpconn = NewDNSPacketConn(pconn, remoteAddr, domain)'''

POOL_CODE = r'''
// Ragnar Turbo client: multi-resolver query pool.
//
// openResolvers builds the DNS transport for -udp / -doh / -dot. A single
// resolver is the stock path: one UDP socket or one HTTPPacketConn with no
// extra layer. Two or more resolvers are striped by poolPacketConn, which
// rotates queries over the resolvers, caps in-flight queries per resolver,
// backs off a resolver that errors, and accepts answers from any of them
// (all answers are reported from DummyAddr, like DoH mode).

type poolResolver struct {
	conn     net.PacketConn
	addr     net.Addr // destination passed to WriteTo (DummyAddr for DoH)
	name     string
	inflight atomic.Int64
	cost atomic.Int64
	health pathHealth
	fails    atomic.Int32
	until    atomic.Int64 // unix nanos until which this resolver is backed off
}

const (
	poolMaxInflight = 128
	poolMaxBackoff  = 10 * time.Second
)

// openResolvers turns the resolver flags into a packet transport. With one
// resolver it behaves exactly like the upstream -udp/-doh/-dot handlers.
func openResolvers(udpList, dohList, dotAddr string, utlsID *utls.ClientHelloID) (net.Addr, net.PacketConn, error) {
	split := func(s string) []string {
		var out []string
		for _, part := range strings.Split(s, ",") {
			if part = strings.TrimSpace(part); part != "" {
				out = append(out, part)
			}
		}
		return out
	}
	udp := split(udpList)
	doh := split(dohList)
	dot := split(dotAddr)
	count := len(udp)+len(doh)+len(dot)
	if count == 0 {
		return nil, nil, fmt.Errorf("one of -doh, -dot, or -udp is required")
	}
	dohTransport := func() http.RoundTripper {
		if utlsID == nil {
			transport := http.DefaultTransport.(*http.Transport).Clone()
			// Disable DefaultTransport's default Proxy =
			// ProxyFromEnvironment setting, for conformity with
			// utlsRoundTripper and with DoT mode, which do not take a
			// proxy from the environment.
			transport.Proxy = nil
			return transport
		}
		return NewUTLSRoundTripper(nil, utlsID)
	}
	newTLS := func(address string) (net.PacketConn, error) {
		var dialTLSContext func(ctx context.Context, network, addr string) (net.Conn, error)
		if utlsID == nil {
			dialTLSContext = (&tls.Dialer{}).DialContext
		} else {
			dialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				return utlsDialContext(ctx, network, addr, nil, utlsID)
			}
		}
		return NewTLSPacketConn(address, dialTLSContext)
	}
	// One resolver: the stock single path.
	if count == 1 && !reportDNS && !autoEDNS {
		if len(dot) == 1 {
			conn, err := newTLS(dot[0])
			return turbotunnel.DummyAddr{}, conn, err
		}
		if len(udp) == 1 {
			addr, err := net.ResolveUDPAddr("udp", udp[0])
			if err != nil {
				return nil, nil, err
			}
			conn, err := net.ListenUDP("udp", nil)
			return addr, conn, err
		}
		conn, err := NewHTTPPacketConn(dohTransport(), doh[0], 64)
		return turbotunnel.DummyAddr{}, conn, err
	}
	var resolvers []*poolResolver
	closeAll := func() {
		for _, r := range resolvers {
			r.conn.Close()
		}
	}
	for _, s := range udp {
		addr, err := net.ResolveUDPAddr("udp", s)
		if err != nil {
			closeAll()
			return nil, nil, err
		}
		conn, err := net.ListenUDP("udp", nil)
		if err != nil {
			closeAll()
			return nil, nil, err
		}
		resolvers = append(resolvers, &poolResolver{conn: conn, addr: addr, name: s})
	}
	for _, s := range doh {
		senders := 32
		if count == 1 { senders = 64 }
		conn, err := NewHTTPPacketConn(dohTransport(), s, senders)
		if err != nil {
			closeAll()
			return nil, nil, err
		}
		resolvers = append(resolvers, &poolResolver{conn: conn, addr: turbotunnel.DummyAddr{}, name: s})
	}
	for _, s := range dot {
		conn, err := newTLS(s)
		if err != nil { closeAll(); return nil, nil, err }
		resolvers = append(resolvers, &poolResolver{conn: conn, addr: turbotunnel.DummyAddr{}, name: s})
	}
	log.Printf("resolver pool: %d resolvers", len(resolvers))
	return turbotunnel.DummyAddr{}, newPoolPacketConn(resolvers), nil
}

type poolPacketConn struct {
	resolvers []*poolResolver
	next      atomic.Uint64
	incoming  chan []byte
	closed    chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

func newPoolPacketConn(resolvers []*poolResolver) *poolPacketConn {
	p := &poolPacketConn{resolvers: resolvers, incoming: make(chan []byte, 256), closed: make(chan struct{})}
	p.wg.Add(1)
	go p.report()
	for _, r := range resolvers {
		r := r
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			buf := make([]byte, 4096)
			for {
				n, _, err := r.conn.ReadFrom(buf)
				if err != nil {
					select {
					case <-p.closed:
						return
					default:
					}
					// Back this resolver off: 250 ms doubling up to 10 s.
					fails := min(int(r.fails.Add(1)), 6)
					backoff := time.Duration(250<<uint(fails-1)) * time.Millisecond
					if backoff > poolMaxBackoff {
						backoff = poolMaxBackoff
					}
					r.until.Store(time.Now().Add(backoff).UnixNano())
					select {
					case <-p.closed:
						return
					case <-time.After(backoff):
					}
					continue
				}
				r.fails.Store(0)
				r.until.Store(0)
				if n >= 12 && buf[2]&0x80 != 0 {
					r.answer(question(buf[:n]), time.Now(), n, uint16(buf[2])<<8|uint16(buf[3]))
				}
				pkt := append([]byte(nil), buf[:n]...)
				select {
				case p.incoming <- pkt:
				case <-p.closed:
					return
				}
			}
		}()
	}
	return p
}

func (p *poolPacketConn) pick(now int64, capped bool) *poolResolver {
	n := len(p.resolvers)
	start := int(p.next.Add(1) - 1)
	var best *poolResolver
	var bestLoad int64
	for i := 0; i < n; i++ {
		r := p.resolvers[(start+i)%n]
		if now < r.until.Load() {
			continue
		}
		load := r.inflight.Load()
		if !capped && load >= poolMaxInflight {
			continue
		}
		if rankDNS {
            // Reserve one in sixteen queries for a rotating health sample,
            // including resolvers previously judged slow.
            if start%16 == 0 && (start/16)%n == (start+i)%n { return r }
            cost := r.cost.Load()
            if cost == 0 { cost = 100 }
            load = (1+load)*cost
        }
        if best == nil || load < bestLoad {
			best, bestLoad = r, load
		}
	}
	if best != nil {
		return best
	}
	if !capped {
		// Every resolver is backed off or over its cap: still send, using
		// the least backed-off / least loaded one rather than dropping KCP.
		return p.pick(now, true)
	}
	// All resolvers are unhealthy; prefer the one whose backoff ends soonest.
	for i := 0; i < n; i++ {
		r := p.resolvers[(start+i)%n]
		if best == nil || r.until.Load() < best.until.Load() {
			best = r
		}
	}
	return best
}

func (p *poolPacketConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	now := time.Now().UnixNano()
	var lastErr error
	tried := make([]bool, len(p.resolvers))
	for remaining := len(p.resolvers); remaining > 0; remaining-- {
		r := p.pick(now, false)
		idx := -1
		for i, candidate := range p.resolvers {
			if candidate == r {
				idx = i
				break
			}
		}
		if idx < 0 || tried[idx] {
			break
		}
		tried[idx] = true
		if err := r.writeQuery(b); err != nil {
			lastErr = err
			fails := min(int(r.fails.Add(1)), 6)
			backoff := time.Duration(250<<uint(fails-1)) * time.Millisecond
			if backoff > poolMaxBackoff {
				backoff = poolMaxBackoff
			}
			r.until.Store(time.Now().Add(backoff).UnixNano())
			continue
		}
		return len(b), nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no resolver available")
	}
	return 0, lastErr
}

func (p *poolPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case <-p.closed:
		return 0, nil, net.ErrClosed
	case pkt := <-p.incoming:
		return copy(b, pkt), turbotunnel.DummyAddr{}, nil
	}
}

func (p *poolPacketConn) Close() error {
	p.closeOnce.Do(func() {
		close(p.closed)
		for _, r := range p.resolvers {
			r.conn.Close()
		}
		p.wg.Wait()
	})
	return nil
}

func (p *poolPacketConn) LocalAddr() net.Addr              { return turbotunnel.DummyAddr{} }
func (p *poolPacketConn) SetDeadline(time.Time) error      { return nil }
func (p *poolPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (p *poolPacketConn) SetWriteDeadline(time.Time) error { return nil }
'''


def patch_client_main(text):
    text = _sub_once(text, 'capacity := 255', 'capacity := qnameLimit', 'QNAME budget')
    # Preserve the upstream 80-byte floor for adaptive profiles. A manual
    # cap may go lower, but never below KCP's minimum SetMtu accepts.
    text = _sub_once(text, 'if mtu < 80 {',
                     'if mtu < 50 || (kcpWindowMax != kcpWindowMin && mtu < 80) {', 'KCP MTU floor')
    text = _sub_once(
        text,
        r'\tflag\.StringVar\(&udpAddr, "udp", "", "address of UDP DNS resolver"\)\n',
        '\tflag.StringVar(&udpAddr, "udp", "", "address of UDP DNS resolver")\n'
        '\tflag.IntVar(&kcpWindowMax, "kcp-window", 512, "largest adaptive KCP window in packets; 0 keeps the upstream 64")\n'
        '\tflag.IntVar(&kcpWindowMin, "kcp-min-window", 64, "smallest adaptive KCP window in packets")\n'
        '\tflag.IntVar(&qnameLimit, "qname-limit", 255, "maximum encoded DNS name size in bytes")\n'
        '\tflag.BoolVar(&reportDNS, "dns-stats", false, "report per-resolver performance")\n'
        '\tflag.BoolVar(&rankDNS, "rank-dns", false, "prefer responsive resolvers")\n'
        '\tflag.BoolVar(&autoEDNS, "auto-edns", false, "adapt EDNS size")\n'
        '\tflag.BoolVar(&adaptivePoll, "adaptive-poll", false, "poll sooner after data")\n'
        '\tflag.IntVar(&pollMS, "poll-ms", 500, "initial idle poll delay (ms)")\n'
        '\tflag.IntVar(&pollMaxMS, "poll-max-ms", 10000, "maximum idle poll delay (ms)")\n'
        '\tflag.IntVar(&pollLimit, "poll-burst", 16, "pending polls")\n'
        '\tflag.IntVar(&ednsSize, "edns-size", 4096, "EDNS UDP payload size")\n',
        'SlowDNS tuning flags',
    )
    text = _sub_once(
        text,
        r'(func run\(pubkey \[\]byte, domain dns\.Name, localAddr \*net\.TCPAddr, remoteAddr net\.Addr, pconn net\.PacketConn\) error \{\n)',
        lambda m: '// Adaptive KCP window bounds. The panel\'s Turbo dnstt-server negotiates\n'
        '// a window of 2048; the upstream client advertised 64 and queued 128.\n'
        'var (\n'
        '\tkcpWindowMin = 64\n'
        '\tkcpWindowMax = 512\n'
        '\tqnameLimit = 255\n'
        '\treportDNS, rankDNS, autoEDNS, adaptivePoll bool\n'
        '\tpollMS, pollMaxMS, pollLimit = 500, 10000, 16\n'
        '\tednsSize = 4096\n'
        ')\n\n' + m.group(1),
        'KCP window variables',
    )
    text = _sub_once(
        text,
        r'\t// Disable the dynamic congestion window \(limit only by the maximum of\n'
        r'\t// local and remote static windows\)\.\n'
        r'\tconn\.SetNoDelay\(\n'
        r'\t\t0, // default nodelay\n'
        r'\t\t0, // default interval\n'
        r'\t\t0, // default resend\n'
        r'\t\t1, // nc=1 => congestion window off\n'
        r'\t\)\n'
        r'\tconn\.SetWindowSize\(turbotunnel\.QueueSize/2, turbotunnel\.QueueSize/2\)\n',
        '\t// Ragnar Turbo client tuning, matched to the panel\'s dnstt-server:\n'
        '\t// 10 ms flush, fast resend of lost packets, no congestion window,\n'
        '\t// immediate ACKs and immediate writes.\n'
        '\tconn.SetNoDelay(1, 10, 2, 1)\n'
        '\tconn.SetACKNoDelay(true)\n'
        '\tconn.SetWriteDelay(false)\n'
        '\twindow := turbotunnel.QueueSize / 2\n'
        '\tmaxWindow := kcpWindowMax\n'
        '\tif maxWindow <= 0 {\n'
        '\t\tmaxWindow = window\n'
        '\t}\n'
        '\tminWindow := kcpWindowMin\n'
        '\tif minWindow <= 0 || minWindow > maxWindow {\n'
        '\t\tminWindow = maxWindow\n'
        '\t}\n'
        '\twindow = maxWindow\n'
        '\tif maxWindow > minWindow {\n'
        '\t\t// Start low: a rate-limited resolver answers slowly, and starting\n'
        '\t\t// mid-window overfills its queue before the first RTT sample.\n'
        '\t\twindow = 128\n'
        '\t\tif window > maxWindow {\n'
        '\t\t\twindow = maxWindow\n'
        '\t\t}\n'
        '\t\tif window < minWindow {\n'
        '\t\t\twindow = minWindow\n'
        '\t\t}\n'
        '\t}\n'
        '\tconn.SetWindowSize(window, window)\n'
        '\tstopWindow := make(chan struct{})\n'
        '\tdefer close(stopWindow)\n'
        '\tif maxWindow > window {\n'
        '\t\tgo adaptWindow(conn, window, minWindow, maxWindow, stopWindow)\n'
        '\t}\n',
        'KCP no-delay and window setup',
    )
    text = _sub_once(
        text,
        r'\tsmuxConfig\.MaxStreamBuffer = 1 \* 1024 \* 1024 // default is 65536\n',
        '\tsmuxConfig.MaxStreamBuffer = 2 * 1024 * 1024 // default is 65536\n'
        '\tsmuxConfig.MaxReceiveBuffer = 8 * 1024 * 1024\n',
        'smux buffers',
    )
    text = _sub_once(
        text,
        r'\tdefer sess\.Close\(\)\n',
        '''\treturn serveSMUX(ln, sess, conn.GetConv())
}

func serveSMUX(ln *net.TCPListener, sess *smux.Session, conv uint32) error {
\tdefer sess.Close()
\t// Accept can outlive a timed-out session. Release it so the app sees
\t// the client exit and replaces this lane, even with no new local dials.
\tgo func() {
\t\t<-sess.CloseChan()
\t\tln.Close()
\t}()
''',
        'close the local listener on smux shutdown',
    )
    text = _sub_once(text, r'handle\(local\.\(\*net\.TCPConn\), sess, conn\.GetConv\(\)\)',
                     'handle(local.(*net.TCPConn), sess, conv)', 'smux conversation ID')
    text = _sub_once(
        text,
        r'\t// Iterate over the remote resolver address options and select one and\n'
        r'\t// only one\.\n'
        r'\tvar remoteAddr net\.Addr\n'
        r'\tvar pconn net\.PacketConn\n'
        r'\tfor _, opt := range \[\]struct \{[\s\S]*?\n\tpconn = NewDNSPacketConn\(pconn, remoteAddr, domain\)\n',
        RESOLVER_OPTIONS + '\n',
        'resolver option handling',
    )
    text = text.rstrip() + '''

// adaptWindow grows the KCP window while the smoothed round-trip time stays
// near its baseline and shrinks it when queueing delay builds up on the DNS
// resolver. KCP runs with congestion control disabled (nc=1), so this window
// is the only limit on how many DNS-carried packets a lane keeps in flight.
// A smoothed RTT more than twice its baseline halves the window in one step,
// so a rate-limited resolver is backed off before its queue runs away.
func adaptWindow(conn *kcp.UDPSession, start, minWindow, maxWindow int, stop <-chan struct{}) {
	const (
		tick     = 100 * time.Millisecond
		baseLife = 15 * time.Second
	)
	window := start
	base := int32(0)
	baseAt := time.Now()
	high, low := 0, 0
	lastChange := time.Now().Add(-time.Second)
	report := func(srtt int32) {
		log.Printf("kcp window %d (srtt %dms, baseline %dms)", window, srtt, base)
	}
	timer := time.NewTicker(tick)
	defer timer.Stop()
	for {
		select {
		case <-stop:
			return
		case <-timer.C:
		}
		srtt := conn.GetSRTT()
		if srtt <= 0 {
			continue
		}
		// The baseline is the lowest RTT seen in the last 15 seconds, so a
		// permanent path change is absorbed instead of looking congested.
		if base == 0 || srtt < base || time.Since(baseAt) > baseLife {
			base, baseAt = srtt, time.Now()
		}
		congested := srtt > base+max(30, base/2)
		if congested {
			high++
			low = 0
		} else if srtt <= base+max(10, base/4) {
			low++
			high = 0
		}
		if congested && high >= 3 && window > minWindow && time.Since(lastChange) > 250*time.Millisecond {
			step := window / 4
			if srtt > base*2 {
				// A doubled smoothed RTT is a queue, not jitter: back off
				// twice as fast in a single step.
				step = window / 2
			}
			next := window - step
			if next >= window {
				next = window - 1
			}
			if next < minWindow {
				next = minWindow
			}
			if next != window {
				window = next
				conn.SetWindowSize(window, window)
				lastChange = time.Now()
				high = 0
				report(srtt)
			}
		}
		if !congested && low >= 3 && window < maxWindow && time.Since(lastChange) > 150*time.Millisecond {
			// Grow fast while the path stays clean so a low starting
			// window costs nothing on a fast resolver.
			step := max(32, window/2)
			next := window + step
			if next > maxWindow {
				next = maxWindow
			}
			if next != window {
				window = next
				conn.SetWindowSize(window, window)
				lastChange = time.Now()
				low = 0
				report(srtt)
			}
		}
	}
}
''' + POOL_CODE
    return text


def apply(root):
    """Patch an extracted dnstt source tree in place; raise on any mismatch."""
    root = Path(root)
    consts = root / 'turbotunnel/consts.go'
    main = root / 'dnstt-client/main.go'
    consts.write_text(patch_consts(consts.read_text(encoding='utf-8')), encoding='utf-8')
    dns = root / 'dnstt-client/dns.go'
    wire = _sub_once(dns.read_text(encoding='utf-8'), 'Class: 4096,',
                     'Class: uint16(ednsSize),', 'EDNS payload size')
    wire = _sub_once(wire, r'initPollDelay += 500 \* time.Millisecond', '', 'initial polling')
    wire = _sub_once(wire, r'maxPollDelay += 10 \* time.Second', '', 'maximum polling')
    wire = _sub_once(wire, r'pollLimit = 16', '', 'burst limit')
    wire = _sub_once(wire, 'pollDelay := initPollDelay',
                     'initPollDelay := time.Duration(pollMS) * time.Millisecond\n'
                     '\tmaxPollDelay := time.Duration(pollMaxMS) * time.Millisecond\n'
                     '\tpollDelay := initPollDelay', 'poll timer')
    # The pinned Go 1.24 module uses synchronous timers; Reset needs no drain.
    wire = _sub_once(wire, r'if !pollTimer.Stop\(\) \{\s*<-pollTimer.C\s*\}\s*pollDelay = initPollDelay',
                     'pollDelay = initPollDelay\n\t\t\tif adaptivePoll { pollDelay = max(20*time.Millisecond, initPollDelay/4) }', 'traffic polling')
    wire = _sub_once(wire, 'pollTimer := time.NewTimer\\(pollDelay\\)',
                     'pollTimer := time.NewTimer(pollDelay)\n\tdefer pollTimer.Stop()', 'timer cleanup')
    resources = Path(__file__).with_name('dnstt')
    for name in ('paths.go', 'paths_test.go', 'session_test.go'):
        shutil.copyfile(resources / (name + '.txt'), main.with_name(name))
    # Pin the QUIC dependency and its transitive checksums for both builds.
    for name in ('go.mod', 'go.sum'):
        shutil.copyfile(resources / name, root / name)
    (root / 'rocketquic').mkdir()
    shutil.copyfile(resources / 'packet.go.txt', root / 'rocketquic/packet.go')
    shutil.copyfile(resources / 'client.go.txt', main.with_name('quic.go'))
    server = root / 'dnstt-server/main.go'
    shutil.copyfile(resources / 'server.go.txt', server.with_name('quic.go'))
    service = server.read_text(encoding='utf-8')
    service = _sub_once(service, r'ln, err := kcp.ServeConn[\s\S]*?defer ln.Close\(\)', '', 'server transport')
    service = _sub_once(service, r'err := acceptSessions\(ln, privkey, mtu, upstream\)',
        r'''if *quicCert != "" || *quicKey != "" {
            if err := serveQUIC(ttConn, mtu, upstream); err != nil { log.Fatal(err) }
            return
        }
        ln, err := kcp.ServeConn(nil, 0, 0, ttConn)
        if err != nil { log.Fatal(err) }
        defer ln.Close()
        err = acceptSessions(ln, privkey, mtu, upstream)''', 'server listener')
    service = _sub_once(service, r'if len\(privkey\) == 0 \{',
                        'if len(privkey) == 0 && *quicCert == "" {', 'server key mode')
    service = _sub_once(service, r'log.Printf\("pubkey %x", noise.PubkeyFromPrivkey\(privkey\)\)',
                        'if *quicCert == "" { log.Printf("pubkey %x", noise.PubkeyFromPrivkey(privkey)) }', 'server key log')
    server.write_text(service, encoding='utf-8')
    dns.write_text(wire, encoding='utf-8')
    source = main.read_text(encoding='utf-8')
    source = _sub_once(source, 'if len\\(pubkey\\) == 0 {', 'if len(pubkey) == 0 && *quicCert == "" {', 'QUIC authentication')
    source = _sub_once(source, r'log.Printf\("effective MTU %d", mtu\)',
        'if *quicCert != "" { return runQUIC(ln,pconn,remoteAddr,mtu) }\n\tlog.Printf("effective MTU %d", mtu)', 'client QUIC mode')
    source = patch_imports(source)
    main.write_text(patch_client_main(source), encoding='utf-8')


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    try:
        apply(sys.argv[1])
    except (OSError, ValueError) as error:
        sys.exit(f'{error} ({UPSTREAM})')
    print('Applied Ragnar Turbo client patch to', sys.argv[1])
