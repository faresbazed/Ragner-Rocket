#!/usr/bin/env python3
"""Apply the Ragnar Turbo client tuning to upstream dnstt-client source.

The Ragnar-Panel SlowDNS server runs a patched "Turbo" dnstt-server: large
KCP window (2048 default, -kcp-window 8000 on the live VPS), aggressive
no-delay, immediate ACKs and large smux buffers. The stock dnstt-client built from the same upstream
release still advertises a KCP window of 64 packets and 128-packet queues,
so every SlowDNS lane is capped at 64 packets in flight per round trip. On
a 150 ms resolver that is roughly 40-80 KB/s per lane no matter how fast
the server is.

This patch brings the client in line with the server it talks to:

  * turbotunnel.QueueSize 128 -> 1024 (send/receive queues sized for the
    larger in-flight window).
  * KCP SetNoDelay(1, 10, 2, 1), SetACKNoDelay(true), SetWriteDelay(false),
    matching the panel's Turbo server.
  * Adaptive KCP window: starts at 64 packets, grows to 512 while the
    connection's smoothed RTT stays near its baseline, and backs off to 64
    when RTT inflation shows queueing on the resolver. Flags:
      -kcp-window N      largest window (default 512; 0 keeps the stock 64)
      -kcp-min-window N  smallest window (default 64)
  * smux per-stream buffer 1 MB -> 2 MB and session receive buffer -> 8 MB
    so concurrent SSH channels do not head-of-line block each other.
  * DoH transport: 32 -> 64 concurrent senders for the larger window.

The patch fails loudly if any anchor in the upstream source is missing.
It is applied by scripts/engines.py (Windows build) and
scripts/android_engines.py (Android build) to the pinned dnstt source.
"""
from pathlib import Path
import re
import sys

UPSTREAM = 'dnstt v1.20260501.0 (net2share/dnstt)'


def _sub_once(text, pattern, repl, label, flags=0):
    updated, count = re.subn(pattern, repl, text, count=1, flags=flags)
    if count != 1:
        raise ValueError(f'dnstt patch anchor missing: {label}')
    return updated


def patch_consts(text):
    return _sub_once(
        text,
        r'const QueueSize = 128\b',
        'const QueueSize = 1024 // Ragnar Turbo client: queues for the adaptive KCP window',
        'turbotunnel QueueSize',
    )


def patch_client_main(text):
    text = _sub_once(
        text,
        r'\tflag\.StringVar\(&udpAddr, "udp", "", "address of UDP DNS resolver"\)\n',
        '\tflag.StringVar(&udpAddr, "udp", "", "address of UDP DNS resolver")\n'
        '\tflag.IntVar(&kcpWindowMax, "kcp-window", 512, "largest adaptive KCP window in packets; 0 keeps the upstream 64")\n'
        '\tflag.IntVar(&kcpWindowMin, "kcp-min-window", 64, "smallest adaptive KCP window in packets")\n',
        'KCP window flags',
    )
    text = _sub_once(
        text,
        r'(func run\(pubkey \[\]byte, domain dns\.Name, localAddr \*net\.TCPAddr, remoteAddr net\.Addr, pconn net\.PacketConn\) error \{\n)',
        '// Adaptive KCP window bounds. The panel\'s Turbo dnstt-server negotiates\n'
        '// a window of 2048; the upstream client advertised 64 and queued 128.\n'
        'var (\n'
        '\tkcpWindowMin = 64\n'
        '\tkcpWindowMax = 512\n'
        ')\n\n'
        '\\1',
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
        '\tif maxWindow > minWindow {\n'
        '\t\twindow = maxWindow / 2\n'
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
        r'pconn, err := NewHTTPPacketConn\(rt, dohURL, 32\)',
        'pconn, err := NewHTTPPacketConn(rt, dohURL, 64)',
        'DoH senders',
    )
    text = text.rstrip() + '''

// adaptWindow grows the KCP window while the smoothed round-trip time stays
// near its baseline and shrinks it when queueing delay builds up on the DNS
// resolver. KCP runs with congestion control disabled (nc=1), so this window
// is the only limit on how many DNS-carried packets a lane keeps in flight.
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
			next := window * 3 / 4
			if next < window-32 {
				next = window - 32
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
			step := max(32, window/4)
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
'''
    return text


def apply(root):
    """Patch an extracted dnstt source tree in place; raise on any mismatch."""
    root = Path(root)
    consts = root / 'turbotunnel/consts.go'
    main = root / 'dnstt-client/main.go'
    consts.write_text(patch_consts(consts.read_text(encoding='utf-8')), encoding='utf-8')
    main.write_text(patch_client_main(main.read_text(encoding='utf-8')), encoding='utf-8')


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    try:
        apply(sys.argv[1])
    except (OSError, ValueError) as error:
        sys.exit(f'{error} ({UPSTREAM})')
    print('Applied Ragnar Turbo client patch to', sys.argv[1])
