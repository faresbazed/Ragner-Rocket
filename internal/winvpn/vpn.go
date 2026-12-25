package winvpn

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	startupMarker = "sing-box started ("
	// Startup output is kept only long enough to explain a failed start.
	startupCapture = 400
	// Anything beyond this is not needed: startup ends with the marker.
	startupBuffer = 32 << 10
)

// Acknowledge readiness only after sing-box finishes starting the adapter.
// Keep a short sanitised tail of the startup log so a failed start reports the
// real reason; once started, discard the log so browsing destinations are
// never retained.
type startup struct {
	mu    sync.Mutex
	ready chan struct{}
	buf   []byte
	done  bool
}

func (s *startup) Write(p []byte) (int, error) {
	n := len(p)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done {
		return n, nil
	}
	if room := startupBuffer - len(s.buf); room > 0 {
		if len(p) > room {
			p = p[:room]
		}
		s.buf = append(s.buf, p...)
	}
	if i := bytes.Index(s.buf, []byte(startupMarker)); i >= 0 {
		// The adapter is up; never keep what sing-box logs afterwards.
		s.buf = nil
		s.done = true
		close(s.ready)
	}
	return n, nil
}

// Tail returns the last meaningful sanitised line logged before startup
// failed, or "" when sing-box started or wrote nothing useful.
func (s *startup) Tail() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done || len(s.buf) == 0 {
		return ""
	}
	text := sanitizeLog(string(s.buf))
	lines := strings.Split(text, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		if len(line) > startupCapture-100 {
			line = strings.TrimSpace(line[:startupCapture-100]) + "…"
		}
		return line
	}
	return ""
}

// sanitizeLog strips terminal colour escapes and control characters and keeps
// only printable UTF-8 so a stderr snippet is safe to show in the dashboard.
func sanitizeLog(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == 0x1b {
			// Skip CSI/OSC escape sequences such as "\x1b[31m".
			j := i + 1
			if j < len(s) && s[j] == '[' {
				j++
				for j < len(s) && (s[j] < 0x40 || s[j] > 0x7e) {
					j++
				}
			}
			i = j
			continue
		}
		switch {
		case c == '\n' || c == '\t':
			out = append(out, c)
		case c == '\r':
			continue
		case c >= 0x20 && c < 0x7f:
			out = append(out, c)
		case c >= 0x80:
			out = append(out, c) // multi-byte UTF-8 passes through
		}
	}
	return strings.ToValidUTF8(string(out), "")
}

type VPN struct {
	cmd  *exec.Cmd
	done chan struct{}
	stop sync.Once
}

func (v *VPN) Running() bool {
	if v == nil {
		return false
	}
	select {
	case <-v.done:
		return false
	default:
		return true
	}
}

var errStartupExited = errors.New("sing-box exited during startup")

// Start starts the optional adapter. For direct connections pass only the
// first hop (the proxy URL, SSH host or Xray link) as upstream. DNS
// transports bootstrap only their resolver; the remote side dials the rest.
func Start(ctx context.Context, dir string, socksPort int, mode, resolver string, allowUDP bool, upstream ...string) (*VPN, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := available(); err != nil {
		return nil, err
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	data, err := settings(exe, dir, socksPort, mode, resolver, allowUDP, upstream...)
	if err != nil {
		return nil, err
	}
	for attempt := 0; ; attempt++ {
		// On Windows this stops an orphaned sing-box.exe from an interrupted
		// run and removes a stale "Ragnar-Rocket" Wintun adapter, which would
		// otherwise make sing-box fail with "Cannot create a file when that
		// file already exists".
		prepare(dir)
		v, reason, err := launch(ctx, dir, data)
		if err == nil {
			return v, nil
		}
		if errors.Is(err, errStartupExited) {
			// Wintun removes adapters asynchronously. If ours was just torn
			// down, clean up once more and retry before giving up.
			if attempt == 0 && staleAdapter(reason) {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(1200 * time.Millisecond):
				}
				continue
			}
			if reason != "" {
				return nil, fmt.Errorf("Windows could not start the VPN adapter: %s", reason)
			}
			return nil, errors.New("Windows could not start the VPN adapter; close other VPNs and check administrator access")
		}
		return nil, err
	}
}

func launch(ctx context.Context, dir string, data []byte) (*VPN, string, error) {
	cmd := exec.Command(filepath.Join(dir, "sing-box.exe"), "run", "--disable-color", "-c", "stdin")
	cmd.Dir = dir
	cmd.WaitDelay = 2 * time.Second
	cmd.Stdin = bytes.NewReader(data)
	ready := make(chan struct{})
	log := &startup{ready: ready}
	cmd.Stderr = log
	cmd.Stdout = log // os/exec serializes writes when using the same pointer
	setupConsole(cmd)
	if err := cmd.Start(); err != nil {
		return nil, "", errors.New("could not launch sing-box.exe from the Windows engine bundle")
	}
	v := &VPN{cmd: cmd, done: make(chan struct{})}
	go func() { _ = cmd.Wait(); close(v.done) }()
	timer := time.NewTimer(20 * time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		v.Close()
		return nil, "", ctx.Err()
	case <-timer.C:
		v.Close()
		return nil, "", errors.New("Windows VPN adapter startup timed out")
	case <-v.done:
		return nil, log.Tail(), errStartupExited
	case <-ready:
		go func() {
			select {
			case <-ctx.Done():
				v.Close()
			case <-v.done:
			}
		}()
		return v, "", nil
	}
}

// staleAdapter reports the Wintun "file already exists" startup failure that
// happens when the adapter created by an earlier run has not been released.
func staleAdapter(reason string) bool {
	reason = strings.ToLower(reason)
	return strings.Contains(reason, "already exist") || strings.Contains(reason, "cannot create a file")
}

func (v *VPN) Close() {
	if v == nil {
		return
	}
	v.stop.Do(func() {
		if !v.Running() {
			return
		}
		if interrupt(v.cmd.Process.Pid) {
			select {
			case <-v.done:
				return
			case <-time.After(4 * time.Second):
			}
		}
		_ = v.cmd.Process.Kill()
		<-v.done
	})
}
