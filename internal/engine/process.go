package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/faresbazed/Ragner-Rocket/internal/aggregate"
)

func binary(name string) (string, error) {
	dir := os.Getenv("RAGNAR_ENGINE_DIR")
	if dir == "" {
		exe, err := os.Executable()
		if err != nil {
			return "", err
		}
		dir = filepath.Dir(exe)
	}
	if !filepath.IsAbs(dir) {
		return "", errors.New("engine folder must be an absolute path")
	}
	if runtime.GOOS == "windows" {
		name += ".exe"
	} else if runtime.GOOS == "android" {
		// Only execute binaries installed by Android in nativeLibraryDir.
		name = "lib" + strings.TrimSuffix(name, "-client") + ".so"
	}
	path := filepath.Join(dir, name)
	if st, e := os.Stat(path); e != nil || !st.Mode().IsRegular() {
		return "", fmt.Errorf("%s is missing from the engine folder", name)
	}
	return path, nil
}

// ring keeps the tail of an engine's diagnostics for the next error message.
type ring struct {
	mu  sync.Mutex
	buf []byte
	// onLine receives every complete line an engine writes (used for
	// dnstt-client's KCP window telemetry).
	onLine func(string)
	part   []byte
}

func (r *ring) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.buf = append(r.buf, p...)
	if len(r.buf) > 8192 {
		r.buf = r.buf[len(r.buf)-8192:]
	}
	if r.onLine != nil {
		r.part = append(r.part, p...)
		for {
			i := bytes.IndexByte(r.part, '\n')
			if i < 0 {
				break
			}
			line := string(r.part[:i])
			r.part = r.part[i+1:]
			r.onLine(line)
		}
		if len(r.part) > 1024 {
			r.part = nil
		}
	}
	return len(p), nil
}

// contains reports whether the captured output includes s.
func (r *ring) contains(s string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return bytes.Contains(r.buf, []byte(s))
}

// tail returns the last lines the engine wrote, without its own noise prefix.
func (r *ring) tail() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := strings.TrimSpace(string(r.buf))
	if s == "" {
		return ""
	}
	lines := strings.Split(s, "\n")
	if len(lines) > 6 {
		lines = lines[len(lines)-6:]
	}
	s = strings.TrimSpace(strings.Join(lines, " "))
	if len(s) > 600 {
		s = s[len(s)-600:]
	}
	return ": " + s
}

type buildCommand func(int) ([]string, []byte)

func (r *laneRun) launch(ctx context.Context, name string, build buildCommand, isSOCKS bool) (string, error) {
	if r.stderr == nil {
		r.stderr = &ring{}
	}
	if name == "dnstt-client" {
		// Its KCP window log lines carry the queue signal the pool
		// watches for congestion.
		r.stderr.onLine = r.observeKCP
	}
	return r.launchRing(ctx, name, build, isSOCKS, r.stderr)
}

// launchRing starts one engine process announcing on an ephemeral
// loopback port. ring captures its diagnostics; the per-resolver bond
// instances each bring their own so their KCP telemetry stays apart.
func (r *laneRun) launchRing(ctx context.Context, name string, build buildCommand, isSOCKS bool, out *ring) (string, error) {
	path, err := binary(name)
	if err != nil {
		return "", err
	}
	ln, err := listen(0)
	if err != nil {
		return "", errors.New("cannot allocate local engine port")
	}
	ep := ln.Addr().String()
	args, stdin := build(ln.Addr().(*net.TCPAddr).Port)
	cmd := exec.CommandContext(r.ctx, path, args...)
	cmd.Dir = filepath.Dir(path)
	// Do not inherit unrelated credentials, Xray config directories or SIP003
	// overrides. Keep the OS runtime, CA store and standard system paths.
	cmd.Env = []string{}
	for _, key := range []string{"SystemRoot", "WINDIR", "SystemDrive", "TEMP", "TMP", "TMPDIR", "USERPROFILE", "LOCALAPPDATA", "ProgramData", "PATH", "LANG", "TZ", "SSL_CERT_FILE", "SSL_CERT_DIR"} {
		if value, ok := os.LookupEnv(key); ok {
			cmd.Env = append(cmd.Env, strings.Join([]string{key, value}, "="))
		}
	}
	cmd.WaitDelay = 2 * time.Second
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	if out == nil {
		out = &ring{}
	}
	// Xray logs to stdout, so both streams are kept for the error message.
	cmd.Stdout = out
	cmd.Stderr = out
	hideWindow(cmd)
	ln.Close()
	if err = cmd.Start(); err != nil {
		return "", fmt.Errorf("could not start %s", name)
	}
	exited := make(chan struct{})
	r.wg.Add(1)
	go func() { defer r.wg.Done(); cmd.Wait(); close(exited) }()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	// dnstt-client logs "effective MTU" right after its local listener is up.
	// A TCP connect probe would open an empty stream through the tunnel to
	// the server's SSH target (Dropbear reports "Exit before auth"), so wait
	// for that log line instead of connecting.
	waitForLog := name == "dnstt-client"
	for {
		select {
		case <-exited:
			return "", fmt.Errorf("%s exited during setup%s", name, r.diagnostic())
		case <-ctx.Done():
			return "", fmt.Errorf("%s startup cancelled or timed out", name)
		case <-ticker.C:
			if waitForLog {
				if out.contains("effective MTU") {
					select {
					case <-exited:
						return "", fmt.Errorf("%s exited during setup%s", name, r.diagnostic())
					default:
					}
					r.watch(func() { <-exited })
					return ep, nil
				}
				continue
			}
			c, e := aggregate.Direct(ctx, ep)
			if e != nil {
				continue
			}
			stop := context.AfterFunc(ctx, func() { c.Close() })
			if isSOCKS {
				e = aggregate.Negotiate(c, "", "")
			}
			stop()
			c.Close()
			if e != nil {
				return "", fmt.Errorf("%s did not provide a working SOCKS5 endpoint", name)
			}
			r.watch(func() { <-exited })
			return ep, nil
		}
	}
}
