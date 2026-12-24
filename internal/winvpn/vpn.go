package winvpn

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
)

// Acknowledge readiness only after sing-box finishes starting the adapter.
// Discard the rest of its log, which can include browsing destinations.
type startup struct {
	ready chan struct{}
	tail  []byte
}

func (s *startup) Write(p []byte) (int, error) {
	const marker = "sing-box started ("
	if s.ready != nil {
		s.tail = append(s.tail, p...)
		if bytes.Contains(s.tail, []byte(marker)) {
			close(s.ready)
			s.ready = nil
			s.tail = nil
		} else if len(s.tail) >= len(marker) {
			s.tail = append(s.tail[:0], s.tail[len(s.tail)-len(marker)+1:]...)
		}
	}
	return len(p), nil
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
	cmd := exec.Command(filepath.Join(dir, "sing-box.exe"), "run", "--disable-color", "-c", "stdin")
	cmd.Dir = dir
	cmd.WaitDelay = 2 * time.Second
	cmd.Stdin = bytes.NewReader(data)
	ready := make(chan struct{})
	cmd.Stderr = &startup{ready: ready}
	cmd.Stdout = cmd.Stderr // os/exec serializes writes when using the same pointer
	setupConsole(cmd)
	if err = cmd.Start(); err != nil {
		return nil, errors.New("could not launch sing-box.exe from the Windows engine bundle")
	}
	v := &VPN{cmd: cmd, done: make(chan struct{})}
	go func() { _ = cmd.Wait(); close(v.done) }()
	timer := time.NewTimer(20 * time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		v.Close()
		return nil, ctx.Err()
	case <-timer.C:
		v.Close()
		return nil, errors.New("Windows VPN adapter startup timed out")
	case <-v.done:
		return nil, errors.New("Windows could not start the VPN adapter; close other VPNs and check administrator access")
	case <-ready:
		go func() {
			select {
			case <-ctx.Done():
				v.Close()
			case <-v.done:
			}
		}()
		return v, nil
	}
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
