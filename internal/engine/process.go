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

type buildCommand func(int) ([]string, []byte)

func (r *laneRun) launch(ctx context.Context, name string, build buildCommand, isSOCKS bool) (string, error) {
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
	hideWindow(cmd)
	ln.Close()
	if err = cmd.Start(); err != nil {
		return "", fmt.Errorf("could not start %s", name)
	}
	exited := make(chan struct{})
	r.wg.Add(1)
	go func() { defer r.wg.Done(); cmd.Wait(); close(exited) }()
	ticker := time.NewTicker(75 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-exited:
			return "", fmt.Errorf("%s exited during setup; check the settings and engine version", name)
		case <-ctx.Done():
			return "", fmt.Errorf("%s startup cancelled or timed out", name)
		case <-ticker.C:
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
