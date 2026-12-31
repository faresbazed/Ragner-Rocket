// Package desktop serves the embedded interface to a local desktop session.
package desktop

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/faresbazed/Ragner-Rocket/internal/engine"
	"github.com/faresbazed/Ragner-Rocket/internal/winvpn"
)

//go:embed ui/*
var assets embed.FS

const Version = "0.5.7"

type profile struct {
	engine.Profile
	ID string `json:"id"`
}

// newID gives a saved profile an identity that survives renaming and editing.
func newID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return ""
	}
	return hex.EncodeToString(b[:])
}

type controller struct {
	mu                  sync.Mutex
	dir, state, problem string
	start               time.Time
	cancel              context.CancelFunc
	done                chan struct{}
	run                 *engine.Run
	current             profile
	active              string
}

func (c *controller) connect(root context.Context, p profile) error {
	if p.Sessions < 1 || p.Sessions > 32 {
		return errors.New("Choose between 1 and 32 sessions.")
	}
	if !admin() {
		return errors.New("Ragnar-Rocket routes every app through a Windows VPN. Exit, right-click the app and choose Run as administrator.")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if root.Err() != nil || c.cancel != nil {
		return errors.New("Disconnect the running profile first.")
	}
	ctx, cancel := context.WithCancel(root)
	c.cancel = cancel
	c.done = make(chan struct{})
	c.current = p
	c.active = p.ID
	c.state = "starting"
	c.problem = ""
	go c.serve(ctx, cancel, p, c.done)
	return nil
}
func (c *controller) serve(ctx context.Context, cancel context.CancelFunc, p profile, done chan struct{}) {
	var vpn *winvpn.VPN
	run, err := engine.Start(ctx, p.Profile)
	if err == nil && ctx.Err() == nil {
		vpn, err = winvpn.Start(ctx, c.dir, run.Port(), p.Mode, p.Resolver, run.UDPEnabled(), p.Profile.UpstreamHosts()...)
	}
	if err == nil && ctx.Err() == nil {
		c.mu.Lock()
		c.run = run
		c.start = time.Now()
		if ctx.Err() == nil {
			c.state = "online"
		}
		c.mu.Unlock()
		t := time.NewTicker(time.Second)
	loop:
		for {
			select {
			case <-ctx.Done():
				break loop
			case <-t.C:
				if !run.Stats().Running || (vpn != nil && !vpn.Running()) {
					err = errors.New("The VPN adapter stopped. Reconnect to start it again.")
					break loop
				}
			}
		}
		t.Stop()
	}
	c.mu.Lock()
	c.run = nil
	c.state = "stopping"
	c.mu.Unlock()
	if vpn != nil {
		vpn.Close()
	}
	if run != nil {
		run.Close()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil && ctx.Err() == nil {
		c.problem = cleanError(err, p)
	}
	cancel()
	c.cancel = nil
	c.state = "idle"
	c.current = profile{}
	close(done)
}
func cleanError(err error, p profile) string {
	s := err.Error()
	for _, v := range []string{p.Link, p.UUID, p.Password, p.PrivateKey, p.KeyPassphrase, p.Proxy, p.Cert, p.Payload, p.PBK} {
		if v != "" {
			s = strings.ReplaceAll(s, v, "[hidden]")
		}
	}
	if len(s) > 420 {
		s = s[:420] + "…"
	}
	return s
}
func (c *controller) stop() chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cancel != nil {
		c.state = "stopping"
		c.cancel()
	}
	return c.done
}
func (c *controller) sessionAction(op string, p profile) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != "online" || c.run == nil {
		return errors.New("Connect a profile first.")
	}
	if op == "autoPing" {
		c.run.SetAutoPing(p.AutoPing)
		return nil
	}
	return c.run.Ping(p.Sessions)
}
func (c *controller) status() any {
	c.mu.Lock()
	defer c.mu.Unlock()
	var stats engine.Stats
	seconds := 0
	port := 0
	if c.run != nil {
		stats = c.run.Stats()
		seconds = int(time.Since(c.start) / time.Second)
		port = c.run.Port()
	}
	return map[string]any{"version": Version, "windows": runtime.GOOS == "windows", "admin": admin(), "state": c.state, "error": c.problem, "stats": stats, "seconds": seconds, "port": port, "mode": c.current.Mode, "sessions": c.current.Sessions, "vpn": true, "active": c.active}
}

type vault struct {
	mu   sync.Mutex
	path string
}

func (v *vault) update(op string, p profile) ([]profile, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	list := []profile{}
	data, err := os.ReadFile(v.path)
	if err == nil {
		data, err = seal(data, false)
		if err != nil || json.Unmarshal(data, &list) != nil {
			return nil, errors.New("Cannot open profiles for this Windows account.")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if op == "profiles" {
		return list, nil
	}
	p.Name = strings.TrimSpace(p.Name)
	if len(p.Name) == 0 || len(p.Name) > 160 {
		return nil, errors.New("Enter a short profile name.")
	}
	// A profile keeps its identity when it is renamed or edited, so editing
	// one never leaves a second copy behind.
	index := -1
	for i, q := range list {
		if (p.ID != "" && q.ID == p.ID) || strings.EqualFold(q.Name, p.Name) {
			index = i
			break
		}
	}
	if index >= 0 {
		if p.ID == "" {
			p.ID = list[index].ID
		}
		list = append(list[:index], list[index+1:]...)
	}
	if p.ID == "" {
		p.ID = newID()
	}
	if op == "save" {
		list = append([]profile{p}, list...)
	}
	if len(list) > 50 {
		return nil, errors.New("Remove a saved profile before adding another.")
	}
	plain, err := json.Marshal(list)
	if err != nil {
		return nil, err
	}
	enc, err := seal(plain, true)
	if err != nil {
		return nil, err
	}
	if err = os.MkdirAll(filepath.Dir(v.path), 0700); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(filepath.Dir(v.path), "profiles-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(enc)
	e := f.Close()
	if err != nil {
		return nil, err
	}
	if e != nil {
		return nil, e
	}
	if err = os.Rename(f.Name(), v.path); err != nil {
		return nil, err
	}
	return list, nil
}
func Run(parent context.Context) error {
	base, err := os.UserConfigDir()
	if err != nil {
		return err
	}
	dir, clean, err := binaries()
	if err != nil {
		return fmt.Errorf("Cannot unpack the engines: %w", err)
	}
	defer clean()
	if err = os.Setenv("RAGNAR_ENGINE_DIR", dir); err != nil {
		return err
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	host := ln.Addr().String()
	origin := "http://" + host
	var key [32]byte
	if _, err = rand.Read(key[:]); err != nil {
		return err
	}
	token := hex.EncodeToString(key[:])
	ctx, exit := context.WithCancel(parent)
	defer exit()
	c := &controller{dir: dir, state: "idle"}
	v := &vault{path: filepath.Join(base, "Ragnar-Rocket", "profiles.dat")}
	var last atomic.Int64
	last.Store(time.Now().Add(70 * time.Second).Unix())
	// File associations can register incompatible JS or SVG types on Windows.
	for ext, media := range map[string]string{".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".woff2": "font/woff2"} {
		if err := mime.AddExtensionType(ext, media); err != nil {
			return err
		}
	}
	files, _ := fs.Sub(assets, "ui")
	static := http.FileServer(http.FS(files))
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
		if r.Host != host {
			http.Error(w, "Invalid host", 403)
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			if r.Method != "GET" {
				http.Error(w, "GET only", 405)
				return
			}
			static.ServeHTTP(w, r)
			return
		}
		if r.Method != "POST" || r.Header.Get("Origin") != origin || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Rocket")), []byte(token)) != 1 {
			http.Error(w, "Invalid dashboard session", 403)
			return
		}
		last.Store(time.Now().Unix())
		w.Header().Set("Content-Type", "application/json")
		op := strings.TrimPrefix(r.URL.Path, "/api/")
		var p profile
		var val any = struct{}{}
		var problem error
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10))
		d.DisallowUnknownFields()
		if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF {
			problem = errors.New("Check the profile fields or reduce the size.")
		} else {
			switch op {
			case "status":
				val = c.status()
			case "ping", "autoPing":
				problem = c.sessionAction(op, p)
			case "pingProfile":
				ms, err := engine.PingProfile(r.Context(), p.Profile)
				if err != nil {
					ms = -1
				}
				val = ms
			case "openOpenVPN", "importOpenVPN":
				c.mu.Lock()
				idle := c.state == "idle"
				c.mu.Unlock()
				if !idle {
					problem = errors.New("Disconnect Ragnar first.")
				} else {
					problem = openVPN(op == "importOpenVPN")
				}
			case "connect":
				problem = c.connect(ctx, p)
			case "disconnect":
				c.stop()
			case "quit":
				defer exit()
			case "profiles", "save", "delete":
				val, problem = v.update(op, p)
			case "parse":
				// Read links, a backup or an Xray configuration into editable
				// profile fields so the dashboard can show and change everything.
				val, problem = engine.ImportProfiles(p.Link)
			case "export":
				// Write the current profile back as a share link.
				var link string
				link, problem = engine.ExportLink(p.Profile)
				if problem == nil {
					val = map[string]string{"link": link}
				}
			default:
				http.NotFound(w, r)
				return
			}
		}
		if problem != nil {
			w.WriteHeader(400)
			val = map[string]string{"error": problem.Error()}
		}
		json.NewEncoder(w).Encode(val)
	})
	srv := &http.Server{Handler: h, ReadTimeout: 6 * time.Second, WriteTimeout: 8 * time.Second, IdleTimeout: 65 * time.Second, MaxHeaderBytes: 16384}
	result := make(chan error, 1)
	go func() { result <- srv.Serve(ln) }()
	defer srv.Close()
	if err = launch(origin + "/#" + token); err != nil {
		return err
	}
	if err = lockChildren(); err != nil {
		return fmt.Errorf("Cannot supervise tunnel processes: %w", err)
	}
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case err = <-result:
			break loop
		case <-t.C:
			if time.Now().Unix()-last.Load() > 100 {
				break loop
			}
		}
	}
	exit()
	deadline, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	srv.Shutdown(deadline)
	if done := c.stop(); done != nil {
		select {
		case <-done:
		case <-time.After(10 * time.Second):
		}
	}
	return err
}
