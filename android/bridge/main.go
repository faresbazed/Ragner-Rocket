// Android service bridge. The service serializes startup and cleanup on its
// worker. Cancel may run concurrently, including during SSH authentication.
package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/faresbazed/Ragner-Rocket/android/tunnel"
	"github.com/faresbazed/Ragner-Rocket/internal/engine"
)

var session struct {
	sync.Mutex
	ctx    context.Context
	cancel context.CancelFunc
	run    *engine.Run
	vpn    *tunnel.Tunnel
	port   int
}

//export RRBegin
func RRBegin() {
	session.Lock()
	defer session.Unlock()
	session.ctx, session.cancel = context.WithCancel(context.Background())
}

func failure(err error, p engine.Profile) *C.char {
	msg := err.Error()
	for _, v := range []string{p.Link, p.UUID, p.Password, p.PrivateKey, p.KeyPassphrase, p.Proxy, p.Cert, p.Payload, p.PBK} {
		if v != "" {
			msg = strings.ReplaceAll(msg, v, "[hidden]")
		}
	}
	if len(msg) > 420 {
		msg = msg[:420] + "…"
	}
	return C.CString(msg)
}

func envelope(value any, err error) *C.char {
	if err != nil {
		b, _ := json.Marshal(map[string]any{"ok": false, "error": err.Error()})
		return C.CString(string(b))
	}
	b, _ := json.Marshal(map[string]any{"ok": true, "value": value})
	return C.CString(string(b))
}

//export RRStart
func RRStart(data unsafe.Pointer, size C.int) *C.char {
	var cfg struct {
		Profile        engine.Profile
		Engines, Cache string
	}
	if json.Unmarshal(C.GoBytes(data, size), &cfg) != nil || cfg.Profile.Port != 0 && (cfg.Profile.Port < 1024 || cfg.Profile.Port > 65535) {
		return C.CString("Check the profile and bridge port (1024–65535).")
	}
	if os.Setenv("RAGNAR_ENGINE_DIR", cfg.Engines) != nil || os.Setenv("TMPDIR", cfg.Cache) != nil {
		return C.CString("Cannot prepare Android storage.")
	}
	session.Lock()
	ctx := session.ctx
	session.Unlock()
	r, err := engine.Start(ctx, cfg.Profile)
	if err != nil {
		return failure(err, cfg.Profile)
	}
	session.Lock()
	session.run = r
	session.port = r.Port()
	session.Unlock()
	return nil
}

// RRImport reads share links, a backup or an Xray configuration JSON into
// editable profile fields. Reply is a JSON envelope {ok, value|error}.
//
//export RRImport
func RRImport(data unsafe.Pointer, size C.int) *C.char {
	var req struct {
		Link string `json:"link"`
	}
	if json.Unmarshal(C.GoBytes(data, size), &req) != nil {
		return envelope(nil, errors.New("invalid import request"))
	}
	res, err := engine.ImportProfiles(req.Link)
	return envelope(res, err)
}

// RRExport writes a profile back as a share link.
//
//export RRExport
func RRExport(data unsafe.Pointer, size C.int) *C.char {
	var p engine.Profile
	if json.Unmarshal(C.GoBytes(data, size), &p) != nil {
		return envelope(nil, errors.New("invalid export request"))
	}
	link, err := engine.ExportLink(p)
	return envelope(link, err)
}

//export RRAttach
func RRAttach(fd C.int) *C.char {
	session.Lock()
	defer session.Unlock()
	vpn, err := tunnel.Start(int(fd), session.port, session.run != nil && session.run.UDPEnabled())
	if err != nil {
		return C.CString("Cannot start VPN packet forwarding.")
	}
	session.vpn = vpn
	return nil
}

//export RRPing
func RRPing(id C.int) C.int {
	session.Lock()
	defer session.Unlock()
	if session.run == nil || session.run.Ping(int(id)) != nil {
		return 0
	}
	return 1
}

//export RRAutoPing
func RRAutoPing(enabled C.int) C.int {
	session.Lock()
	defer session.Unlock()
	if session.run == nil {
		return 0
	}
	session.run.SetAutoPing(enabled != 0)
	return 1
}

//export RRPingProfile
func RRPingProfile(data unsafe.Pointer, size C.int) C.longlong {
	var p engine.Profile
	if json.Unmarshal(C.GoBytes(data, size), &p) != nil {
		return -1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	ms, err := engine.PingProfile(ctx, p)
	if err != nil {
		return -1
	}
	return C.longlong(ms)
}

//export RRStats
func RRStats() *C.char {
	session.Lock()
	defer session.Unlock()
	var s engine.Stats
	if session.run != nil {
		s = session.run.Stats()
	}
	if session.vpn != nil {
		select {
		case <-session.vpn.Done():
			s.Running = false
		default:
		}
	}
	b, _ := json.Marshal(s)
	return C.CString(string(b))
}

//export RRCancel
func RRCancel() {
	session.Lock()
	defer session.Unlock()
	if session.cancel != nil {
		session.cancel()
	}
}

//export RREnd
func RREnd() {
	RRCancel()
	session.Lock()
	vpn, r := session.vpn, session.run
	session.vpn, session.run, session.ctx, session.cancel = nil, nil, nil, nil
	session.Unlock()
	if vpn != nil {
		vpn.Close()
	}
	if r != nil {
		r.Close()
	}
}
func main() {}
