package bond

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// ServerConfig describes the daemon: it accepts lanes on loopback
// (behind the panel's fe_slowdns HAProxy entry) and reassembles each
// session's stream into one connection to the local target.
type ServerConfig struct {
	Config
	// Upstream dials the session's target. It is called once per
	// session, when the first data byte arrives, so a probe or an idle
	// lane costs no backend connection.
	Upstream func(ctx context.Context) (net.Conn, error)
}

// Server groups lanes into sessions by session id and runs one upstream
// relay per session.
type Server struct {
	cfg ServerConfig

	mu       sync.Mutex
	sessions map[[16]byte]*serverSession

	ctx    context.Context
	cancel context.CancelFunc
}

type serverSession struct {
	conn     *Conn
	sid      [16]byte
	label    string
	owner    *Server
	upstream atomic.Pointer[net.Conn]
}

func (ss *serverSession) setUpstream(c net.Conn) { ss.upstream.Store(&c) }

// closeUpstream closes the session's upstream, if any, so a daemon
// shutdown unblocks the response pump.
func (ss *serverSession) closeUpstream() {
	if p := ss.upstream.Load(); p != nil {
		(*p).Close()
	}
}

// NewServer creates the daemon. Call Serve to accept lanes.
func NewServer(cfg ServerConfig) *Server {
	if cfg.Upstream == nil {
		cfg.Upstream = func(context.Context) (net.Conn, error) {
			return nil, errors.New("ragnar-bond: no upstream configured")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Server{cfg: cfg, sessions: make(map[[16]byte]*serverSession), ctx: ctx, cancel: cancel}
}

// Serve accepts lane connections until the listener closes.
func (s *Server) Serve(ln net.Listener) error {
	defer ln.Close()
	go func() {
		<-s.ctx.Done()
		ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.lane(conn)
	}
}

// Close stops the daemon and every session it serves.
func (s *Server) Close() {
	s.cancel()
	s.mu.Lock()
	sessions := make([]*serverSession, 0, len(s.sessions))
	for _, ss := range s.sessions {
		sessions = append(sessions, ss)
	}
	s.mu.Unlock()
	for _, ss := range sessions {
		ss.closeUpstream()
		ss.conn.Close()
		ss.conn.wait()
	}
}

// Sessions reports how many sessions the daemon is serving.
func (s *Server) Sessions() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions)
}

// lane reads one lane's handshake and joins it to its session.
func (s *Server) lane(conn net.Conn) {
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	sid, err := readClientHello(conn)
	if err != nil {
		conn.Close()
		return
	}
	if err := writeServerHello(conn); err != nil {
		conn.Close()
		return
	}
	conn.SetDeadline(time.Time{})
	s.mu.Lock()
	ss, ok := s.sessions[sid]
	if !ok {
		ss = &serverSession{conn: newConn(newSession(s.cfg.Config, nil)), sid: sid, label: labelOf(sid), owner: s}
		s.sessions[sid] = ss
		s.mu.Unlock()
		go ss.relay(s.ctx, s.cfg.Upstream)
	} else {
		s.mu.Unlock()
	}
	index := ss.conn.sess.nextLaneIndex()
	ss.conn.sess.addLane(conn, index, ss.label)
}

// drop removes the session once its relay has finished.
func (ss *serverSession) drop() {
	ss.owner.mu.Lock()
	if cur, ok := ss.owner.sessions[ss.sid]; ok && cur == ss {
		delete(ss.owner.sessions, ss.sid)
	}
	ss.owner.mu.Unlock()
}

// relay pumps the reassembled client stream into the upstream target
// and the response back across the lanes. The upstream is dialed on
// the first data byte, so bond probes never open a backend connection;
// a client that only closes without sending anything is dropped.
func (ss *serverSession) relay(ctx context.Context, upstream func(context.Context) (net.Conn, error)) {
	defer ss.drop()
	defer ss.conn.Close()

	var up net.Conn
	var upOnce sync.Once
	dialed := make(chan struct{})
	pumpDone := make(chan struct{})
	dial := func() net.Conn {
		upOnce.Do(func() {
			dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			up, _ = upstream(dialCtx)
			close(dialed)
			if up != nil {
				ss.setUpstream(up)
			}
		})
		return up
	}
	// Upstream → client, started once the first data byte forced the
	// dial so the response follows the request through the same lanes.
	go func() {
		defer close(pumpDone)
		select {
		case <-dialed:
		case <-ctx.Done():
			return
		}
		if up == nil {
			return
		}
		buf := make([]byte, 32*1024)
		for {
			n, err := up.Read(buf)
			if n > 0 {
				if _, werr := ss.conn.Write(buf[:n]); werr != nil {
					up.Close()
					ss.conn.Close()
					return
				}
			}
			if err != nil {
				ss.conn.CloseWrite()
				up.Close()
				ss.conn.Close()
				return
			}
		}
	}()
	// Client → upstream.
	buf := make([]byte, 32*1024)
	for {
		n, err := ss.conn.Read(buf)
		if n > 0 {
			if out := dial(); out != nil {
				if _, werr := out.Write(buf[:n]); werr != nil {
					up.Close()
					ss.conn.Close()
					return
				}
			} else {
				ss.conn.Close()
				return
			}
		}
		if err != nil {
			if up != nil && err == io.EOF {
				if cw, ok := up.(interface{ CloseWrite() error }); ok {
					cw.CloseWrite()
				} else {
					up.Close()
				}
				// Keep serving the response until it ends.
				<-pumpDone
				return
			}
			if up != nil {
				up.Close()
				<-pumpDone
			}
			return
		}
	}
}

func labelOf(sid [16]byte) string {
	const hex = "0123456789abcdef"
	out := make([]byte, 8)
	for i := 0; i < 4; i++ {
		out[i*2] = hex[sid[i]>>4]
		out[i*2+1] = hex[sid[i]&0xf]
	}
	return string(out)
}
