package bond

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

// Dialer opens one lane connection to a local transport endpoint. The
// engine uses the loopback default; tests swap in-memory pipes in.
type Dialer func(ctx context.Context, endpoint string) (net.Conn, error)

// DefaultDialer dials a TCP endpoint like a plain client.
func DefaultDialer(ctx context.Context, endpoint string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", endpoint)
}

// ClientConfig describes one bonded stream the client opens.
type ClientConfig struct {
	Config
	// Endpoints are the local lane listeners, one per resolver.
	Endpoints []string
	// Labels name the resolvers for the session statistics.
	Labels []string
	// Dial opens a lane; DefaultDialer when nil.
	Dial Dialer
	// Verified skips waiting for the daemon's accept when the engine
	// already proved this lane generation reaches ragnar-bond.
	Verified bool
	// Sink receives the per-lane telemetry while the session lives.
	Sink StatSink
	// HandshakeTimeout bounds the accept wait (6 s).
	HandshakeTimeout time.Duration
}

func (c *ClientConfig) dial() Dialer {
	if c.Dial == nil {
		return DefaultDialer
	}
	return c.Dial
}

func (c *ClientConfig) handshakeTimeout() time.Duration {
	if c.HandshakeTimeout <= 0 {
		return 6 * time.Second
	}
	return c.HandshakeTimeout
}

// Dial opens one lane per endpoint, registers them under one session
// id and returns the bonded stream. When no lane answers with the
// ragnar-bond handshake the error wraps ErrNotBonded and the caller
// falls back to the single-lane path.
func Dial(ctx context.Context, cfg ClientConfig) (*Conn, error) {
	if len(cfg.Endpoints) == 0 {
		return nil, errors.New("ragnar-bond: no lane endpoints")
	}
	if len(cfg.Labels) < len(cfg.Endpoints) {
		labels := make([]string, len(cfg.Endpoints))
		copy(labels, cfg.Labels)
		for i := len(cfg.Labels); i < len(cfg.Endpoints); i++ {
			labels[i] = cfg.Endpoints[i]
		}
		cfg.Labels = labels
	}
	var sid [16]byte
	if _, err := rand.Read(sid[:]); err != nil {
		return nil, err
	}
	s := newSession(cfg.Config, cfg.Sink)
	s.awaitHello = true
	timeout := cfg.handshakeTimeout()
	conns := make([]net.Conn, len(cfg.Endpoints))
	errs := make([]error, len(cfg.Endpoints))
	var wg sync.WaitGroup
	for i, ep := range cfg.Endpoints {
		wg.Add(1)
		go func(i int, ep string) {
			defer wg.Done()
			dialCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			conn, err := cfg.dial()(dialCtx, ep)
			if err != nil {
				errs[i] = err
				return
			}
			conn.SetWriteDeadline(time.Now().Add(timeout))
			if _, err := conn.Write(helloClient(nil, sid)); err != nil {
				conn.Close()
				errs[i] = err
				return
			}
			conns[i] = conn
		}(i, ep)
	}
	wg.Wait()
	for i, c := range conns {
		if c != nil {
			s.addLane(c, i, cfg.Labels[i])
		}
	}
	if len(s.lanes) == 0 {
		for _, err := range errs {
			if err != nil {
				s.teardown()
				return nil, err
			}
		}
		s.teardown()
		return nil, errors.New("ragnar-bond: no lane connected")
	}
	s.start()
	if cfg.Verified {
		return newConn(s), nil
	}
	// Wait until one lane answers with the daemon accept, so an
	// un-upgraded server is detected before the caller's first bytes.
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-s.helloOk:
		return newConn(s), nil
	case <-s.allDead:
		s.teardown()
		if err := s.errHello(); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%w: no lane accepted", ErrNotBonded)
	case <-timer.C:
		s.teardown()
		if err := s.errHello(); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%w: no lane accepted in %s", ErrNotBonded, timeout)
	case <-ctx.Done():
		s.teardown()
		return nil, ctx.Err()
	}
}

// Probe checks whether the endpoint reaches a ragnar-bond daemon by
// opening one lane and waiting for its accept. It closes the lane
// again; the daemon dials its upstream only on the first data frame, so
// a probe costs one round trip and no backend connection. Every
// failure to obtain the accept reports ErrNotBonded with its cause: a
// non-bond server may answer with its SSH banner, or reset the lane
// without ever reading the hello, and both mean "bonding is not
// available here, use the single-lane path".
func Probe(ctx context.Context, endpoint string, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := DefaultDialer(dialCtx, endpoint)
	if err != nil {
		return fmt.Errorf("%w: cannot reach the lane: %v", ErrNotBonded, err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	var sid [16]byte
	if _, err := rand.Read(sid[:]); err != nil {
		return fmt.Errorf("%w: cannot prepare the lane: %v", ErrNotBonded, err)
	}
	if _, err := conn.Write(helloClient(nil, sid)); err != nil {
		return fmt.Errorf("%w: cannot send the lane hello: %v", ErrNotBonded, err)
	}
	return readServerHello(conn)
}
