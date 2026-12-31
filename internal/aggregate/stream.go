package aggregate

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

type attemptResult int

const (
	// attemptStreamed means a downstream byte reached the client; the stream
	// then ran to completion and must never be replayed.
	attemptStreamed attemptResult = iota
	// attemptStalled means the watchdog fired before any downstream byte.
	attemptStalled
	// attemptUpstreamEnded means the lane's connection failed or closed
	// before delivering any downstream byte.
	attemptUpstreamEnded
	// attemptClientGone means the client itself failed.
	attemptClientGone
	// attemptAborted means the run was stopped.
	attemptAborted
)

// stream relays one application stream over the ranked lanes. Until the first
// upstream byte is delivered to the client the stream stays replayable: the
// client's bytes are buffered, and an attempt that stalls (800 ms watchdog,
// scaled for slow lanes) or ends without a byte is dropped and retried on the
// next lane with the buffer replayed. Once any upstream byte has been
// forwarded the stream is never retried or replayed.
func (s *Server) stream(ctx context.Context, c net.Conn, ordered []Lane, addr string) {
	remaining := append([]Lane(nil), ordered...)
	var replay []byte
	replied := false
	for attempts := 0; len(remaining) > 0 && attempts < stallAttempts; attempts++ {
		upstream, idx := dialLanes(ctx, remaining, addr)
		if upstream == nil {
			break
		}
		lane := remaining[idx]
		remaining = append(remaining[:idx:idx], remaining[idx+1:]...)
		if !replied {
			_ = c.SetDeadline(time.Time{})
			if err := reply(c, 0); err != nil {
				upstream.Close()
				return
			}
			replied = true
		}
		// A retired session can return EOF even though the application has
		// left its sending side open. Unblock both copies, including an idle
		// client, for this attempt's connection.
		var stopRetire func() bool
		if scoped, ok := upstream.(interface{ SessionContext() context.Context }); ok {
			stopRetire = context.AfterFunc(scoped.SessionContext(), func() { c.Close(); upstream.Close() })
		}
		res, buf, replayable := s.proxyAttempt(ctx, c, upstream, lane, replay)
		if stopRetire != nil {
			stopRetire()
		}
		replay = buf
		switch res {
		case attemptStreamed, attemptClientGone, attemptAborted:
			upstream.Close()
			return
		case attemptStalled, attemptUpstreamEnded:
			// Nothing was delivered downstream: drop this connection and try
			// the next lane with the buffered request replayed.
			upstream.Close()
			if lane.Failed != nil {
				lane.Failed()
			}
			if !replayable {
				// The client sent more than can be safely replayed.
				return
			}
		}
	}
	if !replied {
		reply(c, 5)
	}
}

// proxyAttempt runs one upstream attempt. Until the first downstream byte is
// forwarded, client bytes are buffered (starting with the replay from any
// earlier attempt) so a stalled attempt can be retried; once a byte reaches
// the client the attempt runs to completion.
func (s *Server) proxyAttempt(ctx context.Context, client, upstream net.Conn, lane Lane, replay []byte) (attemptResult, []byte, bool) {
	var (
		mu         sync.Mutex
		seen       bool
		buf        = replay
		replayable = len(replay) <= maxReplayBytes
		aborting   atomic.Bool
	)
	if !replayable {
		buf = nil
	}
	firstByte := make(chan struct{})
	var firstByteOnce sync.Once
	uploadChanged := make(chan struct{}, 1)
	var uploadDeadline time.Time // protected by mu
	downDone := make(chan struct{})
	clientUpDone := make(chan struct{})
	upEnd := make(chan struct{}, 1)
	upErr := make(chan struct{}, 1)
	clientDead := make(chan struct{}, 1)
	signal := func(ch chan struct{}) {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	// Bound a blocked write, but start the short first-response timeout only
	// after the latest chunk made it upstream. Beyond the replay cap, allow
	// a normal upload to finish and wait longer for its server's response.
	progress := func(writing bool) {
		mu.Lock()
		defer mu.Unlock()
		if seen {
			return
		}
		delay := 30 * time.Second
		if !writing && replayable {
			delay = watchdogDelay(lane)
		}
		uploadDeadline = time.Now().Add(delay)
		signal(uploadChanged)
	}
	write := func(data []byte) bool {
		progress(true)
		n, err := upstream.Write(data)
		s.up.Add(int64(n))
		if err != nil || n != len(data) {
			if !aborting.Load() {
				signal(upErr)
			}
			return false
		}
		progress(false)
		return true
	}

	// client → upstream. Never closes the client on an upstream failure so a
	// retry can keep using it.
	go func() {
		defer close(clientUpDone)
		// Replay before reading another byte, with the same write watchdog.
		if len(replay) > 0 && !write(replay) {
			return
		}
		b := relayBuffers.Get().(*[]byte)
		defer relayBuffers.Put(b)
		for {
			n, rerr := client.Read(*b)
			if n > 0 {
				mu.Lock()
				if !seen && replayable {
					if len(buf)+n > maxReplayBytes {
						replayable = false
						buf = nil
					} else {
						buf = append(buf, (*b)[:n]...)
					}
				}
				mu.Unlock()
				if !write((*b)[:n]) {
					return
				}
			}
			if rerr != nil {
				if aborting.Load() {
					return
				}
				if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
					if cw.CloseWrite() == nil {
						// The client only half-closed its sending side; the
						// response can still arrive.
						return
					}
				}
				// No half close on this connection: mirror relay() and end
				// both directions.
				upstream.Close()
				client.Close()
				return
			}
		}
	}()

	// upstream → client. Before the first byte reaches the client, closing or
	// failing the upstream is reported for a retry instead of ending the
	// client's connection.
	go func() {
		defer close(downDone)
		b := relayBuffers.Get().(*[]byte)
		defer relayBuffers.Put(b)
		for {
			n, rerr := upstream.Read(*b)
			if n > 0 {
				if _, werr := client.Write((*b)[:n]); werr != nil {
					if !aborting.Load() {
						signal(clientDead)
					}
					return
				}
				s.down.Add(int64(n))
				mu.Lock()
				if !seen {
					seen = true
					buf = nil
					replayable = false
				}
				mu.Unlock()
				firstByteOnce.Do(func() { close(firstByte) })
			}
			if rerr != nil {
				if aborting.Load() {
					return
				}
				mu.Lock()
				delivered := seen
				mu.Unlock()
				if !delivered && rerr != io.EOF {
					// A failed connection before any response byte can be
					// retried on another lane; a clean EOF cannot.
					signal(upEnd)
					return
				}
				if rerr == io.EOF {
					if cw, ok := client.(interface{ CloseWrite() error }); ok && cw.CloseWrite() == nil {
						return
					}
				}
				client.Close()
				upstream.Close()
				return
			}
		}
	}()

	var result attemptResult
	var timer *time.Timer
	var timerC <-chan time.Time
waitFirst:
	for {
		select {
		case <-firstByte:
			result = attemptStreamed
			break waitFirst
		case <-uploadChanged:
			mu.Lock()
			remaining := time.Until(uploadDeadline)
			mu.Unlock()
			if timer == nil {
				timer = time.NewTimer(remaining)
				timerC = timer.C
			} else {
				timer.Reset(remaining)
			}
		case <-timerC:
			// A write or response may have raced the expiry.
			mu.Lock()
			moving := seen || time.Now().Before(uploadDeadline)
			mu.Unlock()
			if moving {
				continue
			}
			result = attemptStalled
			break waitFirst
		case <-upEnd:
			result = attemptUpstreamEnded
			break waitFirst
		case <-upErr:
			result = attemptUpstreamEnded
			break waitFirst
		case <-downDone:
			// The upstream ended cleanly (half-close) before sending a byte.
			result = attemptStreamed
			break waitFirst
		case <-clientDead:
			result = attemptClientGone
			break waitFirst
		case <-ctx.Done():
			result = attemptAborted
			break waitFirst
		}
	}
	if timer != nil {
		timer.Stop()
	}
	if result != attemptStreamed {
		aborting.Store(true)
		upstream.Close()
		// Interrupt a client read that would otherwise steal bytes from the
		// next attempt, then let both copies finish before we return.
		_ = client.SetReadDeadline(time.Now())
		<-clientUpDone
		_ = client.SetReadDeadline(time.Time{})
		<-downDone
		mu.Lock()
		finalReplay, finalReplayable := buf, replayable
		mu.Unlock()
		switch result {
		case attemptStalled, attemptUpstreamEnded:
			return result, finalReplay, finalReplayable
		}
		return result, nil, finalReplayable
	}
	// A downstream byte was delivered (or the upstream half-closed cleanly):
	// the stream is no longer replayable. Wait for the upstream→client copy to
	// finish, then for the client's side to finish too, closing both ends if
	// the client→upstream copy fails first.
	select {
	case <-downDone:
	case <-upErr:
		client.Close()
		upstream.Close()
		<-downDone
	case <-ctx.Done():
		client.Close()
		upstream.Close()
		<-downDone
	}
	select {
	case <-clientUpDone:
	case <-upErr:
	case <-ctx.Done():
		client.Close()
		upstream.Close()
	}
	return attemptStreamed, nil, false
}
