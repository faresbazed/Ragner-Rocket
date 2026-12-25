//go:build linux

package tunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/faresbazed/Ragner-Rocket/internal/aggregate"
)

type resolver struct {
	client *http.Client
	cache  *dnsCache
}

func newResolver(dial aggregate.Dial) *resolver {
	// Use the IP for the SOCKS request; HTTPS still verifies the original name.
	// This avoids needing bootstrap DNS and prevents any direct DNS fallback.
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dial(ctx, "1.1.1.1:443")
		},
		TLSHandshakeTimeout: 8 * time.Second, ForceAttemptHTTP2: true, IdleConnTimeout: 45 * time.Second,
		MaxConnsPerHost: 8, MaxIdleConnsPerHost: 4,
	}
	return &resolver{client: &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, cache: newDNSCache()}
}

func (r *resolver) exchange(ctx context.Context, query []byte) []byte {
	if len(query) < 12 || query[2]&0x80 != 0 {
		return nil
	}
	// Repeated lookups are answered from the short-TTL cache instead of
	// queueing another DoH request behind bulk traffic on the tunnel.
	if r.cache != nil {
		if answer := r.cache.lookup(query); answer != nil {
			return answer
		}
	}
	req, err := http.NewRequestWithContext(ctx, "POST", "https://cloudflare-dns.com/dns-query", bytes.NewReader(query))
	if err != nil {
		return nil
	}
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("User-Agent", "")
	resp, err := r.client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	answer, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil || len(answer) < 12 || len(answer) > 65535 || answer[2]&0x80 == 0 {
		return nil
	}
	// DNS over HTTPS correlates by HTTP stream. Preserve the app's original ID.
	copy(answer[:2], query[:2])
	if r.cache != nil {
		r.cache.store(query, answer)
	}
	return answer
}

func (r *resolver) serve(ctx context.Context, conn net.Conn, stream bool) {
	var size [2]byte
	buf := make([]byte, 4096)
	for ctx.Err() == nil {
		conn.SetDeadline(time.Now().Add(15 * time.Second))
		var n int
		var err error
		if stream {
			if _, err = io.ReadFull(conn, size[:]); err != nil {
				return
			}
			n = int(binary.BigEndian.Uint16(size[:]))
			if n > len(buf) {
				buf = make([]byte, n)
			}
			_, err = io.ReadFull(conn, buf[:n])
		} else {
			n, err = conn.Read(buf)
		}
		if err != nil {
			return
		}
		answer := r.exchange(ctx, buf[:n])
		if answer == nil {
			return
		}
		if stream {
			binary.BigEndian.PutUint16(size[:], uint16(len(answer)))
			if _, err = conn.Write(size[:]); err != nil {
				return
			}
		}
		if _, err = conn.Write(answer); err != nil {
			return
		}
	}
}
