//go:build linux

package tunnel

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faresbazed/Ragner-Rocket/internal/aggregate"
)

// dnsMessage builds a query and (with answerTTL > 0) its single A answer.
func dnsQuery(id uint16, name string) []byte {
	b := []byte{byte(id >> 8), byte(id), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	start := 0
	for i := 0; i <= len(name); i++ {
		if i == len(name) || name[i] == '.' {
			b = append(b, byte(i-start))
			b = append(b, name[start:i]...)
			start = i + 1
		}
	}
	b = append(b, 0, 0, 1, 0, 1) // root + QTYPE A + QCLASS IN
	return b
}

func dnsAnswer(query []byte, ttl uint32) []byte {
	b := append([]byte(nil), query...)
	b[2], b[3] = 0x81, 0x80 // response, RD+RA
	b[6], b[7] = 0, 1       // one answer
	// name pointer to the question at offset 12, A, IN, TTL, RDLENGTH 4
	b = append(b, 0xc0, 0x0c, 0, 1, 0, 1)
	b = binary.BigEndian.AppendUint32(b, ttl)
	b = append(b, 0, 4, 1, 2, 3, 4)
	return b
}

func answerTTL(t *testing.T, answer []byte) uint32 {
	t.Helper()
	// question ends right before the answer; find the 0xc0 0x0c pointer.
	for i := 12; i+12 <= len(answer); i++ {
		if answer[i] == 0xc0 && answer[i+1] == 0x0c {
			return binary.BigEndian.Uint32(answer[i+6 : i+10])
		}
	}
	t.Fatalf("answer has no record: %x", answer)
	return 0
}

// Repeated lookups are answered from cache with the caller's ID and aged TTLs
// until the record expires.
func TestDNSCache(t *testing.T) {
	var requests atomic.Int32
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		query, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(dnsAnswer(query, 60))
	}))
	t.Cleanup(fixture.Close)

	r := newResolver(func(ctx context.Context, _ string) (net.Conn, error) {
		return aggregate.Direct(ctx, fixture.Listener.Addr().String())
	})
	roots := fixture.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	r.client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: roots, ServerName: "example.com"}
	now := time.Now()
	r.cache.now = func() time.Time { return now }

	q1 := dnsQuery(0x1111, "example.com")
	ans := r.exchange(context.Background(), q1)
	if ans == nil || binary.BigEndian.Uint16(ans[:2]) != 0x1111 || requests.Load() != 1 {
		t.Fatalf("first lookup: requests=%d answer=%x", requests.Load(), ans)
	}
	if ttl := answerTTL(t, ans); ttl != 60 {
		t.Fatalf("first TTL = %d", ttl)
	}
	// Another caller's ID for the same question is served from the cache.
	q2 := dnsQuery(0x2222, "example.com")
	now = now.Add(10 * time.Second)
	ans = r.exchange(context.Background(), q2)
	if ans == nil || binary.BigEndian.Uint16(ans[:2]) != 0x2222 || requests.Load() != 1 {
		t.Fatalf("cached lookup: requests=%d answer=%x", requests.Load(), ans)
	}
	if ttl := answerTTL(t, ans); ttl != 50 {
		t.Fatalf("cached TTL = %d, want 50 (aged)", ttl)
	}
	// A different question still goes to the network.
	if other := r.exchange(context.Background(), dnsQuery(0x3333, "other.example")); other == nil || requests.Load() != 2 {
		t.Fatalf("other question: requests=%d", requests.Load())
	}
	// After the TTL runs out the same question is asked again.
	now = now.Add(55 * time.Second)
	if ans = r.exchange(context.Background(), q1); ans == nil || requests.Load() != 3 {
		t.Fatalf("expired entry: requests=%d", requests.Load())
	}
}
