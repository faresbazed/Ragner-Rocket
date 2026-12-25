//go:build linux

package tunnel

import (
	"bytes"
	"sync"
	"time"
)

// dnsCache keeps recent DoH answers for their TTL so repeated lookups do not
// queue behind bulk traffic on the tunnel. It is a small standard resolver
// cache: full questions keyed verbatim, TTLs from the response's own records,
// and answers replayed with the caller's transaction ID.
type dnsCache struct {
	mu      sync.Mutex
	now     func() time.Time
	entries map[string]*dnsCacheEntry
	max     int
}

type dnsCacheEntry struct {
	answer  []byte
	stored  time.Time
	expires time.Time
	ttlAt   []int // offsets of the 32-bit TTL fields (non-OPT records)
}

const (
	dnsCacheMaxEntries = 512
	dnsCacheMaxTTL     = 3600 * time.Second
)

func newDNSCache() *dnsCache {
	return &dnsCache{now: time.Now, entries: make(map[string]*dnsCacheEntry), max: dnsCacheMaxEntries}
}

func (c *dnsCache) time() time.Time { return c.now() }

// dnsQuestionEnd returns the offset just past the question section, or -1
// when the message is not a plain single-or-more-question DNS query.
func dnsQuestionEnd(msg []byte) int {
	if len(msg) < 12 || msg[2]&0x80 != 0 || msg[2]&0x78 != 0 {
		return -1
	}
	qd := int(msg[4])<<8 | int(msg[5])
	if qd == 0 {
		return -1
	}
	off := 12
	for range qd {
		next, ok := dnsSkipName(msg, off)
		if !ok || next+4 > len(msg) {
			return -1
		}
		off = next + 4
	}
	return off
}

// dnsSkipName advances past a possibly compressed name.
func dnsSkipName(msg []byte, off int) (int, bool) {
	for {
		if off >= len(msg) {
			return 0, false
		}
		l := int(msg[off])
		switch {
		case l == 0:
			return off + 1, true
		case l&0xc0 == 0xc0:
			if off+1 >= len(msg) {
				return 0, false
			}
			return off + 2, true
		case l&0xc0 != 0:
			return 0, false
		default:
			off += 1 + l
		}
	}
}

// dnsResponseTTL walks every record of a response, returning the smallest
// TTL and the offsets of each TTL field (OPT pseudo-records have no TTL to
// age). ok is false for malformed messages.
func dnsResponseTTL(msg []byte) (ttl uint32, offsets []int, ok bool) {
	if len(msg) < 12 || msg[2]&0x80 == 0 {
		return 0, nil, false
	}
	qd := int(msg[4])<<8 | int(msg[5])
	counts := [3]int{
		int(msg[6])<<8 | int(msg[7]),
		int(msg[8])<<8 | int(msg[9]),
		int(msg[10])<<8 | int(msg[11]),
	}
	off := 12
	for range qd {
		next, valid := dnsSkipName(msg, off)
		if !valid || next+4 > len(msg) {
			return 0, nil, false
		}
		off = next + 4
	}
	first := true
	for _, count := range counts {
		for range count {
			next, valid := dnsSkipName(msg, off)
			if !valid || next+10 > len(msg) {
				return 0, nil, false
			}
			kind := int(msg[next])<<8 | int(msg[next+1])
			ttlOff := next + 4
			value := uint32(msg[ttlOff])<<24 | uint32(msg[ttlOff+1])<<16 | uint32(msg[ttlOff+2])<<8 | uint32(msg[ttlOff+3])
			size := int(msg[next+8])<<8 | int(msg[next+9])
			off = next + 10 + size
			if off > len(msg) {
				return 0, nil, false
			}
			if kind == 41 { // EDNS OPT carries extended flags, not a TTL
				continue
			}
			if first || value < ttl {
				ttl, first = value, false
			}
			offsets = append(offsets, ttlOff)
		}
	}
	if first {
		// No records at all: an empty answer is not worth caching.
		return 0, offsets, false
	}
	return ttl, offsets, true
}

// lookup returns a cached answer for query, with its ID and aged TTLs
// rewritten for this caller. The key is the question section, so queries that
// differ only in EDNS padding or cookies still share an answer.
func (c *dnsCache) lookup(query []byte) []byte {
	now := c.time()
	end := dnsQuestionEnd(query)
	if end < 0 {
		return nil
	}
	key := string(query[12:end])
	c.mu.Lock()
	entry := c.entries[key]
	if entry == nil {
		c.mu.Unlock()
		return nil
	}
	if !now.Before(entry.expires) {
		delete(c.entries, key)
		c.mu.Unlock()
		return nil
	}
	answer := bytes.Clone(entry.answer)
	elapsed := uint32(now.Sub(entry.stored) / time.Second)
	offsets := entry.ttlAt
	c.mu.Unlock()
	for _, off := range offsets {
		value := uint32(answer[off])<<24 | uint32(answer[off+1])<<16 | uint32(answer[off+2])<<8 | uint32(answer[off+3])
		if value > elapsed {
			value -= elapsed
		} else {
			value = 0
		}
		answer[off] = byte(value >> 24)
		answer[off+1] = byte(value >> 16)
		answer[off+2] = byte(value >> 8)
		answer[off+3] = byte(value)
	}
	copy(answer[:2], query[:2])
	return answer
}

// store remembers answer for query until its smallest TTL runs out.
func (c *dnsCache) store(query, answer []byte) {
	now := c.time()
	end := dnsQuestionEnd(query)
	if end < 0 || len(answer) < 12 {
		return
	}
	ttl, offsets, ok := dnsResponseTTL(answer)
	if !ok || ttl == 0 {
		return
	}
	ttlDuration := time.Duration(ttl) * time.Second
	if ttlDuration > dnsCacheMaxTTL {
		ttlDuration = dnsCacheMaxTTL
	}
	key := string(query[12:end])
	entry := &dnsCacheEntry{answer: bytes.Clone(answer), stored: now, expires: now.Add(ttlDuration), ttlAt: offsets}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= c.max {
		for k, e := range c.entries {
			if !now.Before(e.expires) {
				delete(c.entries, k)
			}
		}
		for len(c.entries) >= c.max {
			oldestKey, oldest := "", time.Time{}
			for k, e := range c.entries {
				if oldestKey == "" || e.expires.Before(oldest) {
					oldestKey, oldest = k, e.expires
				}
			}
			delete(c.entries, oldestKey)
		}
	}
	c.entries[key] = entry
}
