package engine

import (
	"fmt"
	"strings"
	"sync"
)

// Names come from the local profile, never from the child log. DNS rates
// count response bytes including DNS framing, not application goodput.
type DNSStat struct {
	Resolver string `json:"resolver"`
	RTT      int    `json:"rttMs"`
	Loss     int    `json:"loss"`
	Bytes    int    `json:"bytesPerSec"`
	EDNS     int    `json:"edns"`
	Busy     bool   `json:"busy"`
	Samples  int    `json:"samples"`
}
type dnsStats struct {
	mu   sync.Mutex
	rows []DNSStat
}

func newDNSStats(list []resolver, bonded bool) *dnsStats {
	d := &dnsStats{}
	// The CLI groups flags by transport; bonded processes retain profile order.
	if !bonded {
		var ordered []resolver
		for _, flag := range []string{"-udp", "-doh", "-dot"} {
			for _, r := range list {
				if r.flag == flag {
					ordered = append(ordered, r)
				}
			}
		}
		list = ordered
	}
	for _, r := range list {
		d.rows = append(d.rows, DNSStat{Resolver: r.display()})
	}
	return d
}
func (d *dnsStats) observe(line string, bondIndex int) {
	if d == nil {
		return
	}
	_, v, ok := strings.Cut(line, "rocket-dns ")
	if !ok {
		return
	}
	var i int
	var stat DNSStat
	if _, err := fmt.Sscan(v, &i, &stat.RTT, &stat.Loss, &stat.Bytes, &stat.EDNS, &stat.Busy, &stat.Samples); err != nil {
		return
	}
	if bondIndex >= 0 {
		i = bondIndex
	}
	if i < 0 || i >= len(d.rows) {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	stat.Resolver = d.rows[i].Resolver
	d.rows[i] = stat
}
func (d *dnsStats) snapshot() []DNSStat {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	var result []DNSStat
	for _, v := range d.rows {
		if v.EDNS > 0 {
			result = append(result, v)
		}
	}
	return result
}
