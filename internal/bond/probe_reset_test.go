package bond

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

// TestProbeAgainstHardReset proves a connection the server resets (the
// Windows wsarecv-abort case: a server that closes without reading the
// lane's hello sends an RST, which can abort the probe's read or even
// the dial itself) still reports ErrNotBonded, not a bare network error.
func TestProbeAgainstHardReset(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		// Hard reset without reading the client's hello: sends an RST
		// regardless of platform.
		if tc, ok := c.(*net.TCPConn); ok {
			tc.SetLinger(0)
		}
		c.Close()
	}()
	if err := Probe(context.Background(), ln.Addr().String(), 3*time.Second); !errors.Is(err, ErrNotBonded) {
		t.Fatalf("probe against a resetting server = %v, want ErrNotBonded", err)
	}
}
