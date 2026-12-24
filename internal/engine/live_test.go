package engine

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/faresbazed/Ragner-Rocket/internal/aggregate"
)

// TestLiveTunnel runs a real profile against a real server. It is skipped
// unless RAGNAR_LIVE_URL holds a share link, so no credentials live in the
// repository and the default test run never reaches the network.
//
//	RAGNAR_LIVE_URL=vless://... RAGNAR_ENGINE_DIR=/path/to/engines go test ./internal/engine -run TestLiveTunnel -v
//
// RAGNAR_LIVE_VERIFY sets the certificate name to check against and
// RAGNAR_LIVE_INSECURE=1 turns on Allow insecure.
func TestLiveTunnel(t *testing.T) {
	link := os.Getenv("RAGNAR_LIVE_URL")
	if link == "" {
		t.Skip("set RAGNAR_LIVE_URL to a share link to run the live tunnel test")
	}
	p := Profile{
		Mode: "xray", Port: freePort(t), Sessions: 1, Link: link,
		VerifyName:    os.Getenv("RAGNAR_LIVE_VERIFY"),
		AllowInsecure: os.Getenv("RAGNAR_LIVE_INSECURE") == "1",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	run, err := Start(ctx, p)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer run.Close()
	dial := aggregate.SOCKS(aggregate.Direct, local(p.Port), "", "")
	if _, err := timedProbe(ctx, 20*time.Second, xrayProbe(dial)); err != nil {
		t.Fatalf("the tunnel did not answer: %v", err)
	}
}
