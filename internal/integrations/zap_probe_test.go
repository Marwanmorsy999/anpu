package integrations

import (
	"context"
	"os"
	"testing"
	"time"
)

// The zap -version probe runs under a bounded context: with an
// already-cancelled context it must fail fast instead of executing
// (and potentially hanging on) the candidate binary.
func TestZapBinaryAvailableCancelledCtxFailsFast(t *testing.T) {
	z := &ZapScanner{ZapBinary: os.Args[0]}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if z.zapBinaryAvailable(ctx) {
		t.Fatal("cancelled ctx probe must report unavailable")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("probe took %s with cancelled ctx, want fast fail", time.Since(start))
	}
}
