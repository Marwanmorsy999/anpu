package integrations

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Marwanmorsy999/anpu/internal/scanner"
)

// TestBudgetSleeperHelper is the fake external tool: when the test
// binary is re-executed by TestExecuteHonorsCallerDeadline with
// ANPU_TEST_SLEEPER=1, it hangs (then exits silently — go test's
// PASS banner must never leak into captured tool output). Run
// normally it passes instantly.
func TestBudgetSleeperHelper(t *testing.T) {
	if os.Getenv("ANPU_TEST_SLEEPER") != "1" {
		return
	}
	time.Sleep(30 * time.Second)
	os.Exit(0)
}

// The integrations runner derives its CommandContext from the
// caller's ctx, so the pipeline's hard per-stage budget deadline
// kills a hung tool at the deadline instead of letting it run to
// its own (much larger) spec timeout. Warn-and-skip posture: the
// tool reports as timed out, no results are fabricated.
func TestExecuteHonorsCallerDeadline(t *testing.T) {
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ANPU_TEST_SLEEPER", "1")
	t.Setenv("ANPU_TOOL_BUDGET_SEC", "0") // cumulative tool cap off; ctx deadline is what's under test

	g := &GenericScanner{Spec: &ToolSpec{Name: "sleeper", TimeoutSec: 60}}
	sc := &scanner.ScanContext{
		Target: &scanner.ValidatedTarget{Raw: "https://example.com", Host: "example.com"},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, _, skipped := g.execute(ctx, sc, bin, []string{"-test.run=^TestBudgetSleeperHelper$"}, nil)
	elapsed := time.Since(start)
	if elapsed > 5*time.Second {
		t.Fatalf("hung tool ran %s past a 200ms caller deadline (spec timeout 60s), want prompt kill", elapsed)
	}
	if !strings.Contains(skipped, "timed out") {
		t.Fatalf("skipped = %q, want a timeout skip reason", skipped)
	}
}
