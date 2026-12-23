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
// warning reports the scan time limit expired (never claiming the
// tool reached its own timeout), no results are fabricated.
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
	if !strings.Contains(skipped, "scan time limit expired") {
		t.Fatalf("skipped = %q, want scan time limit expiry named", skipped)
	}
	if strings.Contains(skipped, "timed out") {
		t.Fatalf("skipped = %q, must not claim the tool reached its own timeout", skipped)
	}
}

// The tool's own timeout (no caller deadline): the skip warning keeps
// the existing tool-timeout wording and does not mention scan limits.
func TestExecuteOwnTimeoutReportsToolTimeout(t *testing.T) {
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ANPU_TEST_SLEEPER", "1")
	t.Setenv("ANPU_TOOL_BUDGET_SEC", "0")

	g := &GenericScanner{Spec: &ToolSpec{Name: "sleeper", TimeoutSec: 1}}
	sc := &scanner.ScanContext{
		Target: &scanner.ValidatedTarget{Raw: "https://example.com", Host: "example.com"},
	}
	_, _, skipped := g.execute(context.Background(), sc, bin, []string{"-test.run=^TestBudgetSleeperHelper$"}, nil)
	if !strings.Contains(skipped, "timed out after 1s") {
		t.Fatalf("skipped = %q, want tool timeout wording", skipped)
	}
	if strings.Contains(skipped, "scan time limit") {
		t.Fatalf("skipped = %q, own timeout must not blame the scan time limit", skipped)
	}
}

// A shorter tool timeout with a later parent deadline still reports
// the tool's own timeout; the parent deadline did not cause the stop.
func TestExecuteShorterToolTimeoutThanParentDeadline(t *testing.T) {
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ANPU_TEST_SLEEPER", "1")
	t.Setenv("ANPU_TOOL_BUDGET_SEC", "0")

	g := &GenericScanner{Spec: &ToolSpec{Name: "sleeper", TimeoutSec: 1}}
	sc := &scanner.ScanContext{
		Target: &scanner.ValidatedTarget{Raw: "https://example.com", Host: "example.com"},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, _, skipped := g.execute(ctx, sc, bin, []string{"-test.run=^TestBudgetSleeperHelper$"}, nil)
	if !strings.Contains(skipped, "timed out after 1s") {
		t.Fatalf("skipped = %q, want tool timeout wording", skipped)
	}
	if strings.Contains(skipped, "scan time limit") {
		t.Fatalf("skipped = %q, must not blame the later parent deadline", skipped)
	}
}
