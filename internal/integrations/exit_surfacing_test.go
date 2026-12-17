package integrations

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/Marwanmorsy999/anpu/internal/scanner"
)

// TestToolModeHelper is the fake external tool for the exit-surfacing
// tests: when the test binary is re-executed with ANPU_TEST_TOOLMODE
// set, it behaves like a real tool — printing to stdout/stderr and
// exiting with a chosen code (os.Exit keeps the go-test banner out of
// captured output, same trick as TestBudgetSleeperHelper). Run
// normally it passes instantly.
func TestToolModeHelper(t *testing.T) {
	switch os.Getenv("ANPU_TEST_TOOLMODE") {
	case "failer":
		fmt.Fprintln(os.Stderr, "banner noise line")
		fmt.Fprintln(os.Stderr, "fatal: boom-marker-tail")
		fmt.Println("https://example.com/found")
		os.Exit(3)
	case "succeed":
		fmt.Fprintln(os.Stderr, "chatty stderr warning")
		fmt.Println("https://example.com/found")
		os.Exit(0)
	case "sleeper-out":
		fmt.Fprintln(os.Stderr, "fatal: slow-boom-tail")
		fmt.Println("https://example.com/found")
		time.Sleep(30 * time.Second)
		os.Exit(0)
	}
}

func toolRunContext() *scanner.ScanContext {
	return &scanner.ScanContext{
		Target: &scanner.ValidatedTarget{Raw: "https://example.com", Host: "example.com"},
	}
}

func hasEndpoint(res scanner.StageResult, want string) bool {
	for _, ep := range res.Endpoints {
		if ep.URL == want {
			return true
		}
	}
	return false
}

// Nonzero exit WITH output: the mined endpoint is kept (unchanged
// behavior) but the failure now surfaces as a stage warning carrying
// the exit code and the stderr tail — previously it vanished.
func TestGenericRunNonzeroExitSurfacesCodeAndTail(t *testing.T) {
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ANPU_TEST_TOOLMODE", "failer")
	t.Setenv("ANPU_TOOL_BUDGET_SEC", "0")

	g := &GenericScanner{
		Spec: &ToolSpec{
			Name:   "failer",
			Binary: "failer",
			Args:   []string{"-test.run=^TestToolModeHelper$"},
		},
		BinaryPath: bin,
	}
	res, err := g.Run(context.Background(), toolRunContext())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	joined := strings.Join(res.Warnings, "\n")
	if !strings.Contains(joined, "exit code 3") {
		t.Fatalf("warnings = %q, want exit code 3 surfaced", res.Warnings)
	}
	if !strings.Contains(joined, "boom-marker-tail") {
		t.Fatalf("warnings = %q, want stderr tail surfaced", res.Warnings)
	}
	if !hasEndpoint(res, "https://example.com/found") {
		t.Fatalf("output mined before failure must be kept, endpoints: %+v", res.Endpoints)
	}
}

// Timeout WITH output: partial output is normalized as before, but
// the warning now says timed out (with the stderr tail) instead of
// silently presenting truncated results as a clean run.
func TestGenericRunTimeoutWithOutputSurfaces(t *testing.T) {
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ANPU_TEST_TOOLMODE", "sleeper-out")
	t.Setenv("ANPU_TOOL_BUDGET_SEC", "0")

	g := &GenericScanner{
		Spec: &ToolSpec{
			Name:       "sleeperout",
			Binary:     "sleeperout",
			Args:       []string{"-test.run=^TestToolModeHelper$"},
			TimeoutSec: 1,
		},
		BinaryPath: bin,
	}
	res, err := g.Run(context.Background(), toolRunContext())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	joined := strings.Join(res.Warnings, "\n")
	if !strings.Contains(joined, "timed out") {
		t.Fatalf("warnings = %q, want timeout surfaced", res.Warnings)
	}
	if !strings.Contains(joined, "slow-boom-tail") {
		t.Fatalf("warnings = %q, want stderr tail surfaced", res.Warnings)
	}
	if !hasEndpoint(res, "https://example.com/found") {
		t.Fatalf("partial output before timeout must be kept, endpoints: %+v", res.Endpoints)
	}
}

// Success case unchanged: exit 0 produces no failure warning even
// when the tool chatters on stderr.
func TestGenericRunSuccessNoWarningNoise(t *testing.T) {
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ANPU_TEST_TOOLMODE", "succeed")
	t.Setenv("ANPU_TOOL_BUDGET_SEC", "0")

	g := &GenericScanner{
		Spec: &ToolSpec{
			Name:   "succeed",
			Binary: "succeed",
			Args:   []string{"-test.run=^TestToolModeHelper$"},
		},
		BinaryPath: bin,
	}
	res, err := g.Run(context.Background(), toolRunContext())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Warnings) != 0 {
		t.Fatalf("exit-0 run must not warn, got %q", res.Warnings)
	}
	if !hasEndpoint(res, "https://example.com/found") {
		t.Fatalf("endpoint missing: %+v", res.Endpoints)
	}
}

// runCapture marks expiry with errToolTimeout (wrapped with the real
// run error) and runFailureNote words it as a timeout — the shared
// plumbing every runCapture-based wrapper now surfaces.
func TestRunCaptureTimeoutSentinel(t *testing.T) {
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ANPU_TEST_SLEEPER", "1")

	_, _, runErr := runCapture(context.Background(), 200*time.Millisecond, bin,
		"-test.run=^TestBudgetSleeperHelper$")
	if runErr == nil {
		t.Fatal("want error from timed-out runCapture")
	}
	if !errors.Is(runErr, errToolTimeout) {
		t.Fatalf("err = %v, want errToolTimeout wrap", runErr)
	}
	note := runFailureNote("sleeper", runErr, "some stderr tail")
	if !strings.Contains(note, "timed out") {
		t.Fatalf("note = %q, want timeout wording", note)
	}
}

// The note composition itself: exit code vs start failure vs success,
// and the tail bound (last runes kept, head dropped).
func TestToolFailureNoteKinds(t *testing.T) {
	if note := toolFailureNote("x", nil, "noise", false); note != "" {
		t.Fatalf("success must produce no note, got %q", note)
	}

	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ANPU_TEST_TOOLMODE", "failer")
	cmd := exec.Command(bin, "-test.run=^TestToolModeHelper$")
	exitErr := cmd.Run()
	if exitErr == nil {
		t.Fatal("failer helper must exit nonzero")
	}
	note := toolFailureNote("failer", exitErr, "fatal: boom-marker-tail", false)
	if !strings.Contains(note, "exit code 3") || !strings.Contains(note, "boom-marker-tail") {
		t.Fatalf("note = %q, want exit code + tail", note)
	}

	startErr := exec.Command("anpu-definitely-not-a-real-binary-xyz").Run()
	if startErr == nil {
		t.Fatal("want start error for missing binary")
	}
	note = toolFailureNote("missing", startErr, "", false)
	if !strings.Contains(note, "failed to start") {
		t.Fatalf("note = %q, want start-failure wording", note)
	}

	long := strings.Repeat("H", 600) + "tail-marker"
	tail := stderrTail(long, 50)
	if !strings.Contains(tail, "tail-marker") || strings.Contains(tail, strings.Repeat("H", 100)) {
		t.Fatalf("stderrTail must keep the tail and drop the head, got %q", tail)
	}
	if n := len([]rune(tail)); n > 51 {
		t.Fatalf("stderrTail length = %d runes, want <= 51 (50 + ellipsis)", n)
	}
}
