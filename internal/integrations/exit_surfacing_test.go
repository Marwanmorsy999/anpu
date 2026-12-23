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
	case "failer-noout":
		fmt.Fprintln(os.Stderr, "fatal: no-output-tail")
		os.Exit(2)
	case "succeed":
		fmt.Fprintln(os.Stderr, "chatty stderr warning")
		fmt.Println("https://example.com/found")
		os.Exit(0)
	case "empty-ok":
		os.Exit(0)
	case "sleeper-out":
		fmt.Fprintln(os.Stderr, "fatal: slow-boom-tail")
		fmt.Println("https://example.com/found")
		time.Sleep(30 * time.Second)
		os.Exit(0)
	case "sleeper-noout":
		fmt.Fprintln(os.Stderr, "fatal: slow-noout-tail")
		time.Sleep(30 * time.Second)
		os.Exit(0)
	case "nuclei-sleeper":
		fmt.Fprintln(os.Stderr, "fatal: nuclei-slow-tail")
		fmt.Println(`{"template-id":"fake-tpl","info":{"name":"Fake template","severity":"low"},"matched-at":"https://example.com/found"}`)
		time.Sleep(30 * time.Second)
		os.Exit(0)
	case "noout-stderr":
		fmt.Fprintln(os.Stderr, "warning: chatty-no-output")
		os.Exit(0)
	case "dnsx-out":
		fmt.Fprintln(os.Stderr, "fatal: dnsx-tail")
		fmt.Println(`{"host":"api.example.com","a":["93.184.216.34"]}`)
		os.Exit(3)
	case "dnsx-ok":
		fmt.Fprintln(os.Stderr, "chatty dnsx banner")
		fmt.Println(`{"host":"api.example.com","a":["93.184.216.34"]}`)
		os.Exit(0)
	case "httpx-out":
		fmt.Fprintln(os.Stderr, "fatal: httpx-tail")
		fmt.Println(`{"url":"https://example.com","status_code":200,"tech":["nginx"]}`)
		os.Exit(3)
	case "httpx-ok":
		fmt.Fprintln(os.Stderr, "chatty httpx banner")
		fmt.Println(`{"url":"https://example.com","status_code":200,"tech":["nginx"]}`)
		os.Exit(0)
	case "subfinder-out":
		fmt.Fprintln(os.Stderr, "fatal: subfinder-tail")
		fmt.Println("api.example.com")
		os.Exit(3)
	case "subfinder-ok":
		fmt.Fprintln(os.Stderr, "chatty subfinder banner")
		fmt.Println("api.example.com")
		os.Exit(0)
	case "naabu-out":
		fmt.Fprintln(os.Stderr, "fatal: naabu-tail")
		fmt.Println(`{"host":"example.com","ip":"93.184.216.34","port":22}`)
		os.Exit(3)
	case "naabu-ok":
		fmt.Fprintln(os.Stderr, "chatty naabu banner")
		fmt.Println(`{"host":"example.com","ip":"93.184.216.34","port":22}`)
		os.Exit(0)
	case "katana-out":
		fmt.Fprintln(os.Stderr, "fatal: katana-tail")
		fmt.Println(`{"request":{"method":"GET","endpoint":"https://example.com/found"}}`)
		os.Exit(3)
	case "katana-ok":
		fmt.Fprintln(os.Stderr, "chatty katana banner")
		fmt.Println(`{"request":{"method":"GET","endpoint":"https://example.com/found"}}`)
		os.Exit(0)
	case "dalfox-out":
		fmt.Fprintln(os.Stderr, "fatal: dalfox-tail")
		fmt.Println(`[{"type":"r","url":"https://example.com/?q=1","param":"q","poc":"<svg/onload=alert(1)>"}]`)
		os.Exit(3)
	case "dalfox-ok":
		fmt.Fprintln(os.Stderr, "chatty dalfox banner")
		fmt.Println(`[{"type":"r","url":"https://example.com/?q=1","param":"q","poc":"<svg/onload=alert(1)>"}]`)
		os.Exit(0)
	case "nuclei-out":
		fmt.Fprintln(os.Stderr, "fatal: nuclei-tail")
		fmt.Println(`{"template-id":"fake-tpl","info":{"name":"Fake template","severity":"low"},"matched-at":"https://example.com/found"}`)
		os.Exit(3)
	case "nuclei-ok":
		fmt.Fprintln(os.Stderr, "chatty nuclei banner")
		fmt.Println(`{"template-id":"fake-tpl","info":{"name":"Fake template","severity":"low"},"matched-at":"https://example.com/found"}`)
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

// Timeout with NO output: the skip warning names the timeout and the
// stderr tail, never pretending the run completed cleanly.
func TestGenericRunTimeoutNoOutputSurfacesTail(t *testing.T) {
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ANPU_TEST_TOOLMODE", "sleeper-noout")
	t.Setenv("ANPU_TOOL_BUDGET_SEC", "0")
	g := &GenericScanner{
		Spec: &ToolSpec{
			Name:       "sleepernoout",
			Binary:     "sleepernoout",
			Args:       []string{"-test.run=TestToolModeHelper"},
			TimeoutSec: 1,
		},
		BinaryPath: bin,
	}
	res, err := g.Run(context.Background(), toolRunContext())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	joined := strings.Join(res.Warnings, "\n")
	if !strings.Contains(joined, "timed out after 1s with no output") || !strings.Contains(joined, "slow-noout-tail") {
		t.Fatalf("warnings = %q, want timeout + stderr tail", res.Warnings)
	}
}

// Exit 0 with no stdout but chatty stderr: the stage skips with the
// "produced no output" detail (no fabricated finding, no error).
func TestGenericRunExitZeroNoOutputWithStderr(t *testing.T) {
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ANPU_TEST_TOOLMODE", "noout-stderr")
	t.Setenv("ANPU_TOOL_BUDGET_SEC", "0")
	g := &GenericScanner{
		Spec: &ToolSpec{
			Name:   "nooutstderr",
			Binary: "nooutstderr",
			Args:   []string{"-test.run=TestToolModeHelper"},
		},
		BinaryPath: bin,
	}
	res, err := g.Run(context.Background(), toolRunContext())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	joined := strings.Join(res.Warnings, "\n")
	if !strings.Contains(joined, "produced no output") || !strings.Contains(joined, "chatty-no-output") {
		t.Fatalf("warnings = %q, want no-output detail with stderr", res.Warnings)
	}
	if len(res.Findings) != 0 || len(res.Endpoints) != 0 {
		t.Fatalf("empty run must not fabricate results: %+v", res)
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

// A shorter tool timeout with a later parent deadline: the cause
// records the tool's own timeout firing first, so the warning keeps
// tool-timeout wording even though the parent still has a deadline.
func TestRunCaptureShorterToolTimeoutThanParentDeadline(t *testing.T) {
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ANPU_TEST_SLEEPER", "1")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _, runErr := runCapture(ctx, 200*time.Millisecond, bin, "-test.run=^TestBudgetSleeperHelper$")
	if runErr == nil {
		t.Fatal("want error from tool-timeout runCapture")
	}
	if !errors.Is(runErr, errToolTimeout) {
		t.Fatalf("err = %v, want errToolTimeout wrap", runErr)
	}
	if errors.Is(runErr, errScanTimeLimit) {
		t.Fatalf("err = %v, tool timeout must not wrap errScanTimeLimit", runErr)
	}
	note := runFailureNote("sleeper", runErr, "")
	if !strings.Contains(note, "timed out") {
		t.Fatalf("note = %q, want tool timeout wording", note)
	}
	if strings.Contains(note, "scan time limit") {
		t.Fatalf("note = %q, must not blame the later parent deadline", note)
	}
}

// A caller deadline (the overall scan time limit/budget) expiring
// before the tool's own timeout must be reported as scan time limit
// expiry, never as the tool reaching its own timeout.
func TestRunCaptureScanTimeLimitNotToolTimeout(t *testing.T) {
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ANPU_TEST_SLEEPER", "1")

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, _, runErr := runCapture(ctx, 5*time.Second, bin, "-test.run=^TestBudgetSleeperHelper$")
	if runErr == nil {
		t.Fatal("want error from scan-limit-cancelled runCapture")
	}
	if !errors.Is(runErr, errScanTimeLimit) {
		t.Fatalf("err = %v, want errScanTimeLimit wrap", runErr)
	}
	if errors.Is(runErr, errToolTimeout) {
		t.Fatalf("err = %v, scan limit must not wrap errToolTimeout", runErr)
	}
	note := runFailureNote("sleeper", runErr, "some stderr tail")
	if !strings.Contains(note, "scan time limit expired") {
		t.Fatalf("note = %q, want scan time limit expiry wording", note)
	}
	if strings.Contains(note, "timed out") {
		t.Fatalf("note = %q, must not claim tool timed out", note)
	}
}

// The note composition itself: exit code vs start failure vs success,
// and the tail bound (last runes kept, head dropped).
func TestToolFailureNoteKinds(t *testing.T) {
	if note := toolFailureNote("x", nil, "noise", false); note != "" {
		t.Fatalf("success must produce no note, got %q", note)
	}
	if note := toolFailureNote("x", nil, "", true); note != "x timed out" {
		t.Fatalf("timedOut without error = %q, want timeout wording", note)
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

	// Sanitization: invalid UTF-8 bytes are replaced and whitespace is
	// collapsed before the tail bound is applied.
	san := stderrTail("  a\n\tb   \xff\xfe tail  ", 100)
	if strings.ContainsRune(san, '\xff') || strings.Contains(san, "\n") || strings.Contains(san, "\t") {
		t.Fatalf("stderrTail must sanitize UTF-8 and collapse whitespace, got %q", san)
	}
	if !strings.HasPrefix(san, "a b") || !strings.HasSuffix(san, "tail") {
		t.Fatalf("stderrTail sanitized = %q, want collapsed text ending in tail", san)
	}
}

// Cancellation (not a timeout) must not be worded as a timeout: the
// error is not wrapped with errToolTimeout and the note names the
// failure kind instead.
func TestRunCaptureCancellationNotWordingTimeout(t *testing.T) {
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ANPU_TEST_SLEEPER", "1")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, runErr := runCapture(ctx, 5*time.Second, bin, "-test.run=TestBudgetSleeperHelper")
	if runErr == nil {
		t.Fatal("want error from cancelled runCapture")
	}
	if errors.Is(runErr, errToolTimeout) {
		t.Fatalf("cancelled run must not wrap errToolTimeout: %v", runErr)
	}
	note := runFailureNote("sleeper", runErr, "")
	if strings.Contains(note, "timed out") {
		t.Fatalf("cancelled run worded as timeout: %q", note)
	}
}

// Successful empty-output completion (exit 0, no stdout/stderr) is not
// timeout or scan-limit expiry, even when a parent deadline exists.
func TestGenericRunSuccessfulEmptyOutputCompletion(t *testing.T) {
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ANPU_TEST_TOOLMODE", "empty-ok")
	t.Setenv("ANPU_TOOL_BUDGET_SEC", "0")
	g := &GenericScanner{
		Spec: &ToolSpec{
			Name:       "emptyok",
			Binary:     "emptyok",
			Args:       []string{"-test.run=^TestToolModeHelper$"},
			TimeoutSec: 60,
		},
		BinaryPath: bin,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := g.Run(ctx, toolRunContext())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	joined := strings.Join(res.Warnings, "\n")
	if !strings.Contains(joined, "completed with no findings on this target") {
		t.Fatalf("warnings = %q, want normal empty-output completion", res.Warnings)
	}
	if strings.Contains(joined, "timed out") || strings.Contains(joined, "scan time limit") {
		t.Fatalf("warnings = %q, successful empty run must not report a timeout/limit", res.Warnings)
	}
}

// Start failure with no output still surfaces a warning naming the
// start failure instead of vanishing as a silent skip.
func TestGenericRunStartFailureSurfaces(t *testing.T) {
	t.Setenv("ANPU_TOOL_BUDGET_SEC", "0")
	g := &GenericScanner{
		Spec:       &ToolSpec{Name: "missingtool", Binary: "missingtool", Args: []string{"{target}"}},
		BinaryPath: "anpu-definitely-not-a-real-binary-xyz",
	}
	res, err := g.Run(context.Background(), toolRunContext())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	joined := strings.Join(res.Warnings, "\n")
	if !strings.Contains(joined, "failed to start") {
		t.Fatalf("warnings = %q, want start-failure wording", res.Warnings)
	}
}

// Nonzero exit with no stdout surfaces the exit code + stderr tail as
// the skip warning (both halves of the note are present).
func TestGenericRunNonzeroExitNoOutputSurfaces(t *testing.T) {
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ANPU_TEST_TOOLMODE", "failer-noout")
	t.Setenv("ANPU_TOOL_BUDGET_SEC", "0")
	g := &GenericScanner{
		Spec: &ToolSpec{
			Name:   "failernoop",
			Binary: "failernoop",
			Args:   []string{"-test.run=TestToolModeHelper"},
		},
		BinaryPath: bin,
	}
	res, err := g.Run(context.Background(), toolRunContext())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	joined := strings.Join(res.Warnings, "\n")
	if !strings.Contains(joined, "exit code 2") || !strings.Contains(joined, "no-output-tail") {
		t.Fatalf("warnings = %q, want exit code 2 + stderr tail", res.Warnings)
	}
	if len(res.Endpoints) != 0 || len(res.Findings) != 0 {
		t.Fatalf("failed run must not fabricate output: %+v", res)
	}
}
