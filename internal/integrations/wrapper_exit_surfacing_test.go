package integrations

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Marwanmorsy999/anpu/internal/scanner"
	"github.com/Marwanmorsy999/anpu/pkg/models"
)

// writeFakeTool writes a cross-platform wrapper script that answers
// --version / -version (so availableExternal is true) and otherwise
// re-executes the test binary in TestToolModeHelper, which prints the
// chosen output and exits with the chosen code. No real tool binary
// and no real network are involved.
func writeFakeTool(t *testing.T, name string) string {
	t.Helper()
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ANPU_TEST_BIN", bin)
	dir := t.TempDir()
	if runtime.GOOS == "windows" {
		path := filepath.Join(dir, name+".bat")
		content := "@echo off\r\n" +
			"if \"%~1\"==\"--version\" goto ver\r\n" +
			"if \"%~1\"==\"-version\" goto ver\r\n" +
			"\"%ANPU_TEST_BIN%\" -test.run=TestToolModeHelper\r\n" +
			"exit /b %ERRORLEVEL%\r\n" +
			":ver\r\n" +
			"echo fake 1.0.0\r\n" +
			"exit /b 0\r\n"
		if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
		return path
	}
	path := filepath.Join(dir, name)
	content := "#!/bin/sh\n" +
		"case \"$1\" in\n" +
		"  --version|-version) echo fake 1.0.0; exit 0;;\n" +
		"esac\n" +
		"exec \"$ANPU_TEST_BIN\" -test.run=TestToolModeHelper\n"
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// stubWrapperDNS answers wrapper DNS lookups without touching the
// network: common subdomains resolve, everything else is NXDOMAIN.
type stubWrapperDNS struct{}

func (stubWrapperDNS) LookupIP(_ context.Context, _, host string) ([]net.IP, error) {
	if strings.HasPrefix(host, "www.") || strings.HasPrefix(host, "api.") {
		return []net.IP{net.ParseIP("93.184.216.34")}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (stubWrapperDNS) LookupIPAddr(_ context.Context, _ string) ([]net.IPAddr, error) {
	return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
}

func (stubWrapperDNS) LookupNS(_ context.Context, _ string) ([]*net.NS, error) {
	return []*net.NS{{Host: "ns1.example.com."}}, nil
}

func (stubWrapperDNS) LookupMX(_ context.Context, _ string) ([]*net.MX, error) {
	return []*net.MX{{Host: "mail.example.com.", Pref: 10}}, nil
}

func withStubWrapperDNS(t *testing.T) {
	t.Helper()
	prev := wrapperResolver
	wrapperResolver = stubWrapperDNS{}
	t.Cleanup(func() { wrapperResolver = prev })
}

func wrapperScanContext(host string) *scanner.ScanContext {
	raw := "https://" + host
	if host == "127.0.0.1" {
		raw = "http://127.0.0.1:1/"
	}
	return &scanner.ScanContext{
		Target: &scanner.ValidatedTarget{Raw: raw, Host: host},
		Config: models.ScanConfig{Profile: models.ProfileSafe},
	}
}

func warningsText(res scanner.StageResult) string {
	return strings.Join(res.Warnings, "\n")
}

func hasSubdomain(res scanner.StageResult, want string) bool {
	for _, s := range res.Subdomains {
		if s == want {
			return true
		}
	}
	return false
}

func hasFindingID(res scanner.StageResult, id string) bool {
	for _, f := range res.Findings {
		if f.ID == id {
			return true
		}
	}
	return false
}

// Nonzero exit WITH usable stdout: every wrapper keeps parsing the
// output (findings/techs/endpoints/subdomains preserved) and surfaces
// the exit code + stderr tail as a stage warning.
func TestWrappersNonzeroExitWithUsableOutputSurfacesWarning(t *testing.T) {
	t.Setenv("ANPU_TOOL_BUDGET_SEC", "0")
	withStubWrapperDNS(t)
	tool := writeFakeTool(t, "faketool")

	t.Run("dnsx", func(t *testing.T) {
		t.Setenv("ANPU_TEST_TOOLMODE", "dnsx-out")
		s := &DNSxScanner{BinaryPath: tool, Timeout: 10 * time.Second}
		res, err := s.Run(context.Background(), wrapperScanContext("example.com"))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if !hasSubdomain(res, "api.example.com") {
			t.Fatalf("parsed output lost: %+v", res.Subdomains)
		}
		w := warningsText(res)
		if !strings.Contains(w, "exit code 3") || !strings.Contains(w, "dnsx-tail") {
			t.Fatalf("warnings = %q, want exit code 3 + stderr tail", res.Warnings)
		}
	})

	t.Run("httpx", func(t *testing.T) {
		t.Setenv("ANPU_TEST_TOOLMODE", "httpx-out")
		s := &HttpxScanner{BinaryPath: tool, Timeout: 10 * time.Second}
		res, err := s.Run(context.Background(), wrapperScanContext("example.com"))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		found := false
		for _, tech := range res.Technologies {
			if tech.Name == "nginx" {
				found = true
			}
		}
		if !found {
			t.Fatalf("parsed technologies lost: %+v", res.Technologies)
		}
		w := warningsText(res)
		if !strings.Contains(w, "exit code 3") || !strings.Contains(w, "httpx-tail") {
			t.Fatalf("warnings = %q, want exit code 3 + stderr tail", res.Warnings)
		}
	})

	t.Run("subfinder", func(t *testing.T) {
		t.Setenv("ANPU_TEST_TOOLMODE", "subfinder-out")
		s := &SubfinderScanner{BinaryPath: tool, Timeout: 10 * time.Second}
		res, err := s.Run(context.Background(), wrapperScanContext("example.com"))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if !hasSubdomain(res, "api.example.com") {
			t.Fatalf("parsed output lost: %+v", res.Subdomains)
		}
		w := warningsText(res)
		if !strings.Contains(w, "exit code 3") || !strings.Contains(w, "subfinder-tail") {
			t.Fatalf("warnings = %q, want exit code 3 + stderr tail", res.Warnings)
		}
	})

	t.Run("naabu", func(t *testing.T) {
		t.Setenv("ANPU_TEST_TOOLMODE", "naabu-out")
		s := &NaabuScanner{BinaryPath: tool, Timeout: 10 * time.Second}
		res, err := s.Run(context.Background(), wrapperScanContext("example.com"))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if !hasFindingID(res, "naabu-open-22") {
			t.Fatalf("parsed findings lost: %+v", res.Findings)
		}
		w := warningsText(res)
		if !strings.Contains(w, "exit code 3") || !strings.Contains(w, "naabu-tail") {
			t.Fatalf("warnings = %q, want exit code 3 + stderr tail", res.Warnings)
		}
	})

	t.Run("katana", func(t *testing.T) {
		t.Setenv("ANPU_TEST_TOOLMODE", "katana-out")
		s := &KatanaScanner{BinaryPath: tool, Timeout: 10 * time.Second}
		res, err := s.Run(context.Background(), wrapperScanContext("example.com"))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if len(res.Endpoints) == 0 || res.Endpoints[0].URL != "https://example.com/found" {
			t.Fatalf("parsed endpoints lost: %+v", res.Endpoints)
		}
		w := warningsText(res)
		if !strings.Contains(w, "exit code 3") || !strings.Contains(w, "katana-tail") ||
			!strings.Contains(w, "endpoints captured so far are still included") {
			t.Fatalf("warnings = %q, want exit code + tail + partial note", res.Warnings)
		}
	})

	t.Run("dalfox", func(t *testing.T) {
		t.Setenv("ANPU_TEST_TOOLMODE", "dalfox-out")
		s := &DalfoxScanner{BinaryPath: tool, Timeout: 10 * time.Second}
		sc := wrapperScanContext("example.com")
		sc.Endpoints = []models.Endpoint{{URL: "https://example.com/?q=1"}}
		res, err := s.Run(context.Background(), sc)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if len(res.Findings) != 1 {
			t.Fatalf("parsed dalfox findings lost: %+v", res.Findings)
		}
		w := warningsText(res)
		if !strings.Contains(w, "exit code 3") || !strings.Contains(w, "dalfox-tail") ||
			!strings.Contains(w, "output captured so far still parsed") {
			t.Fatalf("warnings = %q, want exit code + tail + parse note", res.Warnings)
		}
	})

	t.Run("nuclei", func(t *testing.T) {
		t.Setenv("ANPU_TEST_TOOLMODE", "nuclei-out")
		s := &NucleiScanner{BinaryPath: tool, Timeout: 10 * time.Second}
		res, err := s.Run(context.Background(), wrapperScanContext("example.com"))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if !hasFindingID(res, "nuclei-fake-tpl") {
			t.Fatalf("nuclei findings lost: %+v", res.Findings)
		}
		w := warningsText(res)
		if !strings.Contains(w, "exit code 3") || !strings.Contains(w, "nuclei-tail") ||
			!strings.Contains(w, "results captured so far are still included") {
			t.Fatalf("warnings = %q, want exit code + tail + partial note", res.Warnings)
		}
	})
}

// Nonzero exit WITHOUT output: each wrapper falls back to its embedded
// path but still carries the external failure note (exit code + tail)
// on the stage warnings.
func TestWrappersNonzeroExitNoOutputFallsBackWithWarning(t *testing.T) {
	t.Setenv("ANPU_TOOL_BUDGET_SEC", "0")
	withStubWrapperDNS(t)
	tool := writeFakeTool(t, "faketool")
	t.Setenv("ANPU_TEST_TOOLMODE", "failer-noout")

	// Embedded clients must not dial the network: keep the local
	// network guard closed so loopback fallbacks fail fast without I/O.
	prevAllow := scanner.AllowLocalNetwork
	scanner.AllowLocalNetwork = false
	t.Cleanup(func() { scanner.AllowLocalNetwork = prevAllow })

	t.Run("dnsx", func(t *testing.T) {
		s := &DNSxScanner{BinaryPath: tool, Timeout: 10 * time.Second}
		res, err := s.Run(context.Background(), wrapperScanContext("example.com"))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if !hasSubdomain(res, "ns1.example.com") {
			t.Fatalf("embedded fallback output missing: %+v", res.Subdomains)
		}
		w := warningsText(res)
		if !strings.Contains(w, "exit code 2") || !strings.Contains(w, "no-output-tail") {
			t.Fatalf("warnings = %q, want exit code 2 + tail", res.Warnings)
		}
	})

	t.Run("httpx", func(t *testing.T) {
		s := &HttpxScanner{BinaryPath: tool, Timeout: 10 * time.Second}
		res, err := s.Run(context.Background(), wrapperScanContext("127.0.0.1"))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		w := warningsText(res)
		if !strings.Contains(w, "exit code 2") || !strings.Contains(w, "no-output-tail") {
			t.Fatalf("warnings = %q, want exit code 2 + tail", res.Warnings)
		}
	})

	t.Run("subfinder", func(t *testing.T) {
		s := &SubfinderScanner{BinaryPath: tool, Timeout: 10 * time.Second}
		res, err := s.Run(context.Background(), wrapperScanContext("example.com"))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if !hasSubdomain(res, "www.example.com") {
			t.Fatalf("embedded fallback output missing: %+v", res.Subdomains)
		}
		w := warningsText(res)
		if !strings.Contains(w, "exit code 2") || !strings.Contains(w, "no-output-tail") {
			t.Fatalf("warnings = %q, want exit code 2 + tail", res.Warnings)
		}
	})

	t.Run("naabu", func(t *testing.T) {
		s := &NaabuScanner{BinaryPath: tool, Timeout: 10 * time.Second}
		res, err := s.Run(context.Background(), wrapperScanContext("127.0.0.1"))
		if err == nil {
			t.Fatal("port scan against loopback must be blocked by the local-network guard")
		}
		w := warningsText(res)
		if !strings.Contains(w, "exit code 2") || !strings.Contains(w, "no-output-tail") {
			t.Fatalf("warnings = %q, want exit code 2 + tail", res.Warnings)
		}
	})

	t.Run("katana", func(t *testing.T) {
		s := &KatanaScanner{BinaryPath: tool, Timeout: 10 * time.Second}
		res, err := s.Run(context.Background(), wrapperScanContext("127.0.0.1"))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		w := warningsText(res)
		if !strings.Contains(w, "exit code 2") || !strings.Contains(w, "no-output-tail") {
			t.Fatalf("warnings = %q, want exit code 2 + tail", res.Warnings)
		}
	})

	t.Run("dalfox", func(t *testing.T) {
		s := &DalfoxScanner{BinaryPath: tool, Timeout: 10 * time.Second}
		sc := wrapperScanContext("example.com")
		sc.Endpoints = []models.Endpoint{{URL: "https://example.com/?q=1"}}
		res, err := s.Run(context.Background(), sc)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if len(res.Findings) != 0 {
			t.Fatalf("failed dalfox run must not fabricate findings: %+v", res.Findings)
		}
		w := warningsText(res)
		if !strings.Contains(w, "exit code 2") || !strings.Contains(w, "no-output-tail") ||
			!strings.Contains(w, "dalfox scan of https://example.com/?q=1") {
			t.Fatalf("warnings = %q, want target + exit code + tail", res.Warnings)
		}
	})
}

// Caller scan time limit stopping a wrapper tool: the warning names
// scan time limit expiry and never claims the tool reached its own
// timeout (tool timeout is much longer than the caller deadline).
func TestWrappersScanTimeLimitNotToolTimeout(t *testing.T) {
	t.Setenv("ANPU_TOOL_BUDGET_SEC", "0")
	withStubWrapperDNS(t)
	tool := writeFakeTool(t, "faketool")

	t.Run("dnsx", func(t *testing.T) {
		t.Setenv("ANPU_TEST_TOOLMODE", "sleeper-noout")
		s := &DNSxScanner{BinaryPath: tool, Timeout: 60 * time.Second}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res, err := s.Run(ctx, wrapperScanContext("example.com"))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		w := warningsText(res)
		if !strings.Contains(w, "scan time limit expired") {
			t.Fatalf("warnings = %q, want scan time limit expiry named", res.Warnings)
		}
		if strings.Contains(w, "timed out") {
			t.Fatalf("warnings = %q, must not claim the tool reached its own timeout", res.Warnings)
		}
		if !strings.Contains(w, "slow-noout-tail") {
			t.Fatalf("warnings = %q, want stderr tail preserved", res.Warnings)
		}
	})

	t.Run("nuclei", func(t *testing.T) {
		t.Setenv("ANPU_TEST_TOOLMODE", "nuclei-sleeper")
		s := &NucleiScanner{BinaryPath: tool, Timeout: 60 * time.Second}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res, err := s.Run(ctx, wrapperScanContext("example.com"))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if !hasFindingID(res, "nuclei-fake-tpl") {
			t.Fatalf("nuclei findings lost: %+v", res.Findings)
		}
		w := warningsText(res)
		if !strings.Contains(w, "scan time limit expired") {
			t.Fatalf("warnings = %q, want scan time limit expiry named", res.Warnings)
		}
		if strings.Contains(w, "timed out") {
			t.Fatalf("warnings = %q, must not claim the tool reached its own timeout", res.Warnings)
		}
		if !strings.Contains(w, "nuclei-slow-tail") {
			t.Fatalf("warnings = %q, want stderr tail preserved", res.Warnings)
		}
	})
}

// Shorter tool timeout with a later parent deadline: wrappers keep
// tool-timeout wording and do not blame the parent scan limit.
func TestWrappersShorterToolTimeoutThanParentDeadline(t *testing.T) {
	t.Setenv("ANPU_TOOL_BUDGET_SEC", "0")
	withStubWrapperDNS(t)
	tool := writeFakeTool(t, "faketool")

	t.Run("dnsx", func(t *testing.T) {
		t.Setenv("ANPU_TEST_TOOLMODE", "sleeper-noout")
		s := &DNSxScanner{BinaryPath: tool, Timeout: 1 * time.Second}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		res, err := s.Run(ctx, wrapperScanContext("example.com"))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		w := warningsText(res)
		if !strings.Contains(w, "timed out") {
			t.Fatalf("warnings = %q, want tool timeout wording", res.Warnings)
		}
		if strings.Contains(w, "scan time limit") {
			t.Fatalf("warnings = %q, must not blame the later parent deadline", res.Warnings)
		}
	})

	t.Run("nuclei", func(t *testing.T) {
		t.Setenv("ANPU_TEST_TOOLMODE", "nuclei-sleeper")
		s := &NucleiScanner{BinaryPath: tool, Timeout: 1 * time.Second}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		res, err := s.Run(ctx, wrapperScanContext("example.com"))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		w := warningsText(res)
		if !strings.Contains(w, "timed out") {
			t.Fatalf("warnings = %q, want tool timeout wording", res.Warnings)
		}
		if strings.Contains(w, "scan time limit") {
			t.Fatalf("warnings = %q, must not blame the later parent deadline", res.Warnings)
		}
	})
}

// verifyHosts uses the wrapper resolver seam: reachable hosts are kept
// (no real DNS in tests).
func TestVerifyHostsUsesStubResolver(t *testing.T) {
	withStubWrapperDNS(t)
	got := verifyHosts(context.Background(), []string{"www.example.com", "api.example.com"})
	if len(got) != 2 || got[0] != "www.example.com" || got[1] != "api.example.com" {
		t.Fatalf("verifyHosts = %v, want both stub-resolved hosts", got)
	}
}

// Exit 0 with chatty stderr stays silent: successful runs must not add
// failure warnings or change parsed output.
func TestWrappersSuccessWithStderrNoWarning(t *testing.T) {
	t.Setenv("ANPU_TOOL_BUDGET_SEC", "0")
	withStubWrapperDNS(t)
	tool := writeFakeTool(t, "faketool")

	cases := []struct {
		name string
		mode string
		run  func(t *testing.T, tool string) scanner.StageResult
	}{
		{"dnsx", "dnsx-ok", func(t *testing.T, tool string) scanner.StageResult {
			res, err := (&DNSxScanner{BinaryPath: tool, Timeout: 10 * time.Second}).Run(context.Background(), wrapperScanContext("example.com"))
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if !hasSubdomain(res, "api.example.com") {
				t.Fatalf("subdomains = %+v", res.Subdomains)
			}
			return res
		}},
		{"httpx", "httpx-ok", func(t *testing.T, tool string) scanner.StageResult {
			res, err := (&HttpxScanner{BinaryPath: tool, Timeout: 10 * time.Second}).Run(context.Background(), wrapperScanContext("example.com"))
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if len(res.Technologies) == 0 {
				t.Fatalf("technologies missing: %+v", res.Technologies)
			}
			return res
		}},
		{"subfinder", "subfinder-ok", func(t *testing.T, tool string) scanner.StageResult {
			res, err := (&SubfinderScanner{BinaryPath: tool, Timeout: 10 * time.Second}).Run(context.Background(), wrapperScanContext("example.com"))
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if !hasSubdomain(res, "api.example.com") {
				t.Fatalf("subdomains = %+v", res.Subdomains)
			}
			return res
		}},
		{"naabu", "naabu-ok", func(t *testing.T, tool string) scanner.StageResult {
			res, err := (&NaabuScanner{BinaryPath: tool, Timeout: 10 * time.Second}).Run(context.Background(), wrapperScanContext("example.com"))
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if !hasFindingID(res, "naabu-open-22") {
				t.Fatalf("findings = %+v", res.Findings)
			}
			return res
		}},
		{"katana", "katana-ok", func(t *testing.T, tool string) scanner.StageResult {
			res, err := (&KatanaScanner{BinaryPath: tool, Timeout: 10 * time.Second}).Run(context.Background(), wrapperScanContext("example.com"))
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if len(res.Endpoints) == 0 {
				t.Fatalf("endpoints missing: %+v", res.Endpoints)
			}
			return res
		}},
		{"dalfox", "dalfox-ok", func(t *testing.T, tool string) scanner.StageResult {
			sc := wrapperScanContext("example.com")
			sc.Endpoints = []models.Endpoint{{URL: "https://example.com/?q=1"}}
			res, err := (&DalfoxScanner{BinaryPath: tool, Timeout: 10 * time.Second}).Run(context.Background(), sc)
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if len(res.Findings) != 1 {
				t.Fatalf("findings = %+v", res.Findings)
			}
			return res
		}},
		{"nuclei", "nuclei-ok", func(t *testing.T, tool string) scanner.StageResult {
			res, err := (&NucleiScanner{BinaryPath: tool, Timeout: 10 * time.Second}).Run(context.Background(), wrapperScanContext("example.com"))
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if !hasFindingID(res, "nuclei-fake-tpl") {
				t.Fatalf("findings = %+v", res.Findings)
			}
			return res
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ANPU_TEST_TOOLMODE", tc.mode)
			res := tc.run(t, tool)
			if len(res.Warnings) != 0 {
				t.Fatalf("exit-0 run with stderr noise must not warn, got %q", res.Warnings)
			}
		})
	}
}
