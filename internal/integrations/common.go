package integrations

// common.go — shared helpers for optional external-tool integrations.
//
// Every integration follows the same contract (see nuclei.go for the
// reference implementation):
//
//  1. The tool is invoked only when installed (Available check).
//  2. Absence degrades to a StageResult warning — never a fatal error.
//  3. Structured output (usually JSONL) is normalized into ANPU's
//     Finding/Endpoint/Technology/Subdomain model.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

// findExecutable resolves a tool using PATH first, then common Go/bin
// locations. This keeps Windows installations working even when the Go
// bin directory is not on PATH.
//
// Fail-closed digest check (v0.5.7 P0-4): when the resolved binary has an
// install-time digest record and the file on disk no longer matches it,
// the candidate is refused — a tampered or silently-modified tool binary
// is never executed; every wrapper degrades to a warning with the exact
// remediation. Unrecorded binaries resolve as before (`anpu tools verify`
// flags them for baselining).
func findExecutable(binary string) (string, error) {
	if path, err := exec.LookPath(binary); err == nil {
		if err, refused := digestDriftAt(binary, path); refused {
			return "", err
		}
		return path, nil
	}

	names := []string{binary}
	if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(binary), ".exe") {
		names = append(names, binary+".exe")
	}

	var candidates []string
	if gobin := strings.TrimSpace(os.Getenv("GOBIN")); gobin != "" {
		for _, name := range names {
			candidates = append(candidates, filepath.Join(gobin, name))
		}
	}
	if gopath := strings.TrimSpace(os.Getenv("GOPATH")); gopath != "" {
		for _, gp := range filepath.SplitList(gopath) {
			for _, name := range names {
				candidates = append(candidates, filepath.Join(gp, "bin", name))
			}
		}
	}
	// `go env` fallback (cached, one subprocess per process): covers the
	// common case where GOPATH/GOBIN are unset but `go install` drops
	// binaries into ~/go/bin. This is what makes post-install detection
	// work right after `anpu tools install`.
	for _, dir := range goToolDirs() {
		for _, name := range names {
			candidates = append(candidates, filepath.Join(dir, name))
		}
	}

	// pipx user bin (covers `pipx install` without PATH updates taking
	// effect in the current session).
	if home, herr := os.UserHomeDir(); herr == nil {
		for _, name := range names {
			candidates = append(candidates, filepath.Join(home, ".local", "bin", name))
		}
	}

	var driftErr error
	for _, candidate := range candidates {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() { // #nosec G703 -- flagged path derives from the operator's own CLI input; escaping the intended tree is operator-inflicted.
			if err, refused := digestDriftAt(binary, candidate); refused {
				if driftErr == nil {
					driftErr = err // keep the first refusal; try remaining candidates
				}
				continue
			}
			return candidate, nil
		}
	}
	if driftErr != nil {
		return "", driftErr
	}

	return "", fmt.Errorf("%s not found on PATH or Go bin directories", binary)
}

// LookupBinary reports whether a tool binary resolves (PATH + Go bins).
func LookupBinary(binary string) (string, bool) {
	path, err := findExecutable(binary)
	return path, err == nil
}

var (
	goToolDirsOnce  sync.Once
	goToolDirsCache []string
)

// goToolDirs returns `go env GOBIN` + `go env GOPATH`/bin (cached).
// Empty when no Go toolchain is present (falls back to ~/go/bin).
func goToolDirs() []string {
	goToolDirsOnce.Do(func() {
		var dirs []string
		// Bounded: a dead `go` shim on PATH must not hang binary
		// resolution (and therefore every stage that resolves tools).
		envCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		out, err := exec.CommandContext(envCtx, "go", "env", "GOBIN", "GOPATH").Output()
		cancel()
		if err == nil {
			lines := strings.Split(strings.TrimSpace(string(out)), "\n")
			if len(lines) > 0 && strings.TrimSpace(lines[0]) != "" {
				dirs = append(dirs, strings.TrimSpace(lines[0]))
			}
			if len(lines) > 1 {
				for _, gp := range filepath.SplitList(strings.TrimSpace(lines[1])) {
					if gp != "" {
						dirs = append(dirs, filepath.Join(gp, "bin"))
					}
				}
			}
		}
		if len(dirs) == 0 {
			if home, herr := os.UserHomeDir(); herr == nil {
				dirs = append(dirs, filepath.Join(home, "go", "bin"))
			}
		}
		goToolDirsCache = dirs
	})
	return goToolDirsCache
}

// versionProbeTimeout bounds a single `--version`/`-version` probe.
// Generous because some tools (notably nuclei) do template/engine work
// before printing a version on a cold cache, and a false "missing" makes
// `anpu tools`/`doctor` under-report a tool that is actually installed.
const versionProbeTimeout = 5 * time.Second

// versionCheck reports whether path executes and answers a version flag.
// It tries --version first (Rust/clap tools like dalfox) then -version
// (ProjectDiscovery Go tools, nuclei).
func versionCheck(ctx context.Context, path string) bool {
	for _, flag := range []string{"--version", "-version"} {
		checkCtx, cancel := context.WithTimeout(ctx, versionProbeTimeout)
		err := exec.CommandContext(checkCtx, path, flag).Run() // #nosec G204 -- ANPU orchestrates operator-installed security tools by resolved path with bounded read-only flags.
		cancel()
		if err == nil {
			return true
		}
	}
	return false
}

// ToolVersion returns the first line of the tool's --version/-version
// output that contains a semantic version, or "" when the binary is missing
// or does not answer. Nuclei prints its version to stderr, so the combined
// output is used and ANSI escapes are stripped before matching.
func ToolVersion(ctx context.Context, binary string) string {
	path, err := findExecutable(binary)
	if err != nil {
		return ""
	}
	for _, flag := range []string{"--version", "-version"} {
		checkCtx, cancel := context.WithTimeout(ctx, versionProbeTimeout)
		out, _ := exec.CommandContext(checkCtx, path, flag).CombinedOutput() // #nosec G204 -- operator-installed tool, bounded read-only flag.
		cancel()
		text := ansiCSIRe.ReplaceAllString(string(out), "")
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			if semverRe.MatchString(line) {
				return line
			}
		}
	}
	return ""
}

// semverRe matches a semantic version (with optional pre-release/build
// metadata) embedded in a version banner.
var semverRe = regexp.MustCompile(`\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?`)

// wrapperDNS is the DNS lookup surface used by wrapper embedded
// fallbacks (dnsx/subfinder) and mined-host verification. Production
// uses the system resolver; tests replace it with a stub so wrapper
// tests never issue real DNS queries (same seam pattern as
// internal/dnsintel).
type wrapperDNS interface {
	LookupIP(ctx context.Context, network, host string) ([]net.IP, error)
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
	LookupNS(ctx context.Context, name string) ([]*net.NS, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
}

var wrapperResolver wrapperDNS = net.DefaultResolver

// errToolTimeout marks a runCapture expiry of the tool's own timeout
// so callers can word the warning as a tool timeout instead of a bare
// signal-kill. errScanTimeLimit marks expiry of the caller's deadline
// (the overall scan time limit/budget) so the warning never falsely
// claims the tool reached its own timeout. Both wrap the underlying
// run error, so errors.As still finds *exec.ExitError through them.
var (
	errToolTimeout   = errors.New("timed out")
	errScanTimeLimit = errors.New("scan time limit expired")
)

// classifyRunDeadline reports which deadline stopped a run context
// created with context.WithTimeoutCause(ctx, timeout, errToolTimeout).
// The cause records the deadline that fired first, so a later parent
// expiry cannot reclassify a tool that already reached its own timeout.
func classifyRunDeadline(runCtx context.Context) (toolTimeout, scanLimit bool) {
	if errors.Is(context.Cause(runCtx), errToolTimeout) {
		return true, false
	}
	if runCtx.Err() == context.DeadlineExceeded {
		return false, true
	}
	return false, false
}

// maxStderrTailRunes bounds the stderr tail carried into warning text.
// 500 runes matches the long-standing capture bound in this package
// (runCapture, nuclei, ZAP) so reports stay bounded no matter how
// chatty a failing tool is.
const maxStderrTailRunes = 500

// stderrTail bounds captured stderr for warning text: valid UTF-8,
// whitespace collapsed, and the LAST maxRunes runes kept — the tail
// carries the failure line while the head is usually banner noise.
// Sanitizing first matters because Go toolchains can emit raw
// non-UTF-8 bytes (e.g. gotator on Windows).
func stderrTail(s string, maxRunes int) string {
	s = strings.ToValidUTF8(strings.TrimSpace(s), "�")
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return "…" + string(r[len(r)-maxRunes:])
}

// exitKind renders how a tool process ended: its numeric exit code
// when the OS reports one (the honest, greppable form), else the
// signal text ("signal: killed"). "" for non-exit errors (start
// failures), which callers word separately.
func exitKind(err error) string {
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		return ""
	}
	if code := ee.ExitCode(); code >= 0 {
		return fmt.Sprintf("exit code %d", code)
	}
	return ee.Error()
}

// toolFailureNote renders one bounded warning line for a failed tool
// run — nonzero exit, signal kill, start failure, or timeout — or ""
// when the run succeeded (callers then add no warning noise). The
// note always names the failure kind plus the stderr tail when the
// tool produced any.
func toolFailureNote(name string, err error, stderr string, timedOut bool) string {
	if err == nil && !timedOut {
		return ""
	}
	tail := stderrTail(stderr, maxStderrTailRunes)
	var head string
	switch {
	case errors.Is(err, errScanTimeLimit):
		head = name + ": scan time limit expired"
		if kind := exitKind(err); kind != "" {
			head += " (" + kind + ")"
		}
	case timedOut:
		head = name + " timed out"
		if kind := exitKind(err); kind != "" {
			head += " (" + kind + ")"
		}
	case err != nil && exitKind(err) != "":
		head = fmt.Sprintf("%s failed (%s)", name, exitKind(err))
	case err != nil:
		head = fmt.Sprintf("%s failed to start: %v", name, err)
	default:
		head = name + " timed out"
	}
	if tail != "" {
		head += ": " + tail
	}
	return head
}

// runFailureNote is toolFailureNote for runCapture callers: the
// timeout kind rides on errToolTimeout in the returned error.
func runFailureNote(name string, err error, stderr string) string {
	return toolFailureNote(name, err, stderr, errors.Is(err, errToolTimeout))
}

// runCapture executes the tool and returns its stdout. Stderr is captured
// for diagnostics as a bounded tail (see stderrTail); tool-timeout expiry
// is marked with errToolTimeout and caller scan-budget expiry with
// errScanTimeLimit so callers can surface the actual stop cause via
// runFailureNote.
func runCapture(ctx context.Context, timeout time.Duration, path string, args ...string) (stdout []byte, stderr string, err error) {
	runCtx, cancel := context.WithTimeoutCause(ctx, timeout, errToolTimeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, path, args...) // #nosec G204 -- ANPU orchestrates operator-installed security tools by resolved path with bounded read-only flags.
	var out, serr bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &serr
	err = cmd.Run()
	if err != nil {
		toolTimeout, scanLimit := classifyRunDeadline(runCtx)
		switch {
		case toolTimeout:
			err = fmt.Errorf("%w after %s: %w", errToolTimeout, timeout, err)
		case scanLimit:
			err = fmt.Errorf("%w: %w", errScanTimeLimit, err)
		}
	}
	stderr = stderrTail(serr.String(), maxStderrTailRunes)
	return out.Bytes(), stderr, err
}

// truncateRunes cuts s to n runes (not bytes) so multi-byte sequences
// are never split mid-rune.
func truncateRunes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "..."
}
