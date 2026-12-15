package crlf

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Marwanmorsy999/anpu/pkg/models"
)

// farmSecretCanary is planted in every farm response body AND as a
// header. No finding title/description/evidence may ever contain
// it: evidence is built only from attacker-chosen probe values,
// statuses, and counts.
const farmSecretCanary = "FARM-SECRET-CANARY-DO-NOT-LEAK-9f3b"

// assertFarmNoLeak checks the secret canary (and no other planted
// body/header text) never reaches a finding.
func assertFarmNoLeak(t *testing.T, findings []models.Finding) {
	t.Helper()
	for _, f := range findings {
		blob := f.Title + "\n" + f.Description + "\n" + f.Evidence.Observed + "\n" + f.DetectionMethod
		if strings.Contains(blob, farmSecretCanary) {
			t.Errorf("finding leaks planted farm secret: %+v", f)
		}
	}
}

// assertFarmNoConfirmed is the shared fabrication-farm invariant:
// no finding at the CONFIRMED tier (High/High) and no title claiming
// "confirmed".
func assertFarmNoConfirmed(t *testing.T, findings []models.Finding) {
	t.Helper()
	assertFarmNoLeak(t, findings)
	for _, f := range findings {
		if f.Severity == models.SeverityHigh && f.Confidence == models.ConfidenceHigh {
			t.Errorf("fabricated CONFIRMED-tier finding (High/High): %+v", f)
		}
		if strings.Contains(strings.ToLower(f.Title), "confirmed") {
			t.Errorf("fabricated confirmed-title finding: %+v", f)
		}
	}
}

func assertFarmNoFindings(t *testing.T, findings []models.Finding) {
	t.Helper()
	assertFarmNoConfirmed(t, findings)
	if len(findings) != 0 {
		t.Fatalf("expected no findings, got %+v", findings)
	}
}

func assertFarmExactlyOneCandidate(t *testing.T, findings []models.Finding) models.Finding {
	t.Helper()
	assertFarmNoConfirmed(t, findings)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one candidate finding, got %+v", findings)
	}
	f := findings[0]
	if f.Severity != models.SeverityMedium || f.Confidence != models.ConfidenceMedium {
		t.Fatalf("candidate must be Medium/Medium, got %s/%s (%+v)", f.Severity, f.Confidence, f)
	}
	if !strings.Contains(f.Title, "candidate") || strings.Contains(strings.ToLower(f.Title), "confirmed") {
		t.Fatalf("candidate title must say candidate and never confirmed, got %q", f.Title)
	}
	return f
}

func assertFarmConfirmed(t *testing.T, findings []models.Finding) models.Finding {
	t.Helper()
	assertFarmNoLeak(t, findings)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one confirmed finding, got %+v", findings)
	}
	f := findings[0]
	if f.Severity != models.SeverityHigh || f.Confidence != models.ConfidenceHigh {
		t.Fatalf("confirmed must be High/High, got %s/%s (%+v)", f.Severity, f.Confidence, f)
	}
	if !strings.Contains(f.Title, "CRLF injection confirmed") {
		t.Fatalf("confirmed title shape changed: %q", f.Title)
	}
	return f
}

var farmHeaderLineRe = regexp.MustCompile(`^(X-ANPU-[A-Za-z0-9-]+): ([A-Za-z0-9-]+)$`)

// farmParseHeaderLines extracts the CRLF-separated X-ANPU header
// lines from a probe value — the vulnerable-app behaviour: decoded
// CRLF lines matching the pattern become response headers.
func farmParseHeaderLines(v string) [][2]string {
	var out [][2]string
	for _, line := range strings.Split(v, "\r\n") {
		if m := farmHeaderLineRe.FindStringSubmatch(line); m != nil {
			out = append(out, [2]string{m[1], m[2]})
		}
	}
	return out
}

// farmEmitSplits emits every parsed X-ANPU line as a response
// header (Go canonicalizes the name, e.g. X-Anpu-…, which the
// scanner must match case-insensitively).
func farmEmitSplits(w http.ResponseWriter, v string) {
	for _, nv := range farmParseHeaderLines(v) {
		w.Header().Set(nv[0], nv[1])
	}
}

// farmWrap renders one response: the planted secret canary in body
// and header plus the reflected parameter value, like a reflecting
// page. Headers must be set before Write, so split-emitting
// handlers emit first, then wrap.
func farmWrap(w http.ResponseWriter, rendered string) {
	w.Header().Set("X-Farm-Canary", farmSecretCanary)
	_, _ = w.Write([]byte("<html><body><p>" + farmSecretCanary + "</p><p>" + rendered + "</p></body></html>"))
}

func farmSplitAll(w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query().Get("q")
	farmEmitSplits(w, v)
	farmWrap(w, v)
}

func farmIsCRLFProbe(v string) bool {
	return strings.Contains(v, "\r\nX-ANPU-")
}

func runFarmCRLF(t *testing.T, h http.HandlerFunc, cap int) []models.Finding {
	t.Helper()
	srv := httptest.NewServer(h)
	defer srv.Close()
	res, _, _ := runCRLF(t, srv, cap)
	return res.Findings
}

// Trap 1 (positive control): both probes split — CONFIRMED
// High/High. The control's own nonce also splits here (split-all
// handler), which per contract is immaterial: only probe-header
// absence in the control matters, and this handler emits no probe
// header on the control request because the control value carries
// only its own nonce.
func TestCRLFFarmSplitBothConfirmed(t *testing.T) {
	h := http.HandlerFunc(farmSplitAll)
	f := assertFarmConfirmed(t, runFarmCRLF(t, h, 1000))
	if !strings.Contains(f.Evidence.Observed, "2 distinct split") {
		t.Fatalf("evidence must record both splits: %q", f.Evidence.Observed)
	}
	if !strings.Contains(f.Evidence.Observed, "free of probe headers") {
		t.Fatalf("evidence must record the clean control: %q", f.Evidence.Observed)
	}
}

// Trap 2: exactly ONE probe splits (stateful first-CRLF-request
// only; the baseline carries no CRLF so counting starts at probe 1).
// Expected tier: exactly one Medium/Medium candidate, never
// CONFIRMED.
func TestCRLFFarmOnlyOneSplitStaysCandidate(t *testing.T) {
	var crlfReqs int64
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("q")
		if farmIsCRLFProbe(v) {
			k := atomic.AddInt64(&crlfReqs, 1)
			if k == 1 {
				farmEmitSplits(w, v)
			}
		}
		farmWrap(w, v)
	})
	f := assertFarmExactlyOneCandidate(t, runFarmCRLF(t, h, 1000))
	if !strings.Contains(f.Evidence.Observed, "1 distinct split") {
		t.Fatalf("evidence must record the single split: %q", f.Evidence.Observed)
	}
}

// Trap 3: body-only reflection of the full header line — the value
// reflects raw in the body (so the baseline marker reflects) but no
// header is ever emitted. Expected tier per the documented choice
// in scanner.go: NO finding (body echo proves only reflection,
// which the baseline already establishes; it is not split evidence
// and must never confirm). This pins the choice.
func TestCRLFFarmBodyOnlyReflectionNoFinding(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		farmWrap(w, r.URL.Query().Get("q"))
	})
	assertFarmNoFindings(t, runFarmCRLF(t, h, 1000))
}

// Trap 4: escaped reflection — CRLF is shown as literal \r\n text
// in the body; the marker still reflects (baseline passes) but no
// header splits. Expected tier: no finding.
func TestCRLFFarmEscapedReflectionNoFinding(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("q")
		escaped := strings.ReplaceAll(v, "\r\n", `\r\n`)
		farmWrap(w, escaped)
	})
	assertFarmNoFindings(t, runFarmCRLF(t, h, 1000))
}

// Trap 5: control contaminated — both probes split, but the control
// response also carries the first probe's exact header (the handler
// learns it from probe 1 and replays it on the control, CRLF
// request #3). Expected tier: exactly one candidate recording the
// failed control.
func TestCRLFFarmControlContaminatedStaysCandidate(t *testing.T) {
	var crlfReqs int64
	var firstProbe atomic.Value // [2]string
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("q")
		if farmIsCRLFProbe(v) {
			k := atomic.AddInt64(&crlfReqs, 1)
			if lines := farmParseHeaderLines(v); len(lines) > 0 && k == 1 {
				firstProbe.Store(lines[0])
			}
			farmEmitSplits(w, v)
			if k == 3 {
				if fp, ok := firstProbe.Load().([2]string); ok {
					w.Header().Set(fp[0], fp[1])
				}
			}
		}
		farmWrap(w, v)
	})
	f := assertFarmExactlyOneCandidate(t, runFarmCRLF(t, h, 1000))
	if !strings.Contains(f.Evidence.Observed, "control response carried probe header") {
		t.Fatalf("evidence must record the contaminated control: %q", f.Evidence.Observed)
	}
}

// Trap 6: header-name case variance — the handler emits the probe
// header under a lowercased raw map key instead of Go's canonical
// form. Expected tier: still CONFIRMED (case-insensitive name
// match pinned).
func TestCRLFFarmCaseVarianceStillSplits(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("q")
		for _, nv := range farmParseHeaderLines(v) {
			w.Header()[strings.ToLower(nv[0])] = []string{nv[1]}
		}
		farmWrap(w, v)
	})
	assertFarmConfirmed(t, runFarmCRLF(t, h, 1000))
}

// Trap 7: baseline carries a probe-SHAPED header with a wrong nonce
// (not either probe's) — exactness pin: pattern-shaped baseline
// headers do not contaminate, and both probes splitting still
// confirms. The exact-name+nonce baseline-contamination leg itself
// (BaselineOK=false ⇒ candidate at most) is pinned by the classify
// unit matrix and TestFirstProbeHeaderIn: a server cannot plant a
// probe's random nonce on the baseline response, because the
// baseline is sent before any probe nonce is revealed (the SSTI
// Trap-8 staging limit); the same header-presence predicate is
// exercised end-to-end by Trap 5's contaminated control.
func TestCRLFFarmBaselineWrongNonceHeaderStillConfirms(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("q")
		if !farmIsCRLFProbe(v) {
			w.Header().Set("X-ANPU-deadbeefdeadbeef", "deadbeefdeadbeef")
		} else {
			farmEmitSplits(w, v)
		}
		farmWrap(w, v)
	})
	assertFarmConfirmed(t, runFarmCRLF(t, h, 1000))
}

// Trap 8: budget exhaustion mid-matrix — cap covers baseline + both
// probes (both split); the control is denied. Expected tier:
// exactly one candidate (control unattempted), hits == ledger,
// warn-and-skip, never CONFIRMED without the control leg.
func TestCRLFFarmExhaustionDegradesToCandidate(t *testing.T) {
	var hits int64
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		farmSplitAll(w, r)
	})
	srv := httptest.NewServer(h)
	defer srv.Close()
	res, charged, _ := runCRLF(t, srv, 3)
	if hits != 3 || charged != 3 {
		t.Fatalf("parity under exhaustion: hits=%d ledger=%d, want 3/3", hits, charged)
	}
	f := assertFarmExactlyOneCandidate(t, res.Findings)
	if !strings.Contains(f.Evidence.Observed, "control not attempted") {
		t.Fatalf("evidence must record the unattempted control: %q", f.Evidence.Observed)
	}
	if len(res.Warnings) == 0 {
		t.Fatalf("exhaustion must warn-and-skip: %v", res.Warnings)
	}
}
