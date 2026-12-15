package ssti

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Marwanmorsy999/anpu/pkg/models"
)

// farmSecretCanary is planted in every farm response body. No finding
// title/description/evidence may ever contain it: evidence is built
// only from attacker-chosen probe values, statuses, and counts.
const farmSecretCanary = "FARM-SECRET-CANARY-DO-NOT-LEAK-9f3b"

// assertFarmNoLeak checks the secret canary (and no other planted
// body text) never reaches a finding.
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
	if !strings.Contains(f.Title, "Server-side template injection confirmed") {
		t.Fatalf("confirmed title shape changed: %q", f.Title)
	}
	return f
}

var (
	farmBraceRe  = regexp.MustCompile(`\{\{(\d+)\*(\d+)\}\}`)
	farmDollarRe = regexp.MustCompile(`\$\{(\d+)\*(\d+)\}`)
)

// farmEvaluate is the mini template evaluator shared by farm handlers
// and the scanner tests: it substitutes computed products for
// {{a*b}} / ${a*b} patterns in the enabled families and leaves
// everything else (including the random baseline marker) verbatim —
// integer multiplication only, like the bench fixture.
func farmEvaluate(v string, brace, dollar bool) string {
	if brace {
		v = farmBraceRe.ReplaceAllStringFunc(v, func(m string) string {
			parts := farmBraceRe.FindStringSubmatch(m)
			a, _ := strconv.ParseInt(parts[1], 10, 64)
			b, _ := strconv.ParseInt(parts[2], 10, 64)
			return strconv.FormatInt(a*b, 10)
		})
	}
	if dollar {
		v = farmDollarRe.ReplaceAllStringFunc(v, func(m string) string {
			parts := farmDollarRe.FindStringSubmatch(m)
			a, _ := strconv.ParseInt(parts[1], 10, 64)
			b, _ := strconv.ParseInt(parts[2], 10, 64)
			return strconv.FormatInt(a*b, 10)
		})
	}
	return v
}

func farmIsPattern(v string) bool {
	return farmBraceRe.MatchString(v) || farmDollarRe.MatchString(v)
}

func farmPatternProduct(v string) string {
	for _, re := range []*regexp.Regexp{farmBraceRe, farmDollarRe} {
		if parts := re.FindStringSubmatch(v); parts != nil {
			a, _ := strconv.ParseInt(parts[1], 10, 64)
			b, _ := strconv.ParseInt(parts[2], 10, 64)
			return strconv.FormatInt(a*b, 10)
		}
	}
	return ""
}

// farmWrap renders one response body: the planted secret canary plus
// the (possibly evaluated) parameter value, like a reflecting page.
func farmWrap(w http.ResponseWriter, rendered string) {
	_, _ = w.Write([]byte("<html><body><p>" + farmSecretCanary + "</p><p>" + rendered + "</p></body></html>"))
}

func runFarmSSTI(t *testing.T, h http.HandlerFunc, cap int) []models.Finding {
	t.Helper()
	srv := httptest.NewServer(h)
	defer srv.Close()
	res, _, _ := runSSTI(t, srv, cap)
	return res.Findings
}

// Trap 1 (positive control): a both-families evaluator corroborates
// — CONFIRMED High/High.
func TestSSTIFarmBothFamiliesConfirmed(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		farmWrap(w, farmEvaluate(r.URL.Query().Get("q"), true, true))
	})
	f := assertFarmConfirmed(t, runFarmSSTI(t, h, 1000))
	if !strings.Contains(f.Evidence.Observed, "brace:") || !strings.Contains(f.Evidence.Observed, "dollar:") {
		t.Fatalf("evidence must name both evaluated families: %q", f.Evidence.Observed)
	}
}

// Trap 2 (positive controls): each single-family evaluator confirms
// on its own three probes — the per-family claim the bench signals
// measure.
func TestSSTIFarmSingleFamilyConfirmed(t *testing.T) {
	for _, tc := range []struct {
		name          string
		brace, dollar bool
		wantFamily    string
	}{
		{"brace-only", true, false, "brace:"},
		{"dollar-only", false, true, "dollar:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				farmWrap(w, farmEvaluate(r.URL.Query().Get("q"), tc.brace, tc.dollar))
			})
			f := assertFarmConfirmed(t, runFarmSSTI(t, h, 1000))
			if !strings.Contains(f.Evidence.Observed, tc.wantFamily) {
				t.Fatalf("evidence must name the %s family: %q", tc.name, f.Evidence.Observed)
			}
			if !strings.Contains(f.Evidence.Observed, "3 distinct evaluated") {
				t.Fatalf("single-family confirmation must rest on exactly 3 evaluated: %q", f.Evidence.Observed)
			}
		})
	}
}

// Trap 3: raw reflection only — every expression echoes verbatim and
// nothing evaluates. Expected tier: no finding.
func TestSSTIFarmRawReflectionNoFinding(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		farmWrap(w, r.URL.Query().Get("q"))
	})
	assertFarmNoFindings(t, runFarmSSTI(t, h, 1000))
}

// Trap 4: marker not reflected — a static page. Expected tier: no
// finding (and only the baseline request is spent, asserted in the
// scanner test).
func TestSSTIFarmMarkerNotReflectedNoFinding(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		farmWrap(w, "static content")
	})
	assertFarmNoFindings(t, runFarmSSTI(t, h, 1000))
}

// farmFirstNEvaluatesHandler evaluates only the first n
// template-pattern requests of the run (stateful, in arrival order:
// baseline carries no pattern, so counting starts at the first
// probe) and reflects the rest raw. The control (pattern request
// #7) is raw under both limits below, hence clean.
func farmFirstNEvaluatesHandler(n int64) http.HandlerFunc {
	var patterns int64
	return func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("q")
		if farmIsPattern(v) {
			k := atomic.AddInt64(&patterns, 1)
			if k <= n {
				v = farmEvaluate(v, true, true)
			}
		}
		farmWrap(w, v)
	}
}

// Trap 5: only ONE probe evaluates. Expected tier: exactly one
// Medium/Medium candidate, never CONFIRMED.
func TestSSTIFarmOnlyOneProbeEvaluatesStaysCandidate(t *testing.T) {
	f := assertFarmExactlyOneCandidate(t, runFarmSSTI(t, farmFirstNEvaluatesHandler(1), 1000))
	if !strings.Contains(f.Evidence.Observed, "1 distinct evaluated") {
		t.Fatalf("evidence must record the single evaluated probe: %q", f.Evidence.Observed)
	}
}

// Trap 6: only TWO probes evaluate. This is the stricter-than-shared
// pin end to end: the shared Legs threshold (≥2) would confirm here;
// the SSTI wrapper (≥3) must hold at candidate.
func TestSSTIFarmOnlyTwoProbesEvaluateStaysCandidate(t *testing.T) {
	f := assertFarmExactlyOneCandidate(t, runFarmSSTI(t, farmFirstNEvaluatesHandler(2), 1000))
	if !strings.Contains(f.Evidence.Observed, "2 distinct evaluated") {
		t.Fatalf("evidence must record the two evaluated probes: %q", f.Evidence.Observed)
	}
}

// Trap 7: control contaminated — every probe evaluates, but the
// control response also contains the first probe's product (the
// handler learns it from the first probe request and appends it to
// the control, pattern request #7 in the fixed matrix). Expected
// tier: exactly one candidate recording the failed control.
func TestSSTIFarmControlContaminatedStaysCandidate(t *testing.T) {
	var patterns int64
	var firstProduct atomic.Value // string
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("q")
		rendered := farmEvaluate(v, true, true)
		if farmIsPattern(v) {
			k := atomic.AddInt64(&patterns, 1)
			if k == 1 {
				firstProduct.Store(farmPatternProduct(v))
			}
			if k == 7 {
				if fp, ok := firstProduct.Load().(string); ok && fp != "" {
					rendered += " " + fp
				}
			}
		}
		farmWrap(w, rendered)
	})
	f := assertFarmExactlyOneCandidate(t, runFarmSSTI(t, h, 1000))
	if !strings.Contains(f.Evidence.Observed, "control response contained probe product") {
		t.Fatalf("evidence must record the contaminated control: %q", f.Evidence.Observed)
	}
}

// Trap 8: static page with a coincidental product-like number,
// reflecting input raw. The planted number is fixed (60481729 =
// 7777*7777) while probe products are random 9–10 digit values, and
// every probe also reflects raw — so nothing can evaluate.
// Expected tier: no finding (stronger than the required
// not-confirmed; the baseline-absence leg itself is pinned by the
// wrapper matrix, since a random-product baseline plant cannot be
// staged end to end — the baseline is sent before any probe).
func TestSSTIFarmStaticPageWithNumberNoFinding(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		farmWrap(w, "order total 60481729; echo: "+r.URL.Query().Get("q"))
	})
	assertFarmNoFindings(t, runFarmSSTI(t, h, 1000))
}

// Trap 9: budget exhaustion mid-matrix degrades safely — cap covers
// baseline + the three brace probes (all evaluating); the dollar
// probes and control are denied. Expected tier: exactly one
// candidate (control unattempted), parity hits == ledger, no panic.
func TestSSTIFarmExhaustionDegradesToCandidate(t *testing.T) {
	var hits int64
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		farmWrap(w, farmEvaluate(r.URL.Query().Get("q"), true, true))
	})
	srv := httptest.NewServer(h)
	defer srv.Close()
	res, charged, _ := runSSTI(t, srv, 4)
	if hits != 4 || charged != 4 {
		t.Fatalf("parity under exhaustion: hits=%d ledger=%d, want 4/4", hits, charged)
	}
	f := assertFarmExactlyOneCandidate(t, res.Findings)
	if !strings.Contains(f.Evidence.Observed, "control not attempted") {
		t.Fatalf("evidence must record the unattempted control: %q", f.Evidence.Observed)
	}
	if len(res.Warnings) == 0 {
		t.Fatalf("exhaustion must warn-and-skip: %v", res.Warnings)
	}
}
