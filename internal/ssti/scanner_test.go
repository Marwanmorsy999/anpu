package ssti

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	anpuhttp "github.com/Marwanmorsy999/anpu/internal/http"
	"github.com/Marwanmorsy999/anpu/internal/scanner"
	"github.com/Marwanmorsy999/anpu/pkg/models"
)

func sstiTestContext(srvURL string, ledger *anpuhttp.Ledger, cap int) *scanner.ScanContext {
	ledger.SetCap("SSTI", cap)
	return &scanner.ScanContext{
		Target:     &scanner.ValidatedTarget{Raw: srvURL, Host: "127.0.0.1"},
		Ledger:     ledger,
		StageLabel: "SSTI",
		Endpoints:  []models.Endpoint{{URL: srvURL + "?q=anputest", Category: models.EndpointAPI}},
		Config:     models.ScanConfig{Target: srvURL, Profile: models.ProfileAdvanced},
	}
}

func runSSTI(t *testing.T, srv *httptest.Server, cap int) (scanner.StageResult, int64, *anpuhttp.Ledger) {
	t.Helper()
	ledger := anpuhttp.NewLedger(100000)
	sc := sstiTestContext(srv.URL, ledger, cap)
	res, err := New(anpuhttp.NewClientWithLocalNetworkAllowed(true)).Run(context.Background(), sc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return res, int64(ledger.Count("SSTI")), ledger
}

// TestSSTIConfirmedBothFamilies: a both-families evaluator renders
// every probe product (raw absent) and the control cleanly free of
// probe products — CONFIRMED High/High, 8 charged requests.
func TestSSTIConfirmedBothFamilies(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		_, _ = w.Write([]byte("<p>" + farmEvaluate(r.URL.Query().Get("q"), true, true) + "</p>"))
	}))
	defer srv.Close()

	res, charged, _ := runSSTI(t, srv, 1000)
	if charged != hits {
		t.Fatalf("parity: hits=%d ledger=%d", hits, charged)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("findings = %d, want 1 confirmed: %+v", len(res.Findings), res.Findings)
	}
	f := res.Findings[0]
	if !strings.Contains(f.Title, "Server-side template injection confirmed in parameter") {
		t.Fatalf("title must be confirmed form, got %q", f.Title)
	}
	if f.Severity != models.SeverityHigh || f.Confidence != models.ConfidenceHigh {
		t.Fatalf("confirmed tier must be High/High, got %s/%s", f.Severity, f.Confidence)
	}
	if f.ID != "ssti-confirmed" {
		t.Fatalf("confirmed ID = %q", f.ID)
	}
	for _, want := range []string{"baseline marker", "reflected raw", "distinct evaluated", "brace:", "dollar:", "control"} {
		if !strings.Contains(f.Evidence.Observed, want) {
			t.Fatalf("evidence must name %q: %q", want, f.Evidence.Observed)
		}
	}
	if hits != sstiRequestsPerParam {
		t.Fatalf("hits = %d, want %d (baseline + 6 probes + control)", hits, sstiRequestsPerParam)
	}
}

// TestSSTIConfirmedBraceOnly / TestSSTIConfirmedDollarOnly: a
// single-family engine reaches three evaluated probes in its own
// family and confirms on them alone — the per-family coverage the
// bench signals measure.
func TestSSTIConfirmedBraceOnly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<p>" + farmEvaluate(r.URL.Query().Get("q"), true, false) + "</p>"))
	}))
	defer srv.Close()

	res, _, _ := runSSTI(t, srv, 1000)
	if len(res.Findings) != 1 || !strings.Contains(res.Findings[0].Title, "Server-side template injection confirmed") {
		t.Fatalf("brace-only evaluation must confirm, got %+v", res.Findings)
	}
	obs := res.Findings[0].Evidence.Observed
	if !strings.Contains(obs, "3 distinct evaluated") || strings.Contains(obs, "dollar:") {
		t.Fatalf("evidence must count exactly the 3 brace probes: %q", obs)
	}
}

func TestSSTIConfirmedDollarOnly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<p>" + farmEvaluate(r.URL.Query().Get("q"), false, true) + "</p>"))
	}))
	defer srv.Close()

	res, _, _ := runSSTI(t, srv, 1000)
	if len(res.Findings) != 1 || !strings.Contains(res.Findings[0].Title, "Server-side template injection confirmed") {
		t.Fatalf("dollar-only evaluation must confirm, got %+v", res.Findings)
	}
	obs := res.Findings[0].Evidence.Observed
	if !strings.Contains(obs, "3 distinct evaluated") || strings.Contains(obs, "brace:{{") {
		t.Fatalf("evidence must count exactly the 3 dollar probes: %q", obs)
	}
	// The control is a brace expression: on a dollar-only engine it
	// reflects raw, which is clean (no probe products) by contract.
	if !strings.Contains(obs, "free of probe products") {
		t.Fatalf("evidence must record the clean control: %q", obs)
	}
}

// TestSSTIRawReflectionOnly: the value reflects verbatim and is never
// evaluated — no finding at all, full 8-request matrix spent.
func TestSSTIRawReflectionOnly(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		_, _ = w.Write([]byte("<p>" + r.URL.Query().Get("q") + "</p>"))
	}))
	defer srv.Close()

	res, charged, _ := runSSTI(t, srv, 1000)
	if len(res.Findings) != 0 {
		t.Fatalf("raw reflection must produce no finding, got %+v", res.Findings)
	}
	if charged != hits {
		t.Fatalf("parity: hits=%d ledger=%d", hits, charged)
	}
	if hits != sstiRequestsPerParam {
		t.Fatalf("hits = %d, want %d", hits, sstiRequestsPerParam)
	}
}

// TestSSTIMarkerNotReflected: a page that never echoes the parameter
// produces no finding and short-circuits after the baseline (1 hit).
func TestSSTIMarkerNotReflected(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		_, _ = w.Write([]byte("<p>static page</p>"))
	}))
	defer srv.Close()

	res, charged, _ := runSSTI(t, srv, 1000)
	if len(res.Findings) != 0 {
		t.Fatalf("no reflection must produce no finding, got %+v", res.Findings)
	}
	if charged != hits || hits != 1 {
		t.Fatalf("baseline short-circuit: hits=%d ledger=%d, want 1/1", hits, charged)
	}
}

// TestSSTIExhaustionDegradesToCandidate: room only for baseline +
// three brace probes, which evaluate — exhaustion before the dollar
// probes and control degrades the would-be confirmation to a
// candidate (control unattempted), warns, and preserves parity.
func TestSSTIExhaustionDegradesToCandidate(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		_, _ = w.Write([]byte("<p>" + farmEvaluate(r.URL.Query().Get("q"), true, true) + "</p>"))
	}))
	defer srv.Close()

	res, charged, _ := runSSTI(t, srv, 4)
	if hits != 4 || charged != 4 {
		t.Fatalf("parity under exhaustion: hits=%d ledger=%d, want 4/4", hits, charged)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("findings = %d, want 1 candidate: %+v", len(res.Findings), res.Findings)
	}
	f := res.Findings[0]
	if strings.Contains(f.Title, "confirmed") {
		t.Fatalf("exhausted control must not confirm, got %q", f.Title)
	}
	if f.Severity != models.SeverityMedium || f.Confidence != models.ConfidenceMedium {
		t.Fatalf("degraded tier must be Medium/Medium, got %s/%s", f.Severity, f.Confidence)
	}
	if !strings.Contains(f.Evidence.Observed, "control not attempted") {
		t.Fatalf("evidence must record the unattempted control: %q", f.Evidence.Observed)
	}
	if len(res.Warnings) == 0 || !strings.Contains(res.Warnings[0], "budget exhausted") {
		t.Fatalf("exhaustion must warn-and-skip, warnings=%v", res.Warnings)
	}
}

// TestSSTIExhaustionBeforeProbes: cap covers only the baseline; no
// probe issues, nothing emits, warn-and-skip.
func TestSSTIExhaustionBeforeProbes(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		_, _ = w.Write([]byte("<p>" + farmEvaluate(r.URL.Query().Get("q"), true, true) + "</p>"))
	}))
	defer srv.Close()

	res, charged, _ := runSSTI(t, srv, 1)
	if hits != 1 || charged != 1 {
		t.Fatalf("parity: hits=%d ledger=%d, want 1/1", hits, charged)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("exhaustion before probes must not emit: %+v", res.Findings)
	}
	if len(res.Warnings) == 0 {
		t.Fatalf("exhaustion must warn: %v", res.Warnings)
	}
}

func TestPickTargetsRankingAndDedup(t *testing.T) {
	sc := &scanner.ScanContext{
		Target: &scanner.ValidatedTarget{Raw: "http://127.0.0.1:8901", Host: "127.0.0.1"},
		Endpoints: []models.Endpoint{
			{URL: "http://127.0.0.1:8901/a?z=1&q=2"},
			{URL: "http://127.0.0.1:8901/a?q=other"},
			{URL: "http://127.0.0.1:8901/b?next=x"},
			{URL: "http://127.0.0.1:8901/c?template=t"},
			{URL: "http://127.0.0.1:8901/d?b=2&a=1"},
			{URL: "http://127.0.0.1:8901/e?x=1"},
			{URL: "http://127.0.0.1:8901/f?x=1"},
			{URL: "http://127.0.0.1:8901/g?x=1"},
			{URL: "http://127.0.0.1:8901/h?x=1"},
			{URL: "http://evil.example/i?q=1"},
		},
	}
	got := pickTargets(sc)
	// Dedup by path+param drops /a?q=other; off-host drops
	// evil.example; cap 6 keeps the first 6 ranked: template,
	// then the two q-ranked (/a, /b?next is unranked, so /a's q
	// outranks it), then alphabetical fallbacks by param then URL.
	if len(got) != sstiMaxTargets {
		t.Fatalf("targets = %d, want cap %d: %+v", len(got), sstiMaxTargets, got)
	}
	if got[0].Param != "template" {
		t.Fatalf("template param must rank first: %+v", got)
	}
	if got[1].Param != "q" || !strings.Contains(got[1].URL, "/a?") {
		t.Fatalf("q must rank second on /a (deduped): %+v", got[1])
	}
	if got[2].Param != "a" {
		t.Fatalf("unranked params fall back alphabetically after the ranked ones (a before next before x): %+v", got)
	}
}
