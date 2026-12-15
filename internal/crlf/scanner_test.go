package crlf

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

func crlfTestContext(srvURL string, ledger *anpuhttp.Ledger, cap int) *scanner.ScanContext {
	ledger.SetCap("CRLF", cap)
	return &scanner.ScanContext{
		Target:     &scanner.ValidatedTarget{Raw: srvURL, Host: "127.0.0.1"},
		Ledger:     ledger,
		StageLabel: "CRLF",
		Endpoints:  []models.Endpoint{{URL: srvURL + "?q=anputest", Category: models.EndpointAPI}},
		Config:     models.ScanConfig{Target: srvURL, Profile: models.ProfileAdvanced},
	}
}

func runCRLF(t *testing.T, srv *httptest.Server, cap int) (scanner.StageResult, int64, *anpuhttp.Ledger) {
	t.Helper()
	ledger := anpuhttp.NewLedger(100000)
	sc := crlfTestContext(srv.URL, ledger, cap)
	res, err := New(anpuhttp.NewClientWithLocalNetworkAllowed(true)).Run(context.Background(), sc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return res, int64(ledger.Count("CRLF")), ledger
}

// TestCRLFConfirmedSplitBoth: a splitting server emits both probe
// headers exactly and the control cleanly (its own nonce splitting
// is immaterial) — CONFIRMED High/High, 4 charged requests.
func TestCRLFConfirmedSplitBoth(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		farmSplitAll(w, r)
	}))
	defer srv.Close()

	res, charged, _ := runCRLF(t, srv, 1000)
	if charged != hits {
		t.Fatalf("parity: hits=%d ledger=%d", hits, charged)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("findings = %d, want 1 confirmed: %+v", len(res.Findings), res.Findings)
	}
	f := res.Findings[0]
	if !strings.Contains(f.Title, "CRLF injection confirmed in parameter") {
		t.Fatalf("title must be confirmed form, got %q", f.Title)
	}
	if f.Severity != models.SeverityHigh || f.Confidence != models.ConfidenceHigh {
		t.Fatalf("confirmed tier must be High/High, got %s/%s", f.Severity, f.Confidence)
	}
	if f.ID != "crlf-confirmed" {
		t.Fatalf("confirmed ID = %q", f.ID)
	}
	for _, want := range []string{"baseline marker", "reflected raw", "distinct split", "X-ANPU-", "control"} {
		if !strings.Contains(f.Evidence.Observed, want) {
			t.Fatalf("evidence must name %q: %q", want, f.Evidence.Observed)
		}
	}
	if hits != crlfRequestsPerParam {
		t.Fatalf("hits = %d, want %d (baseline + 2 probes + control)", hits, crlfRequestsPerParam)
	}
}

// TestCRLFMarkerNotReflected: a page that never echoes the parameter
// produces no finding and short-circuits after the baseline (1 hit),
// even though the server would split if asked — probes never send.
func TestCRLFMarkerNotReflected(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		// Split-capable but never reflects the marker in the body.
		farmEmitSplits(w, r.URL.Query().Get("q"))
		farmWrap(w, "static page")
	}))
	defer srv.Close()

	res, charged, _ := runCRLF(t, srv, 1000)
	if len(res.Findings) != 0 {
		t.Fatalf("no reflection must produce no finding, got %+v", res.Findings)
	}
	if charged != hits || hits != 1 {
		t.Fatalf("baseline short-circuit: hits=%d ledger=%d, want 1/1", hits, charged)
	}
}

// TestCRLFExhaustionBeforeProbes: cap covers only the baseline; no
// probe issues, nothing emits, warn-and-skip.
func TestCRLFExhaustionBeforeProbes(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		farmSplitAll(w, r)
	}))
	defer srv.Close()

	res, charged, _ := runCRLF(t, srv, 1)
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
			{URL: "http://127.0.0.1:8901/c?search=t"},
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
	// evil.example; cap 6 keeps the first 6 ranked: q (/a), then
	// search (/c), then next (/b), then alphabetical fallbacks by
	// param then URL (a before x).
	if len(got) != crlfMaxTargets {
		t.Fatalf("targets = %d, want cap %d: %+v", len(got), crlfMaxTargets, got)
	}
	if got[0].Param != "q" || !strings.Contains(got[0].URL, "/a?") {
		t.Fatalf("q must rank first on /a (deduped): %+v", got)
	}
	if got[1].Param != "search" || !strings.Contains(got[1].URL, "/c?") {
		t.Fatalf("search must rank second on /c: %+v", got)
	}
	if got[2].Param != "next" || !strings.Contains(got[2].URL, "/b?") {
		t.Fatalf("next must rank third on /b: %+v", got)
	}
	if got[3].Param != "a" {
		t.Fatalf("unranked params fall back alphabetically (a before x): %+v", got)
	}
}
