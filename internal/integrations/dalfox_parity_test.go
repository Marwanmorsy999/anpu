package integrations

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	anpuhttp "github.com/Marwanmorsy999/anpu/internal/http"
	"github.com/Marwanmorsy999/anpu/internal/scanner"
	"github.com/Marwanmorsy999/anpu/pkg/models"
)

// TestDalfoxEmbeddedBudgetParity asserts the ChargeBudget invariant
// for the embedded dalfox corroboration path: every HTTP request the
// stage issues is charged to the shared ledger exactly once
// (httptest hits == Ledger.Count("Dalfox")). A reflecting parameter
// costs exactly 6 requests: baseline + primary/second/variant/
// double-encoded probes + encoded control.
func TestDalfoxEmbeddedBudgetParity(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body><p>hi " + q + "</p></body></html>"))
	}))
	defer srv.Close()

	ledger := anpuhttp.NewLedger(100000)
	ledger.SetCap("Dalfox", 180)
	sc := &scanner.ScanContext{
		Target:     &scanner.ValidatedTarget{Raw: srv.URL, Host: "127.0.0.1"},
		Ledger:     ledger,
		StageLabel: "Dalfox",
		Config:     models.ScanConfig{Target: srv.URL, Profile: models.ProfileAdvanced},
		Endpoints:  []models.Endpoint{{URL: srv.URL + "/search?q=anpu", Category: models.EndpointPage}},
	}
	s := NewDalfoxScannerWithClient(anpuhttp.NewClientWithLocalNetworkAllowed(true))
	s.BinaryPath = filepath.Join(t.TempDir(), "dalfox-nonexistent")
	res, err := s.Run(context.Background(), sc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Findings) != 1 || !strings.Contains(res.Findings[0].Title, "Reflected XSS confirmed") {
		t.Fatalf("expected one confirmed finding, got %+v", res.Findings)
	}
	if got := ledger.Count("Dalfox"); int64(got) != hits {
		t.Fatalf("budget parity violated: httptest hits=%d, Ledger.Count(Dalfox)=%d", hits, got)
	}
	if hits != 6 {
		t.Fatalf("reflecting param must cost exactly 6 requests (baseline + 4 probes + control), got %d", hits)
	}
}

// TestDalfoxEmbeddedBudgetExhaustedWarnAndSkip: with a tiny cap the
// stage stops issuing requests at the cap (hits == ledger count),
// keeps the candidate it had already earned, never confirms without a
// control, and reports the budget warning instead of panicking.
func TestDalfoxEmbeddedBudgetExhaustedWarnAndSkip(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body><p>hi " + q + "</p></body></html>"))
	}))
	defer srv.Close()

	ledger := anpuhttp.NewLedger(100000)
	ledger.SetCap("Dalfox", 3)
	sc := &scanner.ScanContext{
		Target:     &scanner.ValidatedTarget{Raw: srv.URL, Host: "127.0.0.1"},
		Ledger:     ledger,
		StageLabel: "Dalfox",
		Config:     models.ScanConfig{Target: srv.URL, Profile: models.ProfileAdvanced},
		Endpoints:  []models.Endpoint{{URL: srv.URL + "/search?q=anpu", Category: models.EndpointPage}},
	}
	s := NewDalfoxScannerWithClient(anpuhttp.NewClientWithLocalNetworkAllowed(true))
	s.BinaryPath = filepath.Join(t.TempDir(), "dalfox-nonexistent")
	res, err := s.Run(context.Background(), sc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got := ledger.Count("Dalfox"); int64(got) != hits {
		t.Fatalf("budget parity violated under exhaustion: httptest hits=%d, Ledger.Count(Dalfox)=%d", hits, got)
	}
	if hits != 3 {
		t.Fatalf("cap 3 must stop at exactly 3 issued requests, got %d", hits)
	}
	warned := false
	for _, w := range res.Warnings {
		if strings.Contains(w, "budget exhausted") {
			warned = true
		}
	}
	if !warned {
		t.Fatalf("expected budget-exhausted warning, got %v", res.Warnings)
	}
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "confirmed") {
			t.Fatalf("no control was possible under cap 3; finding must not confirm: %+v", f)
		}
	}
	// Partial progress is preserved: baseline + two reflected probes
	// were earned before exhaustion, so exactly one candidate (not
	// a confirmed finding, not nothing) must be returned.
	if len(res.Findings) != 1 || !strings.Contains(res.Findings[0].Title, "Reflected XSS candidate") {
		t.Fatalf("exhaustion must preserve the earned candidate, got %+v", res.Findings)
	}
}
