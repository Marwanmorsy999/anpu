package difforacle

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	anpuhttp "github.com/Marwanmorsy999/anpu/internal/http"
	"github.com/Marwanmorsy999/anpu/internal/scanner"
	"github.com/Marwanmorsy999/anpu/pkg/models"
)

// TestDiffOracleBudgetParity drives the true/false canary pair, its
// repeat pair, and the random control, and asserts every hit is
// charged. Request counts only — no timing/differential outcome beyond
// the fixture's deterministic bodies is asserted.
func TestDiffOracleBudgetParity(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		switch r.URL.Query().Get("anpuprobe") {
		case "anputrue", "anpuxyz9":
			_, _ = w.Write([]byte("TRUE stable response body for the true canary"))
		case "anpufalse":
			_, _ = w.Write([]byte("FALSE"))
		default:
			_, _ = w.Write([]byte("TRUE stable response body for the true canary"))
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	client := anpuhttp.NewClientWithLocalNetworkAllowed(true)
	ledger := anpuhttp.NewLedger(100000)
	ledger.SetCap("DiffOracle", 1000)
	sc := &scanner.ScanContext{
		Target:     &scanner.ValidatedTarget{Raw: srv.URL, URL: u, Host: "127.0.0.1"},
		Ledger:     ledger,
		StageLabel: "DiffOracle",
		Config:     models.ScanConfig{Target: srv.URL, Profile: models.ProfileAdvanced},
	}
	s := New(client)
	res, err := s.Run(context.Background(), sc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Findings) == 0 {
		t.Fatalf("expected a boolean-oracle finding, got none")
	}
	if int64(ledger.Count("DiffOracle")) != hits {
		t.Fatalf("budget parity: hits=%d ledger=%d", hits, ledger.Count("DiffOracle"))
	}
	if hits == 0 {
		t.Fatal("expected difforacle to issue requests in fixture")
	}
	// Stage.Budget cap from cmd/anpu/pipeline_stages.go.
	if hits > 8 {
		t.Fatalf("hits=%d exceeds stage budget cap 8", hits)
	}
}
