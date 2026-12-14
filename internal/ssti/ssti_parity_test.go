package ssti

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	anpuhttp "github.com/Marwanmorsy999/anpu/internal/http"
	"github.com/Marwanmorsy999/anpu/internal/scanner"
	"github.com/Marwanmorsy999/anpu/pkg/models"
)

// TestSSTIBudgetParity: every issued request is charged exactly once
// (httptest hits == Ledger.Count("SSTI")), at the full worst-case
// matrix (baseline + 6 probes + control = 8 for one reflected
// target) and at a cap below the matrix (hits stop at the cap).
func TestSSTIBudgetParity(t *testing.T) {
	newSrv := func(hits *int64) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt64(hits, 1)
			_, _ = w.Write([]byte("<p>" + farmEvaluate(r.URL.Query().Get("q"), true, true) + "</p>"))
		}))
	}

	t.Run("full matrix at generous cap", func(t *testing.T) {
		var hits int64
		srv := newSrv(&hits)
		defer srv.Close()
		client := anpuhttp.NewClientWithLocalNetworkAllowed(true)
		ledger := anpuhttp.NewLedger(100000)
		ledger.SetCap("SSTI", 1000)
		sc := &scanner.ScanContext{
			Target:     &scanner.ValidatedTarget{Raw: srv.URL, Host: "127.0.0.1"},
			Ledger:     ledger,
			StageLabel: "SSTI",
			Endpoints:  []models.Endpoint{{URL: srv.URL + "?q=anputest", Category: models.EndpointAPI}},
			Config:     models.ScanConfig{Target: srv.URL, Profile: models.ProfileAdvanced},
		}
		if _, err := New(client).Run(context.Background(), sc); err != nil {
			t.Fatalf("Run: %v", err)
		}
		if int64(ledger.Count("SSTI")) != hits {
			t.Fatalf("budget parity: hits=%d ledger=%d", hits, ledger.Count("SSTI"))
		}
		if hits != sstiRequestsPerParam {
			t.Fatalf("hits = %d, want worst-case %d for one reflected target", hits, sstiRequestsPerParam)
		}
	})

	t.Run("hits stop at cap", func(t *testing.T) {
		var hits int64
		srv := newSrv(&hits)
		defer srv.Close()
		_, charged, _ := runSSTI(t, srv, 3)
		if hits != 3 || charged != 3 {
			t.Fatalf("parity at cap: hits=%d ledger=%d, want 3/3", hits, charged)
		}
	})
}
