package crlf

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

// TestCRLFBudgetParity: every issued request is charged exactly once
// (httptest hits == Ledger.Count("CRLF")), at the full worst-case
// matrix (baseline + 2 probes + control = 4 for one reflected
// target) and at a cap below the matrix (hits stop at the cap).
func TestCRLFBudgetParity(t *testing.T) {
	newSrv := func(hits *int64) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt64(hits, 1)
			farmSplitAll(w, r)
		}))
	}

	t.Run("full matrix at generous cap", func(t *testing.T) {
		var hits int64
		srv := newSrv(&hits)
		defer srv.Close()
		client := anpuhttp.NewClientWithLocalNetworkAllowed(true)
		ledger := anpuhttp.NewLedger(100000)
		ledger.SetCap("CRLF", 1000)
		sc := &scanner.ScanContext{
			Target:     &scanner.ValidatedTarget{Raw: srv.URL, Host: "127.0.0.1"},
			Ledger:     ledger,
			StageLabel: "CRLF",
			Endpoints:  []models.Endpoint{{URL: srv.URL + "?q=anputest", Category: models.EndpointAPI}},
			Config:     models.ScanConfig{Target: srv.URL, Profile: models.ProfileAdvanced},
		}
		if _, err := New(client).Run(context.Background(), sc); err != nil {
			t.Fatalf("Run: %v", err)
		}
		if int64(ledger.Count("CRLF")) != hits {
			t.Fatalf("budget parity: hits=%d ledger=%d", hits, ledger.Count("CRLF"))
		}
		if hits != crlfRequestsPerParam {
			t.Fatalf("hits = %d, want worst-case %d for one reflected target", hits, crlfRequestsPerParam)
		}
	})

	t.Run("hits stop at cap", func(t *testing.T) {
		var hits int64
		srv := newSrv(&hits)
		defer srv.Close()
		_, charged, _ := runCRLF(t, srv, 2)
		if hits != 2 || charged != 2 {
			t.Fatalf("parity at cap: hits=%d ledger=%d, want 2/2", hits, charged)
		}
	})
}
