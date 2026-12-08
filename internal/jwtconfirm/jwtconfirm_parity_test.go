package jwtconfirm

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

// TestJwtconfirmBudgetParity drives the adversarial-gated alg:none
// differential (absent token, garbage token, crafted none token)
// against a fixture that accepts only the crafted token, and asserts
// every hit is charged.
func TestJwtconfirmBudgetParity(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		auth := r.Header.Get("Authorization")
		if auth == "" || auth == "Bearer anpuinvalidtoken000" {
			w.WriteHeader(401)
			_, _ = w.Write([]byte("unauthorized denied"))
			return
		}
		_, _ = w.Write([]byte("welcome authenticated user area granted access"))
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	client := anpuhttp.NewClientWithLocalNetworkAllowed(true)
	ledger := anpuhttp.NewLedger(100000)
	ledger.SetCap("Jwtconfirm", 1000)
	sc := &scanner.ScanContext{
		Target:     &scanner.ValidatedTarget{Raw: srv.URL, URL: u, Host: "127.0.0.1"},
		Ledger:     ledger,
		StageLabel: "Jwtconfirm",
		Config: models.ScanConfig{
			Target:  srv.URL,
			Profile: models.ProfileAdvanced,
			Modules: models.ModuleConfig{Adversarial: true},
		},
	}
	s := New(client)
	res, err := s.Run(context.Background(), sc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Findings) == 0 {
		t.Fatalf("expected an alg:none-accepted finding, got none")
	}
	if int64(ledger.Count("Jwtconfirm")) != hits {
		t.Fatalf("budget parity: hits=%d ledger=%d", hits, ledger.Count("Jwtconfirm"))
	}
	if hits == 0 {
		t.Fatal("expected jwtconfirm to issue requests in fixture")
	}
	// Stage.Budget cap from cmd/anpu/pipeline_stages.go.
	if hits > 7 {
		t.Fatalf("hits=%d exceeds stage budget cap 7", hits)
	}
}
