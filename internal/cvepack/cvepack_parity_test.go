package cvepack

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

// TestCVEPackBudgetParity drives baseline + inert Spring probe + random
// control (the stage's full 3-request path) and asserts every hit is
// charged.
func TestCVEPackBudgetParity(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		if r.URL.Query().Has("class.module.classLoader.anpuProbe") {
			_, _ = w.Write([]byte("hello spring-bound different response"))
			return
		}
		_, _ = w.Write([]byte("hello"))
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	client := anpuhttp.NewClientWithLocalNetworkAllowed(true)
	ledger := anpuhttp.NewLedger(100000)
	ledger.SetCap("CVEPack", 1000)
	sc := &scanner.ScanContext{
		Target:     &scanner.ValidatedTarget{Raw: srv.URL, URL: u, Host: "127.0.0.1"},
		Ledger:     ledger,
		StageLabel: "CVEPack",
		Config:     models.ScanConfig{Target: srv.URL, Profile: models.ProfileAdvanced},
	}
	s := New(client)
	res, err := s.Run(context.Background(), sc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Findings) == 0 {
		t.Fatalf("expected a Spring-prefix finding, got none")
	}
	if int64(ledger.Count("CVEPack")) != hits {
		t.Fatalf("budget parity: hits=%d ledger=%d", hits, ledger.Count("CVEPack"))
	}
	if hits == 0 {
		t.Fatal("expected cvepack to issue requests in fixture")
	}
	// Stage.Budget cap from cmd/anpu/pipeline_stages.go.
	if hits > 3 {
		t.Fatalf("hits=%d exceeds stage budget cap 3", hits)
	}
}
