package jsluice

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

// TestJsluiceBudgetParity drives homepage + same-host JS asset (the
// stage's fetch path) and asserts every hit is charged.
func TestJsluiceBudgetParity(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		if r.URL.Path == "/app.js" {
			_, _ = w.Write([]byte(`fetch("/api/v1/items"); var key = "AKIA1234567890ABCDEF";`))
			return
		}
		_, _ = w.Write([]byte(`<html><body><script src="/app.js"></script></body></html>`))
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	client := anpuhttp.NewClientWithLocalNetworkAllowed(true)
	ledger := anpuhttp.NewLedger(100000)
	ledger.SetCap("Jsluice", 1000)
	sc := &scanner.ScanContext{
		Target:     &scanner.ValidatedTarget{Raw: srv.URL, URL: u, Host: "127.0.0.1"},
		Ledger:     ledger,
		StageLabel: "Jsluice",
		Config:     models.ScanConfig{Target: srv.URL, Profile: models.ProfileAdvanced},
	}
	s := New(client)
	res, err := s.Run(context.Background(), sc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Endpoints) == 0 {
		t.Fatalf("expected harvested JS endpoints, got none")
	}
	if len(res.Findings) == 0 {
		t.Fatalf("expected an embedded-secret finding, got none")
	}
	if int64(ledger.Count("Jsluice")) != hits {
		t.Fatalf("budget parity: hits=%d ledger=%d", hits, ledger.Count("Jsluice"))
	}
	if hits == 0 {
		t.Fatal("expected jsluice to issue requests in fixture")
	}
	// Stage.Budget cap from cmd/anpu/pipeline_stages.go.
	if hits > 9 {
		t.Fatalf("hits=%d exceeds stage budget cap 9", hits)
	}
}
