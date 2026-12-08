package apiversion

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	anpuhttp "github.com/Marwanmorsy999/anpu/internal/http"
	"github.com/Marwanmorsy999/anpu/internal/scanner"
	"github.com/Marwanmorsy999/anpu/pkg/models"
)

// TestAPIVersionBudgetParity drives the baseline fetch plus version
// sibling probes. The fixture returns a short baseline and longer
// sibling JSON, so the first sibling variants differ from the baseline
// signature and produce findings (the stage stops probing after 3).
func TestAPIVersionBudgetParity(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/" && r.URL.RawQuery == "" {
			_, _ = w.Write([]byte(`{"api":"baseline"}`))
			return
		}
		_, _ = w.Write([]byte(fmt.Sprintf(`{"version":"sibling","padding":"%s"}`, strings.Repeat("x", 40+len(r.URL.Path)))))
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	client := anpuhttp.NewClientWithLocalNetworkAllowed(true)
	ledger := anpuhttp.NewLedger(100000)
	ledger.SetCap("APIVersion", 1000)
	sc := &scanner.ScanContext{
		Target:     &scanner.ValidatedTarget{Raw: srv.URL, URL: u, Host: "127.0.0.1"},
		Ledger:     ledger,
		StageLabel: "APIVersion",
		Config:     models.ScanConfig{Target: srv.URL, Profile: models.ProfileAdvanced},
	}
	s := New(client)
	res, err := s.Run(context.Background(), sc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Findings) == 0 {
		t.Fatalf("expected a sibling-version finding, got none")
	}
	if int64(ledger.Count("APIVersion")) != hits {
		t.Fatalf("budget parity: hits=%d ledger=%d", hits, ledger.Count("APIVersion"))
	}
	if hits == 0 {
		t.Fatal("expected apiversion to issue requests in fixture")
	}
	// Stage.Budget cap from cmd/anpu/pipeline_stages.go.
	if hits > 11 {
		t.Fatalf("hits=%d exceeds stage budget cap 11", hits)
	}
}
