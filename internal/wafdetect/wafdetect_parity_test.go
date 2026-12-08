package wafdetect

import (
	"context"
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

// TestWafdetectBudgetParity drives baseline + random control + path and
// query canaries, and asserts every hit is charged. Request counts
// only — canary bodies are deterministic, no timing is asserted.
func TestWafdetectBudgetParity(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		if strings.Contains(r.URL.Path, "anpucanary") || r.URL.Query().Get("anpuq") != "" {
			w.WriteHeader(403)
			_, _ = w.Write([]byte("cloudflare attention required: blocked"))
			return
		}
		_, _ = w.Write([]byte("ok baseline"))
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	client := anpuhttp.NewClientWithLocalNetworkAllowed(true)
	ledger := anpuhttp.NewLedger(100000)
	ledger.SetCap("Wafdetect", 1000)
	sc := &scanner.ScanContext{
		Target:     &scanner.ValidatedTarget{Raw: srv.URL, URL: u, Host: "127.0.0.1"},
		Ledger:     ledger,
		StageLabel: "Wafdetect",
		Config:     models.ScanConfig{Target: srv.URL, Profile: models.ProfileAdvanced},
	}
	s := New(client)
	res, err := s.Run(context.Background(), sc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Findings) == 0 {
		t.Fatalf("expected a filtering finding, got none")
	}
	if int64(ledger.Count("Wafdetect")) != hits {
		t.Fatalf("budget parity: hits=%d ledger=%d", hits, ledger.Count("Wafdetect"))
	}
	if hits == 0 {
		t.Fatal("expected wafdetect to issue requests in fixture")
	}
	// Stage.Budget cap from cmd/anpu/pipeline_stages.go.
	if hits > 5 {
		t.Fatalf("hits=%d exceeds stage budget cap 5", hits)
	}
}
