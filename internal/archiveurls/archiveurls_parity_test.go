package archiveurls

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

// TestArchiveURLsBudgetParity drives root + soft-404 control + robots.txt
// (the stage's full 3-request path) and asserts every hit is charged.
func TestArchiveURLsBudgetParity(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte(`<html><body><a href="/login?next=/dash">login</a><a href="/api/users?id=1">users</a></body></html>`))
		case "/robots.txt":
			_, _ = w.Write([]byte("User-agent: *\nDisallow: /admin/\nAllow: /public\n"))
		default:
			w.WriteHeader(404)
			_, _ = w.Write([]byte("not found"))
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	client := anpuhttp.NewClientWithLocalNetworkAllowed(true)
	ledger := anpuhttp.NewLedger(100000)
	ledger.SetCap("ArchiveURLs", 1000)
	sc := &scanner.ScanContext{
		Target:     &scanner.ValidatedTarget{Raw: srv.URL, URL: u, Host: "127.0.0.1"},
		Ledger:     ledger,
		StageLabel: "ArchiveURLs",
		Config:     models.ScanConfig{Target: srv.URL, Profile: models.ProfileAdvanced},
	}
	s := New(client)
	res, err := s.Run(context.Background(), sc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Endpoints) == 0 {
		t.Fatalf("expected a mined URL corpus, got none")
	}
	if int64(ledger.Count("ArchiveURLs")) != hits {
		t.Fatalf("budget parity: hits=%d ledger=%d", hits, ledger.Count("ArchiveURLs"))
	}
	if hits == 0 {
		t.Fatal("expected archiveurls to issue requests in fixture")
	}
	// Stage.Budget cap from cmd/anpu/pipeline_stages.go.
	if hits > 3 {
		t.Fatalf("hits=%d exceeds stage budget cap 3", hits)
	}
}
