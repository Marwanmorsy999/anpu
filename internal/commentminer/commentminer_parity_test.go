package commentminer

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

// TestCommentMinerBudgetParity drives homepage + soft-404 control (the
// stage's full 2-request path) and asserts every hit is charged.
func TestCommentMinerBudgetParity(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		if r.URL.Path == "/" {
			_, _ = w.Write([]byte(`<html><body><!-- TODO: remove staging secret api_key before launch --><p>hi</p></body></html>`))
			return
		}
		w.WriteHeader(404)
		_, _ = w.Write([]byte("not found"))
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	client := anpuhttp.NewClientWithLocalNetworkAllowed(true)
	ledger := anpuhttp.NewLedger(100000)
	ledger.SetCap("CommentMiner", 1000)
	sc := &scanner.ScanContext{
		Target:     &scanner.ValidatedTarget{Raw: srv.URL, URL: u, Host: "127.0.0.1"},
		Ledger:     ledger,
		StageLabel: "CommentMiner",
		Config:     models.ScanConfig{Target: srv.URL, Profile: models.ProfileAdvanced},
	}
	s := New(client)
	res, err := s.Run(context.Background(), sc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Findings) == 0 {
		t.Fatalf("expected an interesting-comment finding, got none")
	}
	if int64(ledger.Count("CommentMiner")) != hits {
		t.Fatalf("budget parity: hits=%d ledger=%d", hits, ledger.Count("CommentMiner"))
	}
	if hits == 0 {
		t.Fatal("expected commentminer to issue requests in fixture")
	}
	// Stage.Budget cap from cmd/anpu/pipeline_stages.go.
	if hits > 2 {
		t.Fatalf("hits=%d exceeds stage budget cap 2", hits)
	}
}
