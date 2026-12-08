package exposedgit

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

// TestExposedGitBudgetParity drives control + /.git/HEAD + /.git/config
// (the stage's full detection path) and asserts every hit is charged.
func TestExposedGitBudgetParity(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		switch r.URL.Path {
		case "/.git/HEAD":
			_, _ = w.Write([]byte("ref: refs/heads/main\n"))
		case "/.git/config":
			_, _ = w.Write([]byte("[core]\n\trepositoryformatversion = 0\n"))
		default:
			w.WriteHeader(404)
			_, _ = w.Write([]byte("not found controlunique"))
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	client := anpuhttp.NewClientWithLocalNetworkAllowed(true)
	ledger := anpuhttp.NewLedger(100000)
	ledger.SetCap("ExposedGit", 1000)
	sc := &scanner.ScanContext{
		Target:     &scanner.ValidatedTarget{Raw: srv.URL, URL: u, Host: "127.0.0.1"},
		Ledger:     ledger,
		StageLabel: "ExposedGit",
		Config:     models.ScanConfig{Target: srv.URL, Profile: models.ProfileAdvanced},
	}
	s := New(client)
	res, err := s.Run(context.Background(), sc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Findings) == 0 {
		t.Fatalf("expected an exposed-git finding, got none")
	}
	if int64(ledger.Count("ExposedGit")) != hits {
		t.Fatalf("budget parity: hits=%d ledger=%d", hits, ledger.Count("ExposedGit"))
	}
	if hits == 0 {
		t.Fatal("expected exposedgit to issue requests in fixture")
	}
	// Stage.Budget cap from cmd/anpu/pipeline_stages.go.
	if hits > 4 {
		t.Fatalf("hits=%d exceeds stage budget cap 4", hits)
	}
}
