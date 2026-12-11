package backup

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	anpuhttp "github.com/Marwanmorsy999/anpu/internal/http"
	"github.com/Marwanmorsy999/anpu/internal/scanner"
	"github.com/Marwanmorsy999/anpu/pkg/models"
)

// TestBackupBudgetParity asserts every HTTP request the Backup stage issues
// (soft-404 control, site-root fetch, root + endpoint probes) is charged to
// the shared ledger exactly once: httptest hits == Ledger.Count("Backup"),
// and hits never exceed the declared stage cap.
func TestBackupBudgetParity(t *testing.T) {
	var hits int64
	zipBody := makeZip(t, []archiveEntry{{"README.txt", "fake\n"}, {"config/app.conf", "fake\n"}})
	// gzip fixture for /backup.gz is covered by classify tests; here the
	// served archive is a real in-memory zip at the canonical path.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		switch r.URL.Path {
		case "/backup.zip":
			w.Header().Set("Content-Type", "application/zip")
			_, _ = w.Write(zipBody)
		case "/":
			_, _ = w.Write([]byte("<html><head><title>Home</title></head><body>welcome</body></html>"))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("not found"))
		}
	}))
	defer srv.Close()

	ledger := anpuhttp.NewLedger(100000)
	ledger.SetCap("Backup", backupStageBudget)
	sc := &scanner.ScanContext{
		Target:     &scanner.ValidatedTarget{Raw: srv.URL, Host: "127.0.0.1"},
		Ledger:     ledger,
		StageLabel: "Backup",
		Config:     models.ScanConfig{Target: srv.URL, Profile: models.ProfileAdvanced},
	}

	res, err := New(anpuhttp.NewClientWithLocalNetworkAllowed(true)).Run(context.Background(), sc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got := int64(ledger.Count("Backup")); got != hits {
		t.Fatalf("budget parity violated: hits=%d Ledger.Count(Backup)=%d", hits, got)
	}
	if hits > backupStageBudget {
		t.Fatalf("hits=%d exceed declared stage budget %d", hits, backupStageBudget)
	}
	found := false
	for _, f := range res.Findings {
		if strings.HasSuffix(f.URL, "/backup.zip") && f.Severity == models.SeverityHigh && f.Confidence == models.ConfidenceHigh && strings.Contains(f.Title, "confirmed") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected a confirmed High/High backup.zip finding, got %+v", res.Findings)
	}
}

// TestBackupPartitionExposedConfigOwnedPaths asserts the backup engine never
// probes (and therefore never double-confirms) the two exposedconfig-owned
// root backup paths, even when the underlying endpoints were discovered.
func TestBackupPartitionExposedConfigOwnedPaths(t *testing.T) {
	var hits int64
	var ownedHits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		if r.URL.Path == "/config.php.bak" || r.URL.Path == "/web.config.bak" {
			atomic.AddInt64(&ownedHits, 1)
			_, _ = w.Write([]byte(fakePHPBak))
			return
		}
		if r.URL.Path == "/" {
			_, _ = w.Write([]byte("<html><body>home</body></html>"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("not found"))
	}))
	defer srv.Close()

	sc := backupContext(srv.URL)
	sc.Endpoints = []models.Endpoint{
		{URL: srv.URL + "/config.php", Category: models.EndpointPage},
		{URL: srv.URL + "/web.config", Category: models.EndpointPage},
	}
	res, err := New(backupClient()).Run(context.Background(), sc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if ownedHits != 0 {
		t.Fatalf("backup must never probe exposedconfig-owned paths, saw %d hits", ownedHits)
	}
	for _, f := range res.Findings {
		if strings.HasSuffix(f.URL, "/config.php.bak") || strings.HasSuffix(f.URL, "/web.config.bak") {
			t.Fatalf("backup must not emit findings for exposedconfig-owned %s", f.URL)
		}
	}
}
