package backupplus

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	anpuhttp "github.com/Marwanmorsy999/anpu/internal/http"
	"github.com/Marwanmorsy999/anpu/internal/scanner"
	"github.com/Marwanmorsy999/anpu/pkg/models"
)

// TestBackupPlusPartitionExposedConfigOwnedPaths proves the partition guard
// in Run: the two exposedconfig-owned root backup paths are never probed
// (zero hits, zero ledger charges) even when their base endpoints are the
// first discovered endpoints, while sibling suffix probes on the same bases
// still run and are charged.
func TestBackupPlusPartitionExposedConfigOwnedPaths(t *testing.T) {
	var mu sync.Mutex
	hitsByPath := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hitsByPath[r.URL.Path]++
		mu.Unlock()
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("not found"))
	}))
	defer srv.Close()

	ledger := anpuhttp.NewLedger(100000)
	ledger.SetCap("BackupPlus", 1000)
	sc := &scanner.ScanContext{
		Target:     &scanner.ValidatedTarget{Raw: srv.URL, Host: "127.0.0.1"},
		Ledger:     ledger,
		StageLabel: "BackupPlus",
		// bases() takes the first two non-root endpoints, so the owned-path
		// bases must come first for the guard to be exercised.
		Endpoints: []models.Endpoint{
			{URL: srv.URL + "/config.php", Category: models.EndpointPage},
			{URL: srv.URL + "/web.config", Category: models.EndpointPage},
		},
		Config: models.ScanConfig{Target: srv.URL, Profile: models.ProfileAdvanced},
	}

	if _, err := New(anpuhttp.NewClientWithLocalNetworkAllowed(true)).Run(context.Background(), sc); err != nil {
		t.Fatalf("Run: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	for _, owned := range []string{"/config.php.bak", "/web.config.bak"} {
		if n := hitsByPath[owned]; n != 0 {
			t.Fatalf("backupplus must never probe exposedconfig-owned %s, saw %d hits", owned, n)
		}
	}
	control := 0
	for path, n := range hitsByPath {
		if strings.HasPrefix(path, "/config.php") || strings.HasPrefix(path, "/web.config") {
			control += n
		}
	}
	if control == 0 {
		t.Fatal("expected sibling suffix probes on the same bases to still run (control path)")
	}
	totalHits := 0
	for _, n := range hitsByPath {
		totalHits += n
	}
	if got := ledger.Count("BackupPlus"); got != totalHits {
		t.Fatalf("every hit must be charged exactly once: hits=%d ledger=%d (owned paths contribute 0 to both)", totalHits, got)
	}
}
