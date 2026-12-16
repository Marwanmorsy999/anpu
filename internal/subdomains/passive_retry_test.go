package subdomains

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	anpuhttp "github.com/Marwanmorsy999/anpu/internal/http"
	"github.com/Marwanmorsy999/anpu/internal/scanner"
	"github.com/Marwanmorsy999/anpu/pkg/models"
)

// retryFixtureScanner builds a Scanner wired to a charged ledger,
// mirroring the parity-test construction.
func retryFixtureScanner(t *testing.T, baseURL string) (*Scanner, *anpuhttp.Ledger) {
	t.Helper()
	old := crtCache
	crtCache = anpuhttp.NewHistoricalCache(anpuhttp.HistoricalCacheTTL)
	t.Cleanup(func() { crtCache = old })

	ledger := anpuhttp.NewLedger(100000)
	ledger.SetCap("Subdomains", 1000)
	s := New(anpuhttp.NewClientWithLocalNetworkAllowed(true))
	s.scanCtx = &scanner.ScanContext{
		Target:     &scanner.ValidatedTarget{Raw: baseURL, Host: "127.0.0.1"},
		Ledger:     ledger,
		StageLabel: "Subdomains",
		Config: models.ScanConfig{
			Target:       baseURL,
			Profile:      models.ProfileAdvanced,
			CTLogBaseURL: baseURL,
		},
	}
	return s, ledger
}

// Transient 500 then 200 through fetchCapped: one logical fetch —
// 2 physical hits, exactly 1 ledger charge.
func TestFetchCappedRetryChargedOnce(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt64(&hits, 1) == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()

	s, ledger := retryFixtureScanner(t, srv.URL)
	body, status, err := s.fetchCapped(context.Background(), srv.URL+"/x", 1<<20)
	if err != nil || status != 200 || string(body) != `{"status":"ok"}` {
		t.Fatalf("body=%s status=%d err=%v", body, status, err)
	}
	if got := atomic.LoadInt64(&hits); got != 2 {
		t.Fatalf("hits = %d, want 2", got)
	}
	if got := ledger.Count("Subdomains"); got != 1 {
		t.Fatalf("ledger = %d, want 1 charge per logical fetch", got)
	}
}

// Persistent 429: bounded attempts, status preserved for the
// urlscan rate-limit warning contract, still a single charge.
func TestFetchCappedPersistent429Bounded(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	old := urlscanAPIBase
	urlscanAPIBase = srv.URL
	t.Cleanup(func() { urlscanAPIBase = old })

	s, ledger := retryFixtureScanner(t, srv.URL)
	res := s.queryURLScan(context.Background(), "example.com")
	if res.warn == "" {
		t.Fatalf("expected persistent 429 to surface the rate-limit warning, got %+v", res)
	}
	if got := atomic.LoadInt64(&hits); got != 3 {
		t.Fatalf("hits = %d, want bounded 3", got)
	}
	if got := ledger.Count("Subdomains"); got != 1 {
		t.Fatalf("ledger = %d, want 1", got)
	}
}

// queryCTLogs is called twice per Run; the second identical query
// must be a cache hit (no network, no extra charge). A different
// host must miss.
func TestQueryCTLogsCacheHitNoCharge(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[{"name_value":"a.example.com"}]`))
	}))
	defer srv.Close()

	s, ledger := retryFixtureScanner(t, srv.URL)
	for i := 0; i < 2; i++ {
		names, warn := s.queryCTLogs(context.Background(), "example.com")
		if warn != "" || len(names) != 1 {
			t.Fatalf("call %d: names=%v warn=%q", i, names, warn)
		}
	}
	if got := atomic.LoadInt64(&hits); got != 1 {
		t.Fatalf("hits = %d, want 1 (second query cached)", got)
	}
	if got := ledger.Count("Subdomains"); got != 1 {
		t.Fatalf("ledger = %d, want 1 charge for one logical crt.sh fetch", got)
	}
	if _, warn := s.queryCTLogs(context.Background(), "other.example.com"); warn != "" {
		t.Fatalf("other host warn: %s", warn)
	}
	if got := atomic.LoadInt64(&hits); got != 2 {
		t.Fatalf("hits = %d, want 2 (different query misses cache)", got)
	}
}

// Errors are never cached: a persistent-500 logical fetch fails,
// the next identical query re-fetches and succeeds.
func TestQueryCTLogsErrorNotCached(t *testing.T) {
	var hits int64
	var failing atomic.Bool
	failing.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		if failing.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[{"name_value":"a.example.com"}]`))
	}))
	defer srv.Close()

	s, ledger := retryFixtureScanner(t, srv.URL)
	if _, warn := s.queryCTLogs(context.Background(), "example.com"); warn == "" {
		t.Fatal("expected crt.sh failure warning on persistent 500")
	}
	if got := atomic.LoadInt64(&hits); got != 3 {
		t.Fatalf("hits = %d, want bounded 3 attempts", got)
	}
	failing.Store(false)
	names, warn := s.queryCTLogs(context.Background(), "example.com")
	if warn != "" || len(names) != 1 {
		t.Fatalf("after recovery: names=%v warn=%q (error must not be cached)", names, warn)
	}
	if got := atomic.LoadInt64(&hits); got != 4 {
		t.Fatalf("hits = %d, want 4", got)
	}
	if got := ledger.Count("Subdomains"); got != 2 {
		t.Fatalf("ledger = %d, want 2 (one charge per logical fetch)", got)
	}
}

// Hanging crt.sh with a short caller deadline: queryCTLogs returns
// promptly with a warning instead of hanging the stage.
func TestQueryCTLogsHangingServerBoundedByCtx(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer srv.Close()
	defer close(release)

	s, _ := retryFixtureScanner(t, srv.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, warn := s.queryCTLogs(ctx, "example.com"); warn == "" {
		t.Fatal("expected failure warning for hanging crt.sh")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("hanging query took %s, want bounded by ctx", time.Since(start))
	}
}
