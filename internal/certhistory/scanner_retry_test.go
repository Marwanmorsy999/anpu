package certhistory

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	anpuhttp "github.com/Marwanmorsy999/anpu/internal/http"
	"github.com/Marwanmorsy999/anpu/internal/scanner"
)

func certFixture(t *testing.T, base string) *Scanner {
	t.Helper()
	oldBase, oldCache := crtBase, crtCache
	crtBase = base
	crtCache = anpuhttp.NewHistoricalCache(anpuhttp.HistoricalCacheTTL)
	t.Cleanup(func() { crtBase, crtCache = oldBase, oldCache })
	return New(anpuhttp.NewClientWithLocalNetworkAllowed(true))
}

func certScanCtx(raw string) *scanner.ScanContext {
	return &scanner.ScanContext{Target: &scanner.ValidatedTarget{Raw: raw, Host: "example.com"}}
}

const certBody = `[{"name_value":"www.example.com","not_before":"2020-01-01T00:00:00"}]`

// Transient 500 then 200: Run succeeds with the harvested
// subdomain after exactly one retry.
func TestCerthistoryTransient500Then200(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt64(&hits, 1) == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(certBody))
	}))
	defer srv.Close()

	s := certFixture(t, srv.URL)
	res, err := s.Run(context.Background(), certScanCtx(srv.URL))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Subdomains) != 1 || res.Subdomains[0] != "www.example.com" {
		t.Fatalf("subdomains = %v, want [www.example.com]", res.Subdomains)
	}
	if got := atomic.LoadInt64(&hits); got != 2 {
		t.Fatalf("hits = %d, want 2", got)
	}
	// Second identical Run is served from cache: no new requests.
	res2, err := s.Run(context.Background(), certScanCtx(srv.URL))
	if err != nil || len(res2.Subdomains) != 1 {
		t.Fatalf("cached Run: %+v err=%v", res2, err)
	}
	if got := atomic.LoadInt64(&hits); got != 2 {
		t.Fatalf("hits = %d after cached Run, want still 2", got)
	}
}

// Persistent 5xx: bounded attempts, existing warn-and-skip contract,
// no findings/subdomains fabricated from partial data — and the
// failure is not cached.
func TestCerthistoryPersistentFailureNotCached(t *testing.T) {
	var hits int64
	var failing atomic.Bool
	failing.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		if failing.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(certBody))
	}))
	defer srv.Close()

	s := certFixture(t, srv.URL)
	res, err := s.Run(context.Background(), certScanCtx(srv.URL))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Findings) != 0 || len(res.Subdomains) != 0 {
		t.Fatalf("persistent failure must yield no findings/subs, got %+v", res)
	}
	found := false
	for _, w := range res.Warnings {
		if strings.Contains(w, "crt.sh unavailable") {
			found = true
		}
	}
	if !found {
		t.Fatalf("warnings = %v, want crt.sh unavailable skip", res.Warnings)
	}
	if got := atomic.LoadInt64(&hits); got != 3 {
		t.Fatalf("hits = %d, want bounded 3 attempts", got)
	}
	failing.Store(false)
	res2, err := s.Run(context.Background(), certScanCtx(srv.URL))
	if err != nil || len(res2.Subdomains) != 1 {
		t.Fatalf("after recovery: %+v err=%v (failure must not be cached)", res2, err)
	}
	if got := atomic.LoadInt64(&hits); got != 4 {
		t.Fatalf("hits = %d, want 4 (3 failed attempts + 1 recovery fetch)", got)
	}
}

// Malformed JSON on 200: no panic, empty (skip) result per the
// existing contract, and the garbage body is not cached.
func TestCerthistoryMalformedJSON(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<<not json>>"))
	}))
	defer srv.Close()

	s := certFixture(t, srv.URL)
	for i := 0; i < 2; i++ {
		res, err := s.Run(context.Background(), certScanCtx(srv.URL))
		if err != nil {
			t.Fatalf("call %d Run: %v", i, err)
		}
		if len(res.Subdomains) != 0 || len(res.Findings) != 0 {
			t.Fatalf("call %d: malformed body must yield nothing, got %+v", i, res)
		}
	}
	if got := atomic.LoadInt64(&hits); got != 2 {
		t.Fatalf("hits = %d, want 2 (malformed 200 re-fetched, not cached)", got)
	}
}
