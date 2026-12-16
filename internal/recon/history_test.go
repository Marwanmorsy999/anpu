package recon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	anpuhttp "github.com/Marwanmorsy999/anpu/internal/http"
)

// historyFixture swaps the archive endpoints/cache/timeout for the
// duration of a test (package vars are the established test seam).
func historyFixture(t *testing.T) {
	t.Helper()
	oldWB, oldCC, oldTO, oldCache := waybackCDXBase, commonCrawlBase, historyTimeout, historyCache
	t.Cleanup(func() {
		waybackCDXBase, commonCrawlBase, historyTimeout, historyCache = oldWB, oldCC, oldTO, oldCache
	})
	historyCache = anpuhttp.NewHistoricalCache(anpuhttp.HistoricalCacheTTL)
}

func TestFetchWaybackTransient500Then200(t *testing.T) {
	historyFixture(t)
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt64(&hits, 1) == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[["urlkey","timestamp","original"],["com,example)/a","20200101000000","https://example.com/a?x=1"]]`))
	}))
	defer srv.Close()
	waybackCDXBase = srv.URL

	out, err := fetchWayback(context.Background(), anpuhttp.NewClientWithLocalNetworkAllowed(true), "example.com", 10)
	if err != nil {
		t.Fatalf("fetchWayback: %v", err)
	}
	if len(out) != 1 || out[0] != "https://example.com/a?x=1" {
		t.Fatalf("out = %v", out)
	}
	if got := atomic.LoadInt64(&hits); got != 2 {
		t.Fatalf("hits = %d, want 2 (one transient retry)", got)
	}
}

// Second identical query is served from the session cache: no
// network, same result.
func TestFetchWaybackCacheSecondQueryNoNetwork(t *testing.T) {
	historyFixture(t)
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[["urlkey","timestamp","original"],["com,example)/a","20200101000000","https://example.com/a"]]`))
	}))
	defer srv.Close()
	waybackCDXBase = srv.URL
	client := anpuhttp.NewClientWithLocalNetworkAllowed(true)

	for i := 0; i < 2; i++ {
		out, err := fetchWayback(context.Background(), client, "example.com", 10)
		if err != nil || len(out) != 1 {
			t.Fatalf("call %d: out=%v err=%v", i, out, err)
		}
	}
	if got := atomic.LoadInt64(&hits); got != 1 {
		t.Fatalf("hits = %d, want 1 (second query cached)", got)
	}
	// A different host is a different logical query and must miss.
	if _, err := fetchWayback(context.Background(), client, "other.example.com", 10); err != nil {
		t.Fatalf("fetchWayback other host: %v", err)
	}
	if got := atomic.LoadInt64(&hits); got != 2 {
		t.Fatalf("hits = %d, want 2 after different host", got)
	}
}

// Failures are never cached: after a persistent 500 the next logical
// fetch re-queries and can succeed.
func TestFetchWaybackErrorNotCached(t *testing.T) {
	historyFixture(t)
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
		_, _ = w.Write([]byte(`[["urlkey","timestamp","original"],["com,example)/a","20200101000000","https://example.com/a"]]`))
	}))
	defer srv.Close()
	waybackCDXBase = srv.URL
	client := anpuhttp.NewClientWithLocalNetworkAllowed(true)

	if _, err := fetchWayback(context.Background(), client, "example.com", 10); err == nil || !strings.Contains(err.Error(), "status 500") {
		t.Fatalf("persistent 500 err = %v, want status 500", err)
	}
	if got := atomic.LoadInt64(&hits); got != 3 {
		t.Fatalf("hits = %d, want bounded 3 attempts", got)
	}
	failing.Store(false)
	out, err := fetchWayback(context.Background(), client, "example.com", 10)
	if err != nil || len(out) != 1 {
		t.Fatalf("after recovery: out=%v err=%v (error must not be cached)", out, err)
	}
	if got := atomic.LoadInt64(&hits); got != 4 {
		t.Fatalf("hits = %d, want 4 (re-fetch after failure)", got)
	}
}

// Malformed JSON on 200: decode error surfaces (warn-and-skip
// upstream), no panic, and the garbage body is not cached.
func TestFetchWaybackMalformedJSON(t *testing.T) {
	historyFixture(t)
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("this is not json"))
	}))
	defer srv.Close()
	waybackCDXBase = srv.URL
	client := anpuhttp.NewClientWithLocalNetworkAllowed(true)

	for i := 0; i < 2; i++ {
		if _, err := fetchWayback(context.Background(), client, "example.com", 10); err == nil || !strings.Contains(err.Error(), "decoding cdx") {
			t.Fatalf("call %d err = %v, want decoding error", i, err)
		}
	}
	if got := atomic.LoadInt64(&hits); got != 2 {
		t.Fatalf("hits = %d, want 2 (malformed 200 not cached, not retried)", got)
	}
}

// Hanging archive: the fetch returns within its historyTimeout
// budget instead of hanging the stage.
func TestFetchWaybackTimeoutBounded(t *testing.T) {
	historyFixture(t)
	historyTimeout = 300 * time.Millisecond
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer srv.Close()
	defer close(release)
	waybackCDXBase = srv.URL

	start := time.Now()
	_, err := fetchWayback(context.Background(), anpuhttp.NewClientWithLocalNetworkAllowed(true), "example.com", 10)
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("hanging fetch took %s, want bounded by historyTimeout", time.Since(start))
	}
}

// Common Crawl: transient collinfo failure retries, succeeds, and
// both responses are session-cached (second call: no network).
func TestFetchCommonCrawlTransientAndCache(t *testing.T) {
	historyFixture(t)
	var collinfoHits, indexHits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/collinfo.json":
			if atomic.AddInt64(&collinfoHits, 1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`[{"id":"CC-TEST-1"}]`))
		case "/CC-TEST-1-index":
			atomic.AddInt64(&indexHits, 1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("{\"url\":\"https://example.com/cc\"}\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	commonCrawlBase = srv.URL
	client := anpuhttp.NewClientWithLocalNetworkAllowed(true)

	for i := 0; i < 2; i++ {
		out, err := fetchCommonCrawl(context.Background(), client, "example.com", 10)
		if err != nil || len(out) != 1 || out[0] != "https://example.com/cc" {
			t.Fatalf("call %d: out=%v err=%v", i, out, err)
		}
	}
	if got := atomic.LoadInt64(&collinfoHits); got != 2 {
		t.Fatalf("collinfo hits = %d, want 2 (1 transient + 1 success, then cached)", got)
	}
	if got := atomic.LoadInt64(&indexHits); got != 1 {
		t.Fatalf("index hits = %d, want 1 (cached on second call)", got)
	}
}

// CC index Put-after-parse alignment (wayback pattern): the line-
// tolerant parser skips malformed lines, so loop completion is a
// successful parse — only then is the response session-cached.
// Mixed valid/garbage lines yield the valid URLs; an all-garbage
// 200 body yields no URLs and no error, and is likewise cached
// after its (tolerant) parse instead of re-queried every time.
func TestFetchCommonCrawlMalformedLinesParseThenCache(t *testing.T) {
	historyFixture(t)
	var indexHits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/collinfo.json":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`[{"id":"CC-TEST-1"}]`))
		case "/CC-TEST-1-index":
			atomic.AddInt64(&indexHits, 1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("not json at all\n{\"url\":\"https://example.com/cc\"}\n{\"broken\":\n\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	commonCrawlBase = srv.URL
	client := anpuhttp.NewClientWithLocalNetworkAllowed(true)

	for i := 0; i < 2; i++ {
		out, err := fetchCommonCrawl(context.Background(), client, "example.com", 10)
		if err != nil || len(out) != 1 || out[0] != "https://example.com/cc" {
			t.Fatalf("call %d: out=%v err=%v, want the one valid URL", i, out, err)
		}
	}
	if got := atomic.LoadInt64(&indexHits); got != 1 {
		t.Fatalf("index hits = %d, want 1 (cached only after successful parse loop)", got)
	}
}
