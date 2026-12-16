package http

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func localClient() *Client { return NewClientWithLocalNetworkAllowed(true) }

// Transient 500 then 200: success with exactly 2 physical requests
// for one logical fetch.
func TestGetWithRetriesTransient500Then200(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt64(&hits, 1) == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	resp, err := localClient().GetWithRetries(context.Background(), srv.URL, RetryOptions{})
	if err != nil {
		t.Fatalf("GetWithRetries: %v", err)
	}
	if resp == nil || resp.StatusCode != 200 || string(resp.Body) != "ok" {
		t.Fatalf("resp = %+v", resp)
	}
	if got := atomic.LoadInt64(&hits); got != 2 {
		t.Fatalf("hits = %d, want 2", got)
	}
}

// Non-retryable statuses (404) are not retried: same request count
// as plain Get.
func TestGetWithRetriesDoesNotRetry404(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	resp, err := localClient().GetWithRetries(context.Background(), srv.URL, RetryOptions{})
	if err != nil || resp == nil || resp.StatusCode != 404 {
		t.Fatalf("resp=%+v err=%v", resp, err)
	}
	if got := atomic.LoadInt64(&hits); got != 1 {
		t.Fatalf("hits = %d, want 1", got)
	}
}

// Persistent 503: bounded attempts (3), last response returned with
// its status so existing warn-and-skip contracts still apply.
func TestGetWithRetriesPersistent503Bounded(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	start := time.Now()
	resp, err := localClient().GetWithRetries(context.Background(), srv.URL, RetryOptions{})
	if err != nil {
		t.Fatalf("expected last response, got err %v", err)
	}
	if resp == nil || resp.StatusCode != 503 {
		t.Fatalf("resp = %+v, want 503", resp)
	}
	if got := atomic.LoadInt64(&hits); got != 3 {
		t.Fatalf("hits = %d, want bounded 3", got)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("persistent failure took %s, want fast bounded return", time.Since(start))
	}
}

// 429 with Retry-After: the retry waits at least the advertised
// delay (server-side timestamps), and the wait is capped.
func TestGetWithRetriesHonorsRetryAfter(t *testing.T) {
	var hits int64
	var secondAt time.Time
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch atomic.AddInt64(&hits, 1) {
		case 1:
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			secondAt = time.Now()
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	start := time.Now()
	_, err := localClient().GetWithRetries(context.Background(), srv.URL, RetryOptions{})
	if err != nil {
		t.Fatalf("GetWithRetries: %v", err)
	}
	if got := atomic.LoadInt64(&hits); got != 2 {
		t.Fatalf("hits = %d, want 2", got)
	}
	if secondAt.Sub(start) < 950*time.Millisecond {
		t.Fatalf("retry fired after %s, want >= ~1s (Retry-After)", secondAt.Sub(start))
	}
}

// 429 with a Retry-After beyond the MaxBackoff cap (default 5s):
// give up after ONE attempt and return the 429 immediately — never
// retry earlier than the server instructed.
func TestGetWithRetriesGivesUpWhenRetryAfterExceedsCap(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	start := time.Now()
	resp, err := localClient().GetWithRetries(context.Background(), srv.URL, RetryOptions{})
	if err != nil {
		t.Fatalf("GetWithRetries: %v", err)
	}
	if resp == nil || resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("resp = %+v, want the 429 response returned", resp)
	}
	if got := atomic.LoadInt64(&hits); got != 1 {
		t.Fatalf("hits = %d, want 1 (no early retry past a >cap Retry-After)", got)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("give-up took %s, want immediate return", d)
	}
}

// The cap comparison itself: absent/invalid/under-cap headers do not
// trigger the give-up; over-cap seconds and HTTP-dates do.
func TestRetryAfterExceedsCap(t *testing.T) {
	mk := func(v string) *Response {
		h := http.Header{}
		if v != "" {
			h.Set("Retry-After", v)
		}
		return &Response{Header: h}
	}
	capDur := 5 * time.Second
	for _, tc := range []struct {
		v    string
		want bool
	}{
		{"", false},
		{"soon", false},
		{"1", false},
		{"5", false}, // exactly at cap: honored wait, not give-up
		{"6", true},
		{"60", true},
	} {
		if got := retryAfterExceedsCap(mk(tc.v), capDur); got != tc.want {
			t.Errorf("Retry-After %q exceedsCap = %v, want %v", tc.v, got, tc.want)
		}
	}
	future := time.Now().Add(time.Hour).Format(http.TimeFormat)
	if !retryAfterExceedsCap(mk(future), capDur) {
		t.Errorf("HTTP-date Retry-After %q must exceed the cap", future)
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if d := parseRetryAfter("3", now); d != 3*time.Second {
		t.Fatalf("seconds form: %s", d)
	}
	if d := parseRetryAfter(now.Add(10*time.Second).Format(http.TimeFormat), now); d != 10*time.Second {
		t.Fatalf("date form: %s", d)
	}
	for _, bad := range []string{"", "-2", "soon", now.Add(-time.Second).Format(http.TimeFormat)} {
		if d := parseRetryAfter(bad, now); d != 0 {
			t.Fatalf("parseRetryAfter(%q) = %s, want 0", bad, d)
		}
	}
}

// A hanging server with a short caller deadline: the logical fetch
// returns at the deadline instead of hanging (retries do not extend
// past ctx).
func TestGetWithRetriesRespectsContextDeadline(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer srv.Close()
	defer close(release)

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := localClient().GetWithRetries(ctx, srv.URL, RetryOptions{})
	if err == nil {
		t.Fatal("expected deadline error")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("hanging fetch took %s, want bounded by ctx", time.Since(start))
	}
}

func TestHistoricalCacheSuccessOnlyAndExpiry(t *testing.T) {
	cache := NewHistoricalCache(50 * time.Millisecond)
	ok := &Response{StatusCode: 200, Body: []byte("data")}
	cache.Put("k", ok)
	// Mutating the caller's copy must not poison the cache.
	ok.Body[0] = 'X'
	got, hit := cache.Get("k")
	if !hit || string(got.Body) != "data" {
		t.Fatalf("cache hit = %v %q, want data", hit, got.Body)
	}
	// Errors are never cached.
	cache.Put("err", &Response{StatusCode: 500, Body: []byte("x")})
	if _, hit := cache.Get("err"); hit {
		t.Fatal("500 response must not be cached")
	}
	// Mutating a returned clone must not poison later hits.
	got.Body[0] = 'Y'
	again, _ := cache.Get("k")
	if string(again.Body) != "data" {
		t.Fatalf("clone leak: %q", again.Body)
	}
	time.Sleep(80 * time.Millisecond)
	if _, hit := cache.Get("k"); hit {
		t.Fatal("expired entry must miss")
	}
	// Concurrency smoke: parallel Put/Get must not race or panic
	// (run with -race for the full check).
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			key := fmt.Sprintf("k%d", i%8)
			cache.Put(key, &Response{StatusCode: 200, Body: []byte("v")})
			_, _ = cache.Get(key)
		}
	}()
	<-done
}
