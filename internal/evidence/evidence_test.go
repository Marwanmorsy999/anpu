package evidence

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	anpuhttp "github.com/Marwanmorsy999/anpu/internal/http"
	"github.com/Marwanmorsy999/anpu/internal/scanner"
)

func TestCorroborated(t *testing.T) {
	cases := []struct {
		name string
		legs Legs
		want bool
	}{
		{"all legs hold", Legs{BaselineOK: true, DistinctSignals: 2, ControlAttempted: true, ControlClean: true}, true},
		{"three signals hold", Legs{BaselineOK: true, DistinctSignals: 3, ControlAttempted: true, ControlClean: true}, true},
		{"baseline not ok", Legs{BaselineOK: false, DistinctSignals: 2, ControlAttempted: true, ControlClean: true}, false},
		{"zero signals", Legs{BaselineOK: true, DistinctSignals: 0, ControlAttempted: true, ControlClean: true}, false},
		{"one signal", Legs{BaselineOK: true, DistinctSignals: 1, ControlAttempted: true, ControlClean: true}, false},
		{"control not attempted", Legs{BaselineOK: true, DistinctSignals: 2, ControlAttempted: false, ControlClean: true}, false},
		{"control not clean", Legs{BaselineOK: true, DistinctSignals: 2, ControlAttempted: true, ControlClean: false}, false},
		{"nothing holds", Legs{}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Corroborated(tc.legs); got != tc.want {
				t.Fatalf("Corroborated(%+v) = %v, want %v", tc.legs, got, tc.want)
			}
		})
	}
}

func TestCountDistinct(t *testing.T) {
	cases := []struct {
		name string
		keys []string
		want int
	}{
		{"nil", nil, 0},
		{"empty", []string{}, 0},
		{"single", []string{"primary"}, 1},
		{"probe roles", []string{"primary", "second", "variant", "double-encoded"}, 4},
		{"duplicate families", []string{"absolute", "absolute", "backslash", "backslash", "encoding"}, 3},
		{"all duplicates", []string{"x", "x", "x"}, 1},
		{"exact match only", []string{"Absolute", "absolute"}, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := CountDistinct(tc.keys); got != tc.want {
				t.Fatalf("CountDistinct(%v) = %d, want %d", tc.keys, got, tc.want)
			}
		})
	}
}

func TestFirstHits(t *testing.T) {
	h := NewFirstHits[string]()
	if h.Len() != 0 || len(h.Keys()) != 0 || len(h.Values()) != 0 {
		t.Fatalf("empty collector: len=%d keys=%v values=%v", h.Len(), h.Keys(), h.Values())
	}
	if !h.Add("absolute", "first-absolute") {
		t.Fatal("first add for a key must be retained")
	}
	if !h.Add("backslash", "backslash-hit") {
		t.Fatal("first add for a new key must be retained")
	}
	if h.Add("absolute", "second-absolute") {
		t.Fatal("duplicate key must not be retained")
	}
	if got := h.Len(); got != 2 {
		t.Fatalf("Len = %d, want 2", got)
	}
	if got := strings.Join(h.Keys(), ","); got != "absolute,backslash" {
		t.Fatalf("Keys = %q, want first-seen order", got)
	}
	if got := strings.Join(h.Values(), ","); got != "first-absolute,backslash-hit" {
		t.Fatalf("Values = %q, want first value per key in order", got)
	}
	// Returned slices are copies: mutating them must not corrupt state.
	keys := h.Keys()
	keys[0] = "mutated"
	if h.Keys()[0] != "absolute" {
		t.Fatal("Keys must return a copy")
	}
}

var (
	tokenRe    = regexp.MustCompile(`^anpuBase\d+$`)
	sentinelRe = regexp.MustCompile(`^anpu-\d+\.external\.invalid$`)
)

func TestTokenAndSentinelHost(t *testing.T) {
	tok := Token("anpuBase")
	if !tokenRe.MatchString(tok) {
		t.Fatalf("Token shape = %q, want prefix + UnixNano digits", tok)
	}
	if _, err := strconv.ParseInt(strings.TrimPrefix(tok, "anpuBase"), 10, 64); err != nil {
		t.Fatalf("Token suffix must be a UnixNano integer: %v", err)
	}
	if got := SentinelHost(); !sentinelRe.MatchString(got) {
		t.Fatalf("SentinelHost shape = %q, want anpu-<nonce>.external.invalid", got)
	}
}

func TestSetParam(t *testing.T) {
	if got := SetParam("https://example.com/search?q=old&page=2", "q", "new val"); got != "https://example.com/search?page=2&q=new+val" {
		t.Fatalf("SetParam replace+encode = %q", got)
	}
	if got := SetParam("https://example.com/search", "next", "/home"); got != "https://example.com/search?next=%2Fhome" {
		t.Fatalf("SetParam add = %q", got)
	}
	const bad = "https://example.com/%zz"
	if got := SetParam(bad, "q", "x"); got != bad {
		t.Fatalf("SetParam on unparseable URL must return it unchanged, got %q", got)
	}
}

func TestSetParams(t *testing.T) {
	q := url.Values{"a": {"1"}, "b": {"2"}}
	if got := SetParams("https://example.com/p?old=1", q); got != "https://example.com/p?a=1&b=2" {
		t.Fatalf("SetParams must replace the whole query, got %q", got)
	}
	const bad = "https://example.com/%zz"
	if got := SetParams(bad, q); got != bad {
		t.Fatalf("SetParams on unparseable URL must return it unchanged, got %q", got)
	}
}

// TestFetcherBudgetParity mirrors the dalfox/redirectpack parity
// pattern (httptest hits == Ledger.Count): the Fetcher charges each
// issued request exactly once under the stage label before issuing
// it, and a denied charge issues nothing.
func TestFetcherBudgetParity(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		if r.URL.Path == "/redir" {
			w.Header().Set("Location", "https://example.invalid/elsewhere")
			w.WriteHeader(302)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	ledger := anpuhttp.NewLedger(100000)
	ledger.SetCap("Evidence", 2)
	sc := &scanner.ScanContext{
		Target:     &scanner.ValidatedTarget{Raw: srv.URL, Host: "127.0.0.1"},
		Ledger:     ledger,
		StageLabel: "Evidence",
	}
	f := NewFetcher(context.Background(), sc, anpuhttp.NewClientWithLocalNetworkAllowed(true), 0)

	resp, charged := f.Get(srv.URL + "/")
	if !charged || resp == nil || resp.StatusCode != 200 {
		t.Fatalf("first Get: resp=%+v charged=%v", resp, charged)
	}
	resp, charged = f.GetNoRedirect(srv.URL + "/redir")
	if !charged || resp == nil || resp.StatusCode != 302 || resp.Header.Get("Location") == "" {
		t.Fatalf("GetNoRedirect must surface the 3xx+Location unfollowed: resp=%+v charged=%v", resp, charged)
	}
	// Cap reached: the next charge is denied, nothing is issued.
	resp, charged = f.Get(srv.URL + "/")
	if charged || resp != nil || !f.Exhausted {
		t.Fatalf("exhausted Get: resp=%+v charged=%v exhausted=%v", resp, charged, f.Exhausted)
	}
	// Sticky exhaustion: further calls neither charge nor issue.
	resp, charged = f.Get(srv.URL + "/")
	if charged || resp != nil {
		t.Fatalf("post-exhaustion Get must stay uncharged: resp=%+v charged=%v", resp, charged)
	}
	if got := ledger.Count("Evidence"); int64(got) != hits {
		t.Fatalf("budget parity: hits=%d ledger=%d", hits, got)
	}
	if hits != 2 {
		t.Fatalf("cap 2 must stop at exactly 2 issued requests, got %d", hits)
	}
}

// TestFetcherTransportFailureCharged: a request that is issued but
// fails at transport level is still charged exactly once (parity is
// about charges vs issued attempts, and existing callers treat the
// resulting nil response as a missed leg, never a budget denial).
func TestFetcherTransportFailureCharged(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := srv.URL + "/gone"
	srv.Close()

	ledger := anpuhttp.NewLedger(100000)
	ledger.SetCap("Evidence", 10)
	sc := &scanner.ScanContext{
		Target:     &scanner.ValidatedTarget{Raw: deadURL, Host: "127.0.0.1"},
		Ledger:     ledger,
		StageLabel: "Evidence",
	}
	f := NewFetcher(context.Background(), sc, anpuhttp.NewClientWithLocalNetworkAllowed(true), 0)
	resp, charged := f.Get(deadURL)
	if resp != nil || !charged || f.Exhausted {
		t.Fatalf("transport failure: resp=%+v charged=%v exhausted=%v, want nil/true/false", resp, charged, f.Exhausted)
	}
	if got := ledger.Count("Evidence"); got != 1 {
		t.Fatalf("issued-but-failed request must be charged once, ledger=%d", got)
	}
}

// TestFetcherDeadlineCancelsInFlight: when the pipeline's hard
// per-stage budget deadline cancels the stage ctx mid-request, the
// in-flight Fetcher request aborts promptly (nil response), and
// the pre-issued charge stands — exactly the existing
// transport-failure semantics (charged=true, not Exhausted), so
// hits==ledger parity is preserved and corroboration legs simply
// stay incomplete (candidate/no-finding per each adopter's
// contract, never a fabricated confirmation).
func TestFetcherDeadlineCancelsInFlight(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer srv.Close()
	defer close(release)

	ledger := anpuhttp.NewLedger(100000)
	ledger.SetCap("Evidence", 10)
	sc := &scanner.ScanContext{
		Target:     &scanner.ValidatedTarget{Raw: srv.URL, Host: "127.0.0.1"},
		Ledger:     ledger,
		StageLabel: "Evidence",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	f := NewFetcher(ctx, sc, anpuhttp.NewClientWithLocalNetworkAllowed(true), 0)

	start := time.Now()
	resp, charged := f.Get(srv.URL + "/hang")
	elapsed := time.Since(start)
	if resp != nil || !charged || f.Exhausted {
		t.Fatalf("deadline-cancelled Get: resp=%+v charged=%v exhausted=%v, want nil/true/false", resp, charged, f.Exhausted)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("in-flight request took %s past a 200ms deadline, want prompt cancellation", elapsed)
	}
	if got := ledger.Count("Evidence"); got != 1 {
		t.Fatalf("cancelled-after-charge request must stay charged once, ledger=%d", got)
	}
}
