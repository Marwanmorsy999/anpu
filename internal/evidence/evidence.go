// Package evidence holds the shared corroboration primitives used by
// the sentinel/differential scanner engines (currently the embedded
// dalfox fallback in internal/integrations and internal/redirectpack):
// a guarded, ledger-charged fetch path, unique nonce/sentinel
// generation, distinct-family counting, and the pure confirmation
// predicate (eligible baseline + at least two distinct signals + a
// clean, actually-attempted control).
//
// Domain classification stays with the callers: which contexts or
// Location classes count as an eligible baseline, and what makes a
// control clean, are engine-specific (XSS reflection contexts,
// redirect Location classes) and are supplied by each adopter as
// booleans. This package issues requests only through the shared
// guarded client (internal/http) and charges each issued request
// exactly once to the stage ledger via scanner.ChargeBudget before
// it is issued, preserving the httptest-hits == Ledger.Count
// invariant every adopter already relies on.
package evidence

import (
	"context"
	"net/url"
	"strconv"
	"time"

	anpuhttp "github.com/Marwanmorsy999/anpu/internal/http"
	"github.com/Marwanmorsy999/anpu/internal/scanner"
)

// Legs is one parameter's corroboration outcome, already reduced to
// booleans by the caller's domain classification.
type Legs struct {
	// BaselineOK reports that the baseline request was actually
	// received and landed in a confirmation-eligible state (e.g. a
	// reflected marker in a confirmable context, or an internal
	// Location class).
	BaselineOK bool
	// DistinctSignals is the number of distinct payload families
	// (or probe roles) observed hitting the sentinel/expected
	// outcome for this parameter.
	DistinctSignals int
	// ControlAttempted reports that a control request was actually
	// issued and a response received.
	ControlAttempted bool
	// ControlClean reports that the control response did not hit
	// the sentinel/expected outcome.
	ControlClean bool
}

// Corroborated is the shared confirmation predicate: an eligible
// baseline, at least two distinct signals, and a clean control that
// was actually attempted. Anything weaker is a candidate at most.
func Corroborated(l Legs) bool {
	return l.BaselineOK && l.DistinctSignals >= 2 && l.ControlAttempted && l.ControlClean
}

// CountDistinct returns the number of distinct keys (exact string
// equality; callers normalize case before counting when their domain
// requires it).
func CountDistinct(keys []string) int {
	seen := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		seen[k] = struct{}{}
	}
	return len(seen)
}

// FirstHits collects the first value recorded per key, in first-seen
// key order — the distinct-family hit shape shared by sentinel
// engines (e.g. the first hit per redirect variant family).
type FirstHits[T any] struct {
	order  []string
	values map[string]T
}

// NewFirstHits builds an empty FirstHits.
func NewFirstHits[T any]() *FirstHits[T] {
	return &FirstHits[T]{values: map[string]T{}}
}

// Add records v under key when key is seen for the first time and
// reports whether it did; later values for the same key are dropped.
func (h *FirstHits[T]) Add(key string, v T) bool {
	if h == nil {
		return false
	}
	if h.values == nil {
		h.values = map[string]T{}
	}
	if _, seen := h.values[key]; seen {
		return false
	}
	h.values[key] = v
	h.order = append(h.order, key)
	return true
}

// Len returns the number of distinct keys recorded.
func (h *FirstHits[T]) Len() int {
	if h == nil {
		return 0
	}
	return len(h.order)
}

// Keys returns the distinct keys in first-seen order.
func (h *FirstHits[T]) Keys() []string {
	if h == nil {
		return nil
	}
	return append([]string(nil), h.order...)
}

// Values returns the retained (first) values in first-seen key order.
func (h *FirstHits[T]) Values() []T {
	if h == nil {
		return nil
	}
	out := make([]T, 0, len(h.order))
	for _, k := range h.order {
		out = append(out, h.values[k])
	}
	return out
}

// Token returns prefix followed by a fresh UnixNano decimal nonce —
// the unique-marker shape the sentinel engines embed in probe values
// (e.g. dalfox baseline/probe tokens).
func Token(prefix string) string {
	return prefix + strconv.FormatInt(time.Now().UnixNano(), 10)
}

// SentinelHost returns a fresh per-run scanner-controlled sentinel
// hostname ("anpu-<nonce>.external.invalid"). It is never issued as
// a request target itself: probes are no-follow and only the
// response bearing the sentinel is inspected, so the host is never
// resolved.
func SentinelHost() string {
	return Token("anpu-") + ".external.invalid"
}

// SetParam returns rawURL with one query parameter set to value
// (transport URL-encoding applied by url.Values.Encode). An
// unparseable rawURL is returned unchanged.
func SetParam(rawURL, param, value string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	q := u.Query()
	q.Set(param, value)
	u.RawQuery = q.Encode()
	return u.String()
}

// SetParams returns rawURL with its entire query replaced by q. An
// unparseable rawURL is returned unchanged.
func SetParams(rawURL string, q url.Values) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// Fetcher issues corroboration requests through the shared guarded
// client, charging each request to the stage ledger exactly once
// (under ScanContext.StageLabel, via scanner.ChargeBudget) before it
// is issued. A denied charge issues nothing and sticks Exhausted;
// a transport failure returns a nil response with charged=true (the
// request was issued and paid for). Callers keep their existing
// warn-and-skip handling of the nil response and Exhausted state.
// A Fetcher is sequential-use, like the per-parameter matrices that
// drive it; concurrent callers need their own synchronization.
type Fetcher struct {
	ctx       context.Context
	sc        *scanner.ScanContext
	client    *anpuhttp.Client
	timeout   time.Duration
	Exhausted bool
}

// NewFetcher builds a Fetcher over the pipeline's guarded client.
// timeout bounds each request (0 = no extra deadline beyond ctx).
func NewFetcher(ctx context.Context, sc *scanner.ScanContext, client *anpuhttp.Client, timeout time.Duration) *Fetcher {
	return &Fetcher{ctx: ctx, sc: sc, client: client, timeout: timeout}
}

func (f *Fetcher) fetch(rawURL string, noRedirect bool) (*anpuhttp.Response, bool) {
	if f == nil || f.Exhausted {
		return nil, false
	}
	if err := scanner.ChargeBudget(f.sc); err != nil {
		f.Exhausted = true
		return nil, false
	}
	ctx := f.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	if f.timeout > 0 {
		cctx, cancel := context.WithTimeout(ctx, f.timeout)
		defer cancel()
		ctx = cctx
	}
	var resp *anpuhttp.Response
	var err error
	if noRedirect {
		resp, err = f.client.GetNoRedirect(ctx, rawURL)
	} else {
		resp, err = f.client.Get(ctx, rawURL)
	}
	if err != nil || resp == nil {
		return nil, true
	}
	return resp, true
}

// Get issues one redirect-following GET. The returned bool reports
// whether the request was charged (false only when the budget denied
// it, in which case Exhausted is set and nothing was issued).
func (f *Fetcher) Get(rawURL string) (*anpuhttp.Response, bool) {
	return f.fetch(rawURL, false)
}

// GetNoRedirect issues one GET without following redirects, so a
// 3xx Location can be inspected exactly and its destination never
// visited. Charging semantics match Get.
func (f *Fetcher) GetNoRedirect(rawURL string) (*anpuhttp.Response, bool) {
	return f.fetch(rawURL, true)
}
