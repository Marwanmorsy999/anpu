// Package http — historical.go: opt-in bounded retries and a
// session-scoped response cache for HISTORICAL external sources only
// (Wayback CDX, Common Crawl index, crt.sh certificate transparency).
//
// These helpers are deliberately NOT wired into Client.Get: target
// probes (including the loopback benchmark fixture) keep their exact
// existing request counts and determinism. Callers adopt this path
// explicitly per logical fetch, charge that logical fetch exactly
// once (retries consume wall time, never extra ledger charges — the
// same charge-once-per-logical-fetch contract as evidence.Fetcher),
// and cache only successful responses.
//
// Retry policy: at most MaxAttempts total attempts, exponential
// backoff with jitter, Retry-After honored when it fits under the
// MaxBackoff cap — a Retry-After beyond the cap gives up immediately
// and returns that response instead of retrying early (before the
// server asked us to come back). Sleeping is bounded by the caller's
// context so existing stage/source deadlines cap the whole retry
// sequence. Retryable failures are transport errors (reset/timeout
// while ctx is alive), HTTP 429 and HTTP 5xx. All other statuses
// return immediately.
package http

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// RetryOptions bounds one GetWithRetries logical fetch. Zero values
// select conservative defaults.
type RetryOptions struct {
	// MaxAttempts is the total attempt count including the first
	// (default 3).
	MaxAttempts int
	// BaseBackoff is the first retry wait before jitter (default 200ms).
	BaseBackoff time.Duration
	// MaxBackoff caps every wait; a server-supplied Retry-After
	// beyond it ends the sequence immediately (response returned,
	// no early retry) (default 5s).
	MaxBackoff time.Duration
}

const (
	defaultMaxAttempts = 3
	defaultBaseBackoff = 200 * time.Millisecond
	defaultMaxBackoff  = 5 * time.Second
)

func (o RetryOptions) normalized() RetryOptions {
	if o.MaxAttempts <= 0 {
		o.MaxAttempts = defaultMaxAttempts
	}
	if o.BaseBackoff <= 0 {
		o.BaseBackoff = defaultBaseBackoff
	}
	if o.MaxBackoff <= 0 {
		o.MaxBackoff = defaultMaxBackoff
	}
	if o.MaxBackoff < o.BaseBackoff {
		o.MaxBackoff = o.BaseBackoff
	}
	return o
}

// GetWithRetries issues GET rawURL through the shared guarded client,
// retrying transient failures per opts. It returns the first
// non-retryable response; when attempts are exhausted on a retryable
// status it returns that last response (so callers keep their
// existing status-based warn-and-skip contracts, e.g. 429), and when
// exhausted on transport errors it returns the last error.
func (c *Client) GetWithRetries(ctx context.Context, rawURL string, opts RetryOptions) (*Response, error) {
	opts = opts.normalized()
	for attempt := 1; ; attempt++ {
		resp, err := c.Get(ctx, rawURL)
		if err == nil && (resp == nil || !retryableStatus(resp.StatusCode)) {
			return resp, nil
		}
		if attempt >= opts.MaxAttempts || ctx.Err() != nil {
			return resp, err
		}
		// Retry-After beyond the cap: give up now and return the
		// response (e.g. the 429) rather than retrying earlier than
		// the server instructed. Callers keep their warn-and-skip
		// handling of that status.
		if resp != nil && retryAfterExceedsCap(resp, opts.MaxBackoff) {
			return resp, nil
		}
		wait := retryWait(opts, attempt, resp)
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

func retryableStatus(code int) bool {
	return code == http.StatusTooManyRequests || (code >= 500 && code <= 599)
}

// retryAfterExceedsCap reports whether resp carries a Retry-After
// (delay-seconds or HTTP-date) strictly greater than cap. Such a
// response is returned immediately by GetWithRetries — retrying at
// the cap would mean coming back before the server asked.
func retryAfterExceedsCap(resp *Response, cap time.Duration) bool {
	if resp == nil || resp.Header == nil {
		return false
	}
	return parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()) > cap
}

// retryWait computes the wait before retry number attempt (1-based
// failure count): exponential backoff with equal jitter, raised to a
// capped Retry-After when the server sent one. (A Retry-After above
// the cap never reaches here — see retryAfterExceedsCap.)
func retryWait(opts RetryOptions, attempt int, resp *Response) time.Duration {
	backoff := opts.BaseBackoff
	for i := 1; i < attempt; i++ {
		backoff *= 2
		if backoff >= opts.MaxBackoff {
			backoff = opts.MaxBackoff
			break
		}
	}
	if backoff > opts.MaxBackoff {
		backoff = opts.MaxBackoff
	}
	wait := backoff/2 + jitterBelow(backoff/2)
	if resp != nil && resp.Header != nil {
		if ra := parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()); ra > wait {
			wait = ra
			if wait > opts.MaxBackoff {
				wait = opts.MaxBackoff
			}
		}
	}
	return wait
}

func jitterBelow(max time.Duration) time.Duration {
	if max <= 0 {
		return 0
	}
	uaMu.Lock()
	defer uaMu.Unlock()
	return time.Duration(uaRng.Int63n(int64(max)))
}

// parseRetryAfter reads a Retry-After header value in either the
// delay-seconds or HTTP-date form. Invalid or past values yield 0.
// The result is capped by the caller (see retryWait).
func parseRetryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil {
		if secs <= 0 {
			return 0
		}
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := t.Sub(now); d > 0 {
			return d
		}
	}
	return 0
}

// HistoricalCache is a concurrency-safe, TTL-bounded in-memory cache
// of successful (HTTP 200) responses for historical sources. It is
// session/process scoped: entries live only in memory and expire
// after the configured TTL. Errors are never stored (Put refuses
// non-200 responses), so a failed logical fetch always re-fetches on
// the next call. A successful-but-empty 200 body IS cached — it is a
// definitive historical answer within the TTL — but callers that
// treat empty bodies as failures simply never Put them.
type HistoricalCache struct {
	mu      sync.Mutex
	ttl     time.Duration
	entries map[string]historicalEntry
	now     func() time.Time
}

type historicalEntry struct {
	resp    *Response
	expires time.Time
}

// HistoricalCacheTTL is the default session TTL for historical
// sources (archive/ledger data changes on hours scale, not seconds).
const HistoricalCacheTTL = 6 * time.Hour

// NewHistoricalCache builds a cache with the given TTL (<=0 disables
// storage entirely).
func NewHistoricalCache(ttl time.Duration) *HistoricalCache {
	return &HistoricalCache{
		ttl:     ttl,
		entries: map[string]historicalEntry{},
		now:     time.Now,
	}
}

// Get returns a clone of the cached response for key, or false on a
// miss/expiry. Cloning keeps callers from mutating cached bodies.
func (c *HistoricalCache) Get(key string) (*Response, bool) {
	if c == nil || c.ttl <= 0 {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok {
		return nil, false
	}
	if !c.now().Before(e.expires) {
		delete(c.entries, key)
		return nil, false
	}
	return cloneResponse(e.resp), true
}

// Put stores a clone of resp under key. Non-200 responses and nil
// responses are refused (success-only caching).
func (c *HistoricalCache) Put(key string, resp *Response) {
	if c == nil || c.ttl <= 0 || resp == nil || resp.StatusCode != http.StatusOK {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = map[string]historicalEntry{}
	}
	c.entries[key] = historicalEntry{resp: cloneResponse(resp), expires: c.now().Add(c.ttl)}
}

// Clear drops every entry (tests; normal expiry is per-entry).
func (c *HistoricalCache) Clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = map[string]historicalEntry{}
}

func cloneResponse(r *Response) *Response {
	if r == nil {
		return nil
	}
	out := *r
	if r.Body != nil {
		out.Body = append([]byte(nil), r.Body...)
	}
	if r.Header != nil {
		out.Header = r.Header.Clone()
	}
	return &out
}
