package recon

// history.go — passive historical URL seeding (gau/waybackurls-style,
// zero target traffic).
//
// Public web archives remember URLs the live app no longer links to:
// old parameters, retired endpoints, versioned API paths. Recon pulls
// them from the Wayback Machine CDX API and the Common Crawl index and
// returns them as Endpoints so the crawler, Active, AuthZ, and Params
// stages work over a larger surface without sending one extra packet
// to the target.
//
// Fully passive (requests go to archive.org / index.commoncrawl.org
// only), so it runs on every profile including safe. Any archive
// failure degrades to a warning — never a scan failure. IP and
// localhost targets are skipped (archives index hostnames).

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	anpuhttp "github.com/Marwanmorsy999/anpu/internal/http"
	"github.com/Marwanmorsy999/anpu/pkg/models"
)

// Archive endpoints, overridable in tests.
var (
	waybackCDXBase  = "https://web.archive.org/cdx/search/cdx"
	commonCrawlBase = "https://index.commoncrawl.org"
	maxHistoryURLs  = 300
	historyTimeout  = 15 * time.Second

	// historyCache is the session-scoped historical-source cache:
	// Wayback CDX and Common Crawl answers are immutable history, so
	// a successful response is reused across logical fetches within
	// the TTL instead of re-querying the archives. Failures are
	// never cached (see internal/http HistoricalCache).
	historyCache = anpuhttp.NewHistoricalCache(anpuhttp.HistoricalCacheTTL)
)

// fetchHistory returns same-host historical URLs from public archives.
func fetchHistory(ctx context.Context, client *anpuhttp.Client, host string) ([]models.Endpoint, []string) {
	var endpoints []models.Endpoint
	var warnings []string

	if ip := net.ParseIP(host); ip != nil {
		return nil, nil // archives index hostnames, not IPs
	}
	lower := strings.ToLower(strings.TrimSuffix(host, "."))
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return nil, nil
	}

	seen := map[string]bool{}
	add := func(raw, source string) {
		raw = strings.TrimSpace(raw)
		if raw == "" || seen[raw] {
			return
		}
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return
		}
		if !strings.EqualFold(u.Hostname(), host) {
			return
		}
		seen[raw] = true
		endpoints = append(endpoints, models.Endpoint{
			URL:      raw,
			Category: categorizePath(u.Path),
			Sources:  []string{source},
		})
	}

	wb, werr := fetchWayback(ctx, client, host, maxHistoryURLs)
	if werr != nil {
		// Only warn on non-404 issues; 404 just means no archive data for this host
		if !strings.Contains(strings.ToLower(werr.Error()), "status 404") {
			warnings = append(warnings, fmt.Sprintf("wayback history unavailable: %v", werr))
		}
	}
	for _, u := range wb {
		add(u, "wayback")
	}

	remaining := maxHistoryURLs - len(endpoints)
	if remaining > 0 {
		cc, cerr := fetchCommonCrawl(ctx, client, host, remaining)
		if cerr != nil {
			if !strings.Contains(strings.ToLower(cerr.Error()), "status 404") {
				warnings = append(warnings, fmt.Sprintf("commoncrawl history unavailable: %v", cerr))
			}
		}
		for _, u := range cc {
			add(u, "commoncrawl")
		}
	}

	return endpoints, warnings
}

// fetchWayback queries the CDX API for successful captures under host/*.
// One logical fetch: cache-checked first, then bounded retries inside
// the historyTimeout budget (retries never add charges — recon
// history carries no ledger accounting today).
func fetchWayback(ctx context.Context, client *anpuhttp.Client, host string, limit int) ([]string, error) {
	q := fmt.Sprintf("%s?url=%s/*&output=json&filter=statuscode:200&collapse=urlkey&limit=%d",
		waybackCDXBase, url.QueryEscape(host), limit)
	cacheKey := "wayback|" + q
	if resp, hit := historyCache.Get(cacheKey); hit {
		if out, err := parseWaybackCDX(resp.Body); err == nil {
			return out, nil
		}
		// Unparseable cached body (cannot happen for Put-after-parse
		// entries): fall through and re-fetch rather than serve junk.
	}
	cctx, cancel := context.WithTimeout(ctx, historyTimeout)
	defer cancel()
	resp, err := client.GetWithRetries(cctx, q, anpuhttp.RetryOptions{})
	if err != nil {
		return nil, err
	}
	if resp == nil || resp.StatusCode != 200 || len(resp.Body) == 0 {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		return nil, fmt.Errorf("status %d", status)
	}
	out, err := parseWaybackCDX(resp.Body)
	if err != nil {
		return nil, err
	}
	historyCache.Put(cacheKey, resp)
	return out, nil
}

// parseWaybackCDX decodes CDX JSON: first row is the header
// ["urlkey","timestamp",...]; column 2 holds the original URL.
func parseWaybackCDX(body []byte) ([]string, error) {
	var rows [][]string
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, fmt.Errorf("decoding cdx response: %w", err)
	}
	var out []string
	for i, r := range rows {
		if i == 0 {
			continue // header
		}
		if len(r) >= 3 && r[2] != "" {
			out = append(out, r[2])
		}
	}
	return out, nil
}

// fetchCommonCrawl resolves the latest index, then lists captures.
// Each sub-request (collinfo, index query) is one logical fetch with
// its own historyTimeout budget and bounded retries; successful
// responses are session-cached. (Previously both sub-requests shared
// a single historyTimeout context.)
func fetchCommonCrawl(ctx context.Context, client *anpuhttp.Client, host string, limit int) ([]string, error) {
	collinfoURL := commonCrawlBase + "/collinfo.json"
	collinfoKey := "commoncrawl-collinfo|" + collinfoURL
	var infos []struct {
		ID string `json:"id"`
	}
	if resp, hit := historyCache.Get(collinfoKey); hit {
		_ = json.Unmarshal(resp.Body, &infos)
	}
	if len(infos) == 0 {
		cctx, cancel := context.WithTimeout(ctx, historyTimeout)
		idxResp, err := client.GetWithRetries(cctx, collinfoURL, anpuhttp.RetryOptions{})
		cancel()
		if err != nil {
			return nil, err
		}
		if idxResp == nil || idxResp.StatusCode != 200 {
			status := 0
			if idxResp != nil {
				status = idxResp.StatusCode
			}
			return nil, fmt.Errorf("collinfo status %d", status)
		}
		if err := json.Unmarshal(idxResp.Body, &infos); err != nil || len(infos) == 0 {
			return nil, fmt.Errorf("decoding collinfo response")
		}
		historyCache.Put(collinfoKey, idxResp)
	}
	indexID := infos[0].ID

	q := fmt.Sprintf("%s/%s-index?url=%s&output=json&matchType=domain&filter=status:200&collapse=urlkey&limit=%d",
		commonCrawlBase, indexID, url.QueryEscape(host), limit)
	cacheKey := "commoncrawl-index|" + q
	resp, cached := historyCache.Get(cacheKey)
	fresh := false
	if !cached {
		cctx, cancel := context.WithTimeout(ctx, historyTimeout)
		var err error
		resp, err = client.GetWithRetries(cctx, q, anpuhttp.RetryOptions{})
		cancel()
		if err != nil {
			return nil, err
		}
		if resp == nil || resp.StatusCode != 200 || len(resp.Body) == 0 {
			status := 0
			if resp != nil {
				status = resp.StatusCode
			}
			return nil, fmt.Errorf("index status %d", status)
		}
		fresh = true
	}
	// Line-tolerant parse: malformed lines are skipped, so a
	// completed loop is a successful parse by definition.
	var out []string
	for _, line := range strings.Split(string(resp.Body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rec struct {
			URL string `json:"url"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}
		if rec.URL != "" {
			out = append(out, rec.URL)
		}
	}
	// Put only after the parse loop completes (wayback pattern):
	// a response is session-cached only once it has been shown to
	// parse, never before.
	if fresh {
		historyCache.Put(cacheKey, resp)
	}
	return out, nil
}
