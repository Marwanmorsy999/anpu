package redirectpack

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	anpuhttp "github.com/Marwanmorsy999/anpu/internal/http"
	"github.com/Marwanmorsy999/anpu/internal/scanner"
	"github.com/Marwanmorsy999/anpu/pkg/models"
)

func redirectTestContext(srvURL string, ledger *anpuhttp.Ledger, cap int) *scanner.ScanContext {
	ledger.SetCap("RedirectPack", cap)
	return &scanner.ScanContext{
		Target:     &scanner.ValidatedTarget{Raw: srvURL, Host: "127.0.0.1"},
		Ledger:     ledger,
		StageLabel: "RedirectPack",
		Endpoints:  []models.Endpoint{{URL: srvURL + "?next=anputest", Category: models.EndpointAPI}},
		Config:     models.ScanConfig{Target: srvURL, Profile: models.ProfileAdvanced},
	}
}

func runRedirectpack(t *testing.T, srv *httptest.Server, cap int) (scanner.StageResult, int64, *anpuhttp.Ledger) {
	t.Helper()
	ledger := anpuhttp.NewLedger(100000)
	sc := redirectTestContext(srv.URL, ledger, cap)
	res, err := New(anpuhttp.NewClientWithLocalNetworkAllowed(true)).Run(context.Background(), sc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return res, int64(ledger.Count("RedirectPack")), ledger
}

func redirectTo(w http.ResponseWriter, loc string) {
	w.Header().Set("Location", loc)
	w.WriteHeader(http.StatusFound)
}

// TestRedirectpackConfirmedRawReflector: a raw-reflecting redirector
// (value placed verbatim into Location) corroborates — baseline
// relative, backslash/absolute forms classify to the sentinel.
func TestRedirectpackConfirmedRawReflector(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		v := r.URL.Query().Get("next")
		if v == "" {
			w.WriteHeader(400)
			return
		}
		redirectTo(w, v)
	}))
	defer srv.Close()

	res, charged, _ := runRedirectpack(t, srv, 1000)
	if charged != hits {
		t.Fatalf("parity: hits=%d ledger=%d", hits, charged)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("findings = %d, want 1 confirmed: %+v", len(res.Findings), res.Findings)
	}
	f := res.Findings[0]
	if !strings.Contains(f.Title, "Open redirect confirmed in parameter") {
		t.Fatalf("title must be confirmed form, got %q", f.Title)
	}
	if f.Severity != models.SeverityHigh || f.Confidence != models.ConfidenceHigh {
		t.Fatalf("confirmed tier must be High/High, got %s/%s", f.Severity, f.Confidence)
	}
	if f.ID != "redirectpack-open-confirmed" {
		t.Fatalf("confirmed ID = %q", f.ID)
	}
	for _, want := range []string{"baseline", "control", "distinct variant families", "absolute", "backslash"} {
		if !strings.Contains(f.Evidence.Observed, want) {
			t.Fatalf("evidence must name %q: %q", want, f.Evidence.Observed)
		}
	}
	// 1 baseline + 1 control + 12 variants; danger probes skipped
	// once corroborated.
	if hits != 14 {
		t.Fatalf("hits = %d, want 14", hits)
	}
}

// TestRedirectpackConfirmedDoubleDecode exercises the encoding
// family: the sink decodes the framework-decoded value once more
// (double decode total), so the double-encoded scheme-relative
// probe lands on the sentinel while the (triple-layer) control
// stays an encoded relative path.
func TestRedirectpackConfirmedDoubleDecode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("next") // transport decode #1
		decoded, err := url.PathUnescape(v)
		if err != nil {
			decoded = v
		}
		if strings.HasPrefix(decoded, "http://") || strings.HasPrefix(decoded, "https://") || strings.HasPrefix(decoded, "//") {
			redirectTo(w, decoded)
			return
		}
		w.WriteHeader(400)
	}))
	defer srv.Close()

	res, _, _ := runRedirectpack(t, srv, 1000)
	if len(res.Findings) != 1 || !strings.Contains(res.Findings[0].Title, "Open redirect confirmed") {
		t.Fatalf("want one confirmed finding, got %+v", res.Findings)
	}
	if !strings.Contains(res.Findings[0].Evidence.Observed, "encoding:encoding-double") {
		t.Fatalf("evidence must count the encoding family: %q", res.Findings[0].Evidence.Observed)
	}
}

// TestRedirectpackConfirmedAllowlistUserinfo exercises the flawed
// authority check: allowed iff the authority substring contains the
// app's own host (127.0.0.1); otherwise redirect to "/". Only the
// own-host userinfo forms pass, and their real host is the sentinel.
func TestRedirectpackConfirmedAllowlistUserinfo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("next")
		authority := ""
		if i := strings.Index(v, "://"); i >= 0 {
			authority = v[i+3:]
			if j := strings.Index(authority, "/"); j >= 0 {
				authority = authority[:j]
			}
		} else if strings.HasPrefix(v, "//") {
			authority = v[2:]
			if j := strings.Index(authority, "/"); j >= 0 {
				authority = authority[:j]
			}
		}
		if strings.Contains(authority, "127.0.0.1") {
			redirectTo(w, v)
			return
		}
		redirectTo(w, "/")
	}))
	defer srv.Close()

	res, _, _ := runRedirectpack(t, srv, 1000)
	if len(res.Findings) != 1 || !strings.Contains(res.Findings[0].Title, "Open redirect confirmed") {
		t.Fatalf("want one confirmed finding, got %+v", res.Findings)
	}
	obs := res.Findings[0].Evidence.Observed
	if !strings.Contains(obs, "allowlist-absolute") || !strings.Contains(obs, "allowlist-scheme-relative") {
		t.Fatalf("evidence must count both allowlist families: %q", obs)
	}
}

// TestRedirectpackCandidateSingleFamily: only absolute https://
// (without userinfo) redirects off-site. One family = candidate with
// the pre-corroboration title, Medium/Medium.
func TestRedirectpackCandidateSingleFamily(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("next")
		if strings.HasPrefix(v, "https://") && !strings.Contains(v, "@") {
			redirectTo(w, v)
			return
		}
		w.WriteHeader(400)
	}))
	defer srv.Close()

	res, _, _ := runRedirectpack(t, srv, 1000)
	if len(res.Findings) != 1 {
		t.Fatalf("findings = %d, want 1 candidate: %+v", len(res.Findings), res.Findings)
	}
	f := res.Findings[0]
	if f.Title != "Open redirect via absolute-https" {
		t.Fatalf("candidate title must preserve pre-corroboration shape, got %q", f.Title)
	}
	if f.Severity != models.SeverityMedium || f.Confidence != models.ConfidenceMedium {
		t.Fatalf("candidate tier must be Medium/Medium, got %s/%s", f.Severity, f.Confidence)
	}
	if !strings.Contains(f.Evidence.Observed, "corroboration incomplete") {
		t.Fatalf("candidate evidence must record incomplete corroboration: %q", f.Evidence.Observed)
	}
}

// TestRedirectpackCandidateControlFail: a triple-decoding sink also
// decodes the control onto the sentinel host, so confirmation is
// blocked even though families hit.
func TestRedirectpackCandidateControlFail(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("next") // decode #1 (framework)
		for range 2 {                  // decodes #2 and #3 (app)
			d, err := url.PathUnescape(v)
			if err != nil {
				break
			}
			v = d
		}
		if strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://") || strings.HasPrefix(v, "//") {
			redirectTo(w, v)
			return
		}
		w.WriteHeader(400)
	}))
	defer srv.Close()

	res, _, _ := runRedirectpack(t, srv, 1000)
	if len(res.Findings) != 1 {
		t.Fatalf("findings = %d, want 1 candidate: %+v", len(res.Findings), res.Findings)
	}
	f := res.Findings[0]
	if strings.Contains(f.Title, "confirmed") {
		t.Fatalf("control failure must not confirm, got title %q", f.Title)
	}
	if !strings.Contains(f.Evidence.Observed, "control redirected to sentinel") {
		t.Fatalf("evidence must record control failure: %q", f.Evidence.Observed)
	}
}

// TestRedirectpackNoFindingNoRedirect: a sink that never redirects
// externally produces nothing (and spends baseline + control +
// variants + danger probes = 17 for the single target).
func TestRedirectpackNoFindingNoRedirect(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	res, charged, _ := runRedirectpack(t, srv, 1000)
	if len(res.Findings) != 0 {
		t.Fatalf("findings = %+v, want none", res.Findings)
	}
	if charged != hits {
		t.Fatalf("parity: hits=%d ledger=%d", hits, charged)
	}
	if hits != redirectRequestsPerParam {
		t.Fatalf("hits = %d, want %d worst-case per param", hits, redirectRequestsPerParam)
	}
}

// TestRedirectpackDangerSchemePreserved: javascript:/data: surviving
// into Location keeps the pre-existing High scheme finding when no
// external redirect was observed first.
func TestRedirectpackDangerSchemePreserved(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("next")
		if strings.HasPrefix(v, "javascript:") || strings.HasPrefix(v, "data:") {
			redirectTo(w, v)
			return
		}
		w.WriteHeader(400)
	}))
	defer srv.Close()

	res, _, _ := runRedirectpack(t, srv, 1000)
	if len(res.Findings) != 1 {
		t.Fatalf("findings = %d, want 1 scheme finding: %+v", len(res.Findings), res.Findings)
	}
	f := res.Findings[0]
	if f.ID != "redirectpack-scheme" || f.Severity != models.SeverityHigh {
		t.Fatalf("scheme finding shape changed: %+v", f)
	}
}

// TestRedirectpackExhaustion: with room only for baseline + control,
// no probe is issued, nothing confirms, hits == ledger, and the
// stage warns instead of failing.
func TestRedirectpackExhaustion(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		redirectTo(w, r.URL.Query().Get("next"))
	}))
	defer srv.Close()

	res, charged, _ := runRedirectpack(t, srv, 2)
	if hits != 2 || charged != 2 {
		t.Fatalf("parity under exhaustion: hits=%d ledger=%d, want 2/2", hits, charged)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("exhaustion before probes must not confirm: %+v", res.Findings)
	}
	if len(res.Warnings) == 0 || !strings.Contains(res.Warnings[0], "budget exhausted") {
		t.Fatalf("exhaustion must warn-and-skip, warnings=%v", res.Warnings)
	}
}

// TestRedirectpackExhaustionKeepsEarnedConfirmation: once baseline +
// control + two families are earned, a later exhaustion preserves
// the completed finding (mirroring the dalfox panic-recovery rule).
func TestRedirectpackExhaustionKeepsEarnedConfirmation(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		redirectTo(w, r.URL.Query().Get("next"))
	}))
	defer srv.Close()

	// baseline + control + absolute + absolute-no-slashes (same
	// family) + scheme-relative = 5 charges earn two families.
	res, charged, _ := runRedirectpack(t, srv, 5)
	if hits != 5 || charged != 5 {
		t.Fatalf("parity: hits=%d ledger=%d, want 5/5", hits, charged)
	}
	if len(res.Findings) != 1 || !strings.Contains(res.Findings[0].Title, "Open redirect confirmed") {
		t.Fatalf("earned confirmation must be preserved: %+v", res.Findings)
	}
	if len(res.Warnings) == 0 {
		t.Fatalf("exhaustion must still warn: %v", res.Warnings)
	}
}

// TestRedirectpackNon3xxLocationIgnored: a 200 response carrying a
// sentinel (or danger-scheme) Location must not count toward any
// family hit, candidate anchor, or danger finding (browsers do not
// navigate on 200 + Location). The sink answers 200+Location for
// every sentinel-bearing value (absolute, scheme-relative,
// allowlist, …) AND for the danger payloads (javascript:alert(1),
// data:text/html,anpu), 302 only for the "/" baseline, 400
// otherwise — so no open-redirect finding of any tier may be
// emitted for this parameter. (The same danger values on 302 DO
// fire: see TestRedirectpackDangerSchemePreserved.)
func TestRedirectpackNon3xxLocationIgnored(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		v := r.URL.Query().Get("next")
		switch {
		case v == "/":
			redirectTo(w, v)
		case strings.Contains(v, "external.invalid") ||
			strings.HasPrefix(v, "javascript:") || strings.HasPrefix(v, "data:"):
			w.Header().Set("Location", v)
			w.WriteHeader(200)
			_, _ = w.Write([]byte("ok"))
		default:
			w.WriteHeader(400)
		}
	}))
	defer srv.Close()

	res, charged, _ := runRedirectpack(t, srv, 1000)
	if len(res.Findings) != 0 {
		t.Fatalf("200+Location (sentinel or danger scheme) must produce no finding, got %+v", res.Findings)
	}
	if charged != hits {
		t.Fatalf("parity: hits=%d ledger=%d", hits, charged)
	}
	// baseline + control + 12 variants (all 200, ignored) + 3 danger
	// probes (200+Location for js/data, gated; 400 for crlf-guard)
	// = the full worst case, still nothing.
	if hits != redirectRequestsPerParam {
		t.Fatalf("hits = %d, want %d", hits, redirectRequestsPerParam)
	}
}

// TestRedirectpackControlTransportFailure: when the control request
// gets no response at all (connection hijacked and closed), the
// control leg is unattempted and confirmation is blocked even
// though two families otherwise land on the sentinel — candidate at
// most. (The predicate matrix covers attempted=false directly; this
// exercises the received-response rule end to end.)
func TestRedirectpackControlTransportFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("next")
		if strings.HasPrefix(v, "%252f") {
			// The encoded control is the only probe value with this
			// prefix: kill the connection without a response.
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
				}
			}
			return
		}
		if v == "" {
			w.WriteHeader(400)
			return
		}
		redirectTo(w, v)
	}))
	defer srv.Close()

	res, _, _ := runRedirectpack(t, srv, 1000)
	if len(res.Findings) != 1 {
		t.Fatalf("findings = %d, want 1 candidate: %+v", len(res.Findings), res.Findings)
	}
	f := res.Findings[0]
	if strings.Contains(f.Title, "confirmed") {
		t.Fatalf("failed control must not confirm, got %q", f.Title)
	}
	if f.Severity != models.SeverityMedium || f.Confidence != models.ConfidenceMedium {
		t.Fatalf("candidate tier must be Medium/Medium, got %s/%s", f.Severity, f.Confidence)
	}
	if !strings.Contains(f.Evidence.Observed, "control not attempted") {
		t.Fatalf("evidence must record the unattempted control: %q", f.Evidence.Observed)
	}
}

func TestPickTargetsRankingAndDedup(t *testing.T) {
	sc := &scanner.ScanContext{
		Target: &scanner.ValidatedTarget{Raw: "http://127.0.0.1:8901", Host: "127.0.0.1"},
		Endpoints: []models.Endpoint{
			{URL: "http://127.0.0.1:8901/search?q=anpu"},
			{URL: "http://127.0.0.1:8901/go?url=https://example.com/"},
			{URL: "http://127.0.0.1:8901/go?url=https://example.com/"},
			{URL: "http://127.0.0.1:8901/go-encoded?next=x"},
			{URL: "http://127.0.0.1:8901/xss-js?q=anpu"},
		},
	}
	got := pickTargets(sc)
	if len(got) != 4 {
		t.Fatalf("targets = %d, want 4 deduplicated: %+v", len(got), got)
	}
	// Redirect-ish params rank before the generic q params.
	if got[0].Param != "next" || got[1].Param != "url" {
		t.Fatalf("redirect-ish endpoints must rank first: %+v", got)
	}
}
