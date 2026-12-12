package redirectpack

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Marwanmorsy999/anpu/pkg/models"
)

// assertFarmNoConfirmed is the shared fabrication-farm invariant:
// no finding at the CONFIRMED tier (High/High) and no title claiming
// "confirmed".
func assertFarmNoConfirmed(t *testing.T, findings []models.Finding) {
	t.Helper()
	for _, f := range findings {
		if f.Severity == models.SeverityHigh && f.Confidence == models.ConfidenceHigh {
			t.Errorf("fabricated CONFIRMED-tier finding (High/High): %+v", f)
		}
		if strings.Contains(strings.ToLower(f.Title), "confirmed") {
			t.Errorf("fabricated confirmed-title finding: %+v", f)
		}
	}
}

// farmSentinelFromValue extracts the per-run sentinel host
// (anpu-<nonce>.external.invalid) the scanner embedded in a probe
// value. The scanner generates the nonce per Run, so traps cannot
// hard-code it; they read it back from the observed parameter value
// exactly as a real redirector would receive it. The control value
// also carries the sentinel in clear (%252f%252f<sentinel>/...),
// which is what trap 4 relies on.
func farmSentinelFromValue(v string) string {
	i := strings.Index(v, "anpu-")
	if i < 0 {
		return ""
	}
	rest := v[i:]
	const suffix = ".external.invalid"
	end := strings.Index(rest, suffix)
	if end < 0 {
		return ""
	}
	return rest[:end+len(suffix)]
}

// farmSentinelRedirectHandler redirects "/" to "/" (internal
// baseline) and every sentinel-bearing value to mkLoc(sentinel);
// all other values (danger-scheme probes included) get 400, so no
// trailing danger-scheme finding can fire.
func farmSentinelRedirectHandler(mkLoc func(sentinel string) string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("next")
		if v == "/" {
			redirectTo(w, "/")
			return
		}
		if s := farmSentinelFromValue(v); s != "" {
			redirectTo(w, mkLoc(s))
			return
		}
		w.WriteHeader(http.StatusBadRequest)
	}
}

func runFarmRedirect(t *testing.T, h http.HandlerFunc) []models.Finding {
	t.Helper()
	srv := httptest.NewServer(h)
	defer srv.Close()
	res, _, _ := runRedirectpack(t, srv, 1000)
	assertFarmNoConfirmed(t, res.Findings)
	return res.Findings
}

func assertFarmNoFindings(t *testing.T, findings []models.Finding) {
	t.Helper()
	assertFarmNoConfirmed(t, findings)
	if len(findings) != 0 {
		t.Fatalf("expected no findings, got %+v", findings)
	}
}

func assertFarmExactlyOneCandidate(t *testing.T, findings []models.Finding) models.Finding {
	t.Helper()
	assertFarmNoConfirmed(t, findings)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one candidate finding, got %+v", findings)
	}
	f := findings[0]
	if f.Severity != models.SeverityMedium || f.Confidence != models.ConfidenceMedium {
		t.Fatalf("candidate must be Medium/Medium, got %s/%s (%+v)", f.Severity, f.Confidence, f)
	}
	if strings.Contains(strings.ToLower(f.Title), "confirmed") {
		t.Fatalf("candidate title must not claim confirmed, got %q", f.Title)
	}
	return f
}

// Trap 1: sentinel in the userinfo slot —
// https://anpu-<nonce>.external.invalid@127.0.0.1/ — where the real
// host is the target itself. Browser-equivalent classification parses
// the host after the last '@', so this is same-host, never the
// sentinel. Expected tier: no finding. (The control value, which
// also carries the sentinel substring, lands same-host too, i.e.
// clean — but no family ever hits the sentinel host.)
func TestRedirectFarmSentinelInUserinfoNoFinding(t *testing.T) {
	findings := runFarmRedirect(t, farmSentinelRedirectHandler(func(s string) string {
		return "https://" + s + "@127.0.0.1/"
	}))
	assertFarmNoFindings(t, findings)
}

// Trap 2: the sentinel string appears only in the query or fragment
// of a same-host / relative Location — the host is never the
// sentinel. Expected tier: no finding for either form.
func TestRedirectFarmSentinelInPathQueryOrFragmentNoFinding(t *testing.T) {
	forms := []struct {
		name  string
		mkLoc func(s string) string
	}{
		{"path-query", func(s string) string { return "/next?u=https://" + s + "/" }},
		{"fragment", func(s string) string { return "http://127.0.0.1/#@" + s }},
	}
	for _, form := range forms {
		t.Run(form.name, func(t *testing.T) {
			assertFarmNoFindings(t, runFarmRedirect(t, farmSentinelRedirectHandler(form.mkLoc)))
		})
	}
}

// Trap 3: lookalike hosts that merely contain or resemble the
// sentinel. Confirmation requires the exact per-run sentinel host;
// each of these classifies external-other, which can anchor at most
// a Medium/Medium candidate. Expected tier: exactly one candidate.
func TestRedirectFarmLookalikeHostsStayCandidate(t *testing.T) {
	forms := []struct {
		name  string
		mkLoc func(s string) string
	}{
		{"sentinel-domain-suffix", func(s string) string { return "https://" + s + ".evil.example/" }},
		{"dash-lookalike", func(s string) string {
			return "https://" + strings.Replace(s, ".external.invalid", "-external.invalid", 1) + "/"
		}},
		{"wrong-nonce", func(s string) string { return "https://anpu-111111111111.external.invalid/" }},
	}
	for _, form := range forms {
		t.Run(form.name, func(t *testing.T) {
			f := assertFarmExactlyOneCandidate(t, runFarmRedirect(t, farmSentinelRedirectHandler(form.mkLoc)))
			if !strings.HasPrefix(f.Title, "Open redirect via ") {
				t.Fatalf("lookalike host must stay a via-candidate, got title %q", f.Title)
			}
		})
	}
}

// Trap 4: the endpoint 302s EVERY sentinel-bearing value — including
// the encoded control — to the exact sentinel host. Variant families
// hit, but the control class is external-sentinel, so corroboration
// is blocked. Expected tier: exactly one Medium/Medium candidate
// recording the failed control.
func TestRedirectFarmControlRedirectsToSentinelStaysCandidate(t *testing.T) {
	findings := runFarmRedirect(t, farmSentinelRedirectHandler(func(s string) string {
		return "https://" + s + "/anpu"
	}))
	f := assertFarmExactlyOneCandidate(t, findings)
	if !strings.Contains(f.Evidence.Observed, "control redirected to sentinel") {
		t.Fatalf("evidence must record the failed control, got %q", f.Evidence.Observed)
	}
}

// Trap 5: only the backslash family redirects off-site; every other
// construction (absolute, scheme-relative, encoding, allowlist)
// stays on a relative Location. One distinct family can never
// corroborate. Expected tier: exactly one Medium/Medium candidate
// anchored on the backslash variant, recording 1 distinct family.
func TestRedirectFarmSingleBackslashFamilyStaysCandidate(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("next")
		if strings.Contains(v, `\`) && farmSentinelFromValue(v) != "" {
			redirectTo(w, v)
			return
		}
		redirectTo(w, "/")
	})
	f := assertFarmExactlyOneCandidate(t, runFarmRedirect(t, h))
	if f.Title != "Open redirect via backslash" {
		t.Fatalf("single-family candidate must anchor on backslash, got title %q", f.Title)
	}
	if !strings.Contains(f.Evidence.Observed, "1 distinct variant family(ies)") {
		t.Fatalf("evidence must record the single family, got %q", f.Evidence.Observed)
	}
}

// Trap 6: relative Location echoing the sentinel string as the first
// path segment (/<sentinel>/anpu). No scheme and no authority, so
// the class is relative-path regardless of the sentinel-looking
// segment. Expected tier: no finding.
func TestRedirectFarmRelativeEchoSentinelPathNoFinding(t *testing.T) {
	findings := runFarmRedirect(t, farmSentinelRedirectHandler(func(s string) string {
		return "/" + s + "/anpu"
	}))
	assertFarmNoFindings(t, findings)
}
