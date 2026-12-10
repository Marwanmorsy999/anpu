package integrations

import (
	"context"
	stdhtml "html"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	anpuhttp "github.com/Marwanmorsy999/anpu/internal/http"
	"github.com/Marwanmorsy999/anpu/internal/scanner"
	"github.com/Marwanmorsy999/anpu/pkg/models"
)

func TestClassifyDalfoxReflectionContext(t *testing.T) {
	cases := []struct {
		name, body, want string
	}{
		{"body", `<html><body><p>hi MARKERx</p></body></html>`, dalfoxCtxElement},
		{"attr-double", `<html><body><input value="MARKERx"></body></html>`, dalfoxCtxAttrDouble},
		{"attr-single", `<html><body><input value='MARKERx'></body></html>`, dalfoxCtxAttrSingle},
		{"attr-unquoted", `<html><body><input value=MARKERx></body></html>`, dalfoxCtxAttrUnquoted},
		{"url-double", `<html><body><a href="MARKERx">x</a></body></html>`, dalfoxCtxURLDouble},
		{"url-single", `<html><body><img src='MARKERx'></body></html>`, dalfoxCtxURLSingle},
		{"url-unquoted", `<html><body><a href=MARKERx>x</a></body></html>`, dalfoxCtxURLUnquoted},
		{"js-double", `<html><script>var q="MARKERx";</script></html>`, dalfoxCtxJSDouble},
		{"js-single", `<html><script>var q='MARKERx';</script></html>`, dalfoxCtxJSSingle},
		{"js-backtick", "<html><script>var q=`MARKERx`;</script></html>", dalfoxCtxJSBacktick},
		{"script-raw", `<html><script>var q=MARKERx;</script></html>`, dalfoxCtxScript},
		{"event-inner-single", `<html><body><button onclick="show('MARKERx')">x</button></body></html>`, dalfoxCtxJSSingle},
		{"event-code-double", `<html><body><button onclick="var q=MARKERx">x</button></body></html>`, dalfoxCtxJSAttrDouble},
		{"comment", `<html><!-- MARKERx --><p>hi</p></html>`, dalfoxCtxComment},
		{"script-src-url", `<html><head><script src="MARKERx"></script></head></html>`, dalfoxCtxURLDouble},
	}
	for _, c := range cases {
		if got := classifyDalfoxReflectionContext(strings.ToLower(c.body), "markerx"); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
	if got := classifyDalfoxReflectionContext("no marker", "markerx"); got != dalfoxCtxUnknown {
		t.Errorf("absent marker must be unknown, got %q", got)
	}
}

func TestDalfoxCorroboratedMatrix(t *testing.T) {
	cases := []struct {
		name                                          string
		baseline                                      bool
		ctx                                           string
		distinct                                      int
		controlAttempted, controlClean, wantConfirmed bool
	}{
		{"full contract", true, dalfoxCtxElement, 2, true, true, true},
		{"three signals", true, dalfoxCtxAttrDouble, 3, true, true, true},
		{"js context", true, dalfoxCtxJSDouble, 2, true, true, true},
		{"url context", true, dalfoxCtxURLDouble, 2, true, true, true},
		{"no baseline", false, dalfoxCtxElement, 2, true, true, false},
		{"single payload", true, dalfoxCtxElement, 1, true, true, false},
		{"no payload", true, dalfoxCtxElement, 0, true, true, false},
		{"control not clean", true, dalfoxCtxElement, 2, true, false, false},
		{"control not attempted", true, dalfoxCtxElement, 2, false, false, false},
		{"comment context", true, dalfoxCtxComment, 3, true, true, false},
		{"unknown context", true, dalfoxCtxUnknown, 3, true, true, false},
	}
	for _, c := range cases {
		if got := dalfoxCorroborated(c.baseline, c.ctx, c.distinct, c.controlAttempted, c.controlClean); got != c.wantConfirmed {
			t.Errorf("%s: got %v want %v", c.name, got, c.wantConfirmed)
		}
	}
}

func TestDalfoxProbesForContextFamilies(t *testing.T) {
	tokenFor := func(role string) string { return "tok-" + role[:1] }
	cases := []struct {
		ctx        string
		wantPrefix string // primary payload prefix
		wantSecond string // substring of second payload invariant
	}{
		{dalfoxCtxElement, "<svg/onload=alert(1)>tok-p", "<img src=x onerror=alert(1)>tok-s"},
		{dalfoxCtxAttrDouble, `"><svg/onload=alert(1)>tok-p`, `" onfocus=alert(1) autofocus="tok-s`},
		{dalfoxCtxAttrSingle, `'><svg/onload=alert(1)>tok-p`, `' onfocus=alert(1) autofocus='tok-s`},
		{dalfoxCtxAttrUnquoted, "><svg/onload=alert(1)>tok-p", "><img src=x onerror=alert(1)>tok-s"},
		{dalfoxCtxJSDouble, `";alert(1);//tok-p`, "</script><svg/onload=alert(1)>tok-s"},
		{dalfoxCtxJSSingle, `';alert(1);//tok-p`, "</script><svg/onload=alert(1)>tok-s"},
		{dalfoxCtxURLDouble, "javascript:alert(1)//tok-p", "data:text/html,<svg/onload=alert(1)>tok-s"},
	}
	for _, c := range cases {
		probes, ok := dalfoxProbesForContext(c.ctx, tokenFor)
		if !ok {
			t.Fatalf("%s: no probes", c.ctx)
		}
		if len(probes) != 4 {
			t.Fatalf("%s: want 4 probes (primary/second/variant/double), got %d", c.ctx, len(probes))
		}
		if probes[0].Payload != c.wantPrefix {
			t.Errorf("%s primary: got %q", c.ctx, probes[0].Payload)
		}
		if probes[1].Payload != c.wantSecond {
			t.Errorf("%s second: got %q", c.ctx, probes[1].Payload)
		}
		// Distinct roles and distinct tokens (independent signals).
		seen := map[string]bool{}
		for _, p := range probes {
			if seen[p.Role] {
				t.Errorf("%s: duplicate role %s", c.ctx, p.Role)
			}
			seen[p.Role] = true
		}
		// Double-encoded probe carries the percent-encoded primary and
		// detects the raw primary (hits only on a double-decoding sink).
		if probes[3].Role != "double-encoded" || probes[3].detect != probes[0].detect {
			t.Errorf("%s double-encoded probe wrong: %+v", c.ctx, probes[3])
		}
		if !strings.Contains(probes[3].Payload, "%2") && !strings.Contains(probes[3].Payload, "%3") {
			t.Errorf("%s double-encoded payload not percent-encoded: %q", c.ctx, probes[3].Payload)
		}
	}
	for _, ctx := range []string{dalfoxCtxComment, dalfoxCtxUnknown, dalfoxCtxTag} {
		if _, ok := dalfoxProbesForContext(ctx, tokenFor); ok {
			t.Errorf("%s must have no confirmable family", ctx)
		}
	}
	// Variant (encoding/case/whitespace) spot checks.
	bodyProbes, _ := dalfoxProbesForContext(dalfoxCtxElement, tokenFor)
	if !strings.Contains(bodyProbes[2].Payload, "\t") {
		t.Errorf("body variant must be the tab/whitespace variant, got %q", bodyProbes[2].Payload)
	}
	urlProbes, _ := dalfoxProbesForContext(dalfoxCtxURLDouble, tokenFor)
	if urlProbes[2].detect != "javascript:alert(1)//tok-v" {
		t.Errorf("url variant must be the scheme-case variant, got %q", urlProbes[2].Payload)
	}
}

func TestDalfoxControlAndDoubleEncoding(t *testing.T) {
	if got := dalfoxDoubleEncode(`<svg>"':x`); got != "%3Csvg%3E%22%27%3Ax" {
		t.Fatalf("doubleEncode: got %q", got)
	}
	primary := dalfoxProbe{Payload: `<svg/onload=alert(1)>"x`}
	enc := dalfoxEntityEncode(primary.Payload)
	if strings.Contains(enc, "<svg") || !strings.Contains(enc, "&lt;svg") || !strings.Contains(enc, "&quot;") {
		t.Fatalf("entity encode must neutralize markup: %q", enc)
	}
	tokenFor := func(role string) string { return "tok-" + role }
	bodyCtl := dalfoxControlValue(dalfoxCtxElement, primary, tokenFor)
	if bodyCtl != enc {
		t.Fatalf("body control must be entity-encoded primary: %q", bodyCtl)
	}
	urlCtl := dalfoxControlValue(dalfoxCtxURLDouble, dalfoxProbe{Payload: "javascript:alert(1)//tok-p"}, tokenFor)
	if !strings.HasPrefix(urlCtl, "https://example.invalid/tok-c") {
		t.Fatalf("url control must be inert https URL: %q", urlCtl)
	}
}

// reflectiveHandler returns a handler reflecting q (transformed) in
// the page shape for path.
func reflectiveHandler(transform func(string) string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if transform != nil {
			q = transform(q)
		}
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/xss-attr":
			_, _ = w.Write([]byte(`<html><body><input value="` + q + `"></body></html>`))
		case "/xss-js":
			_, _ = w.Write([]byte(`<html><body><script>var q="` + q + `";</script></body></html>`))
		case "/xss-url":
			_, _ = w.Write([]byte(`<html><body><a href="` + q + `">link</a></body></html>`))
		default:
			_, _ = w.Write([]byte(`<html><body><p>hi ` + q + `</p></body></html>`))
		}
	}
}

func runDalfoxEmbedded(t *testing.T, srvURL, path string) []models.Finding {
	t.Helper()
	ledger := anpuhttp.NewLedger(100000)
	ledger.SetCap("Dalfox", 180)
	sc := &scanner.ScanContext{
		Target:     &scanner.ValidatedTarget{Raw: srvURL, Host: "127.0.0.1"},
		Ledger:     ledger,
		StageLabel: "Dalfox",
		Config:     models.ScanConfig{Target: srvURL, Profile: models.ProfileAdvanced},
		Endpoints:  []models.Endpoint{{URL: srvURL + path, Category: models.EndpointPage}},
	}
	s := NewDalfoxScannerWithClient(anpuhttp.NewClientWithLocalNetworkAllowed(true))
	s.BinaryPath = filepath.Join(t.TempDir(), "dalfox-nonexistent")
	res, err := s.Run(context.Background(), sc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return res.Findings
}

func TestDalfoxEmbeddedConfirmedContexts(t *testing.T) {
	for _, path := range []string{"/search?q=anpu", "/xss-attr?q=anpu", "/xss-js?q=anpu", "/xss-url?q=anpu"} {
		t.Run(path, func(t *testing.T) {
			srv := httptest.NewServer(reflectiveHandler(nil))
			defer srv.Close()
			findings := runDalfoxEmbedded(t, srv.URL, path)
			var confirmed *models.Finding
			for i := range findings {
				if strings.Contains(findings[i].Title, "Reflected XSS confirmed") {
					confirmed = &findings[i]
				}
			}
			if confirmed == nil {
				t.Fatalf("%s: expected CONFIRMED finding, got %+v", path, findings)
			}
			if confirmed.Severity != models.SeverityHigh || confirmed.Confidence != models.ConfidenceHigh {
				t.Fatalf("%s: confirmed must be High/High, got %s/%s", path, confirmed.Severity, confirmed.Confidence)
			}
			if confirmed.EvidenceBundle != nil && confirmed.EvidenceBundle.NeedsReview {
				t.Fatalf("%s: confirmed must not carry needs-review bundle", path)
			}
			if !strings.Contains(confirmed.DetectionMethod, "corroborated") {
				t.Fatalf("%s: detection method must record corroboration: %q", path, confirmed.DetectionMethod)
			}
		})
	}
}

func TestDalfoxEmbeddedEncodedOnlyNoFinding(t *testing.T) {
	srv := httptest.NewServer(reflectiveHandler(stdhtml.EscapeString))
	defer srv.Close()
	findings := runDalfoxEmbedded(t, srv.URL, "/search?q=anpu")
	if len(findings) != 0 {
		t.Fatalf("entity-encoding sink must yield no finding, got %+v", findings)
	}
}

func TestDalfoxEmbeddedControlFailStaysCandidate(t *testing.T) {
	// Sink entity-DECODES input before reflecting: the encoded control
	// renders raw, so the control is not clean and the finding must
	// stay a candidate despite two reflected payloads.
	srv := httptest.NewServer(reflectiveHandler(stdhtml.UnescapeString))
	defer srv.Close()
	findings := runDalfoxEmbedded(t, srv.URL, "/search?q=anpu")
	if len(findings) != 1 {
		t.Fatalf("expected exactly one candidate, got %+v", findings)
	}
	f := findings[0]
	if !strings.Contains(f.Title, "Reflected XSS candidate") || strings.Contains(f.Title, "confirmed") {
		t.Fatalf("control failure must stay candidate, got title %q", f.Title)
	}
	if f.Severity != models.SeverityMedium || f.Confidence != models.ConfidenceMedium {
		t.Fatalf("candidate must stay Medium/Medium, got %s/%s", f.Severity, f.Confidence)
	}
}

func TestDalfoxEmbeddedSingleSignalStaysCandidate(t *testing.T) {
	// Sink reflects the primary payload but mangles the second
	// (<img>) and variant (tab) payloads: one distinct signal only.
	transform := func(v string) string {
		v = strings.ReplaceAll(v, "<img", "<picture")
		v = strings.ReplaceAll(v, "\t", " ")
		return v
	}
	srv := httptest.NewServer(reflectiveHandler(transform))
	defer srv.Close()
	findings := runDalfoxEmbedded(t, srv.URL, "/search?q=anpu")
	if len(findings) != 1 {
		t.Fatalf("expected exactly one candidate, got %+v", findings)
	}
	f := findings[0]
	if !strings.Contains(f.Title, "Reflected XSS candidate") {
		t.Fatalf("single-signal must stay candidate, got %q", f.Title)
	}
	if !strings.Contains(f.Evidence.Observed, "second-signal corroboration incomplete") {
		t.Fatalf("candidate evidence must record incomplete corroboration: %q", f.Evidence.Observed)
	}
}
