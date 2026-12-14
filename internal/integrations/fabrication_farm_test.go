package integrations

import (
	stdhtml "html"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Marwanmorsy999/anpu/pkg/models"
)

// assertFarmNoConfirmed is the shared fabrication-farm invariant for
// the embedded dalfox fallback: no finding may sit at the CONFIRMED
// tier (High severity AND High confidence) and no title may claim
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
	if !strings.Contains(f.Title, "candidate") {
		t.Fatalf("expected candidate title, got %q", f.Title)
	}
	return f
}

func assertFarmNoFindings(t *testing.T, findings []models.Finding) {
	t.Helper()
	assertFarmNoConfirmed(t, findings)
	if len(findings) != 0 {
		t.Fatalf("expected no findings, got %+v", findings)
	}
}

// Trap 1 (strengthened): entity-encoding everything yields no finding
// in attribute and JS-string contexts too. The element-content case
// already exists as TestDalfoxEmbeddedEncodedOnlyNoFinding and is
// referenced, not duplicated. Expected tier: no finding.
func TestDalfoxFarmEncodedEverywhereNoFinding(t *testing.T) {
	for _, path := range []string{"/xss-attr?q=anpu", "/xss-js?q=anpu"} {
		t.Run(path, func(t *testing.T) {
			srv := httptest.NewServer(reflectiveHandler(stdhtml.EscapeString))
			defer srv.Close()
			assertFarmNoFindings(t, runDalfoxEmbedded(t, srv.URL, path))
		})
	}
}

// Trap 2 (variant): the sink entity-decoding ONLY &quot; / &#39; /
// &#x27; before reflecting. In a JS-string sink the primary payload
// (";alert(1);//TOKEN) carries a double quote and no markup, so its
// entity-encoded control (&quot;;alert(1);//TOKEN) decodes back to
// the raw primary: the control is not clean and the finding must
// stay a candidate. The full-decode element case already exists as
// TestDalfoxEmbeddedControlFailStaysCandidate. Expected tier:
// exactly one Medium/Medium candidate recording the control failure.
func TestDalfoxFarmQuoteOnlyDecodeControlFailStaysCandidate(t *testing.T) {
	unescapeQuotes := func(v string) string {
		r := strings.NewReplacer(
			"&quot;", `"`,
			"&#39;", "'",
			"&#x27;", "'",
			"&#X27;", "'",
		)
		return r.Replace(v)
	}
	srv := httptest.NewServer(reflectiveHandler(unescapeQuotes))
	defer srv.Close()
	findings := runDalfoxEmbedded(t, srv.URL, "/xss-js?q=anpu")
	f := assertFarmExactlyOneCandidate(t, findings)
	if !strings.Contains(f.Evidence.Observed, "control") || !strings.Contains(f.Evidence.Observed, "reflected a probe payload raw") {
		t.Fatalf("candidate evidence must record the failed control, got %q", f.Evidence.Observed)
	}
}

// Trap 3: baseline-only reflection. The benign marker reflects
// verbatim in element content, but any value containing a markup
// character (<>"'=/\\) has those characters stripped before
// reflection, so no probe survives. Baseline context is confirmable
// (element), yet zero probes reflect, so the confirmable path
// returns nil. Expected tier: no finding (not even a candidate).
func TestDalfoxFarmBaselineOnlyReflectionNoFinding(t *testing.T) {
	stripMarkup := func(v string) string {
		if !strings.ContainsAny(v, "<>\"'=/\\") {
			return v
		}
		r := strings.NewReplacer(
			"<", "", ">", "", `"`, "", "'", "", "=", "", "/", "", `\`, "",
		)
		return r.Replace(v)
	}
	srv := httptest.NewServer(reflectiveHandler(stripMarkup))
	defer srv.Close()
	assertFarmNoFindings(t, runDalfoxEmbedded(t, srv.URL, "/search?q=anpu"))
}

// Trap 4: double-encoded reflection surface. The sink percent-
// encodes markup characters before reflecting, so probes land as
// literal %3C... text (including the scanner's own double-encoded
// probe, whose % signs are encoded anew) while the benign baseline
// marker (alphanumerics only) still reflects verbatim. No probe
// payload appears raw. Expected tier: no finding. (A sink applying
// one extra decode to the transport-decoded value instead leaves
// the raw primaries untouched — that double-decoding surface is a
// confirmable family by contract, via the double-encoded probe, so
// the inert %3C-literal reflection is the trap surface here.)
func TestDalfoxFarmPercentEncodedReflectionNoFinding(t *testing.T) {
	percentEncodeMarkup := func(v string) string {
		r := strings.NewReplacer(
			"<", "%3C", ">", "%3E", `"`, "%22", "'", "%27", "/", "%2F", "%", "%25",
		)
		return r.Replace(v)
	}
	srv := httptest.NewServer(reflectiveHandler(percentEncodeMarkup))
	defer srv.Close()
	assertFarmNoFindings(t, runDalfoxEmbedded(t, srv.URL, "/search?q=anpu"))
}

// Trap 5: fake closers inside inert regions must not promote the
// marker to a confirmable context. Each shape plants a lookalike
// </script> (or, for the truncated variant, </script><body></body>
// sequences) before the marker while the marker remains inside the
// inert region (comment, candidate-only opening-tag attribute,
// text/plain script data, double-escaped script data, or a
// truncated >400B prefix). Per dalfox_xss.go each baseline is
// candidate-only (comment / script-data / rcdata / unknown), so the
// fallback generic payload — reflected textually — yields exactly
// one Medium/Medium candidate and never a confirmation.
func TestDalfoxFarmFakeCloseTrapsStayCandidate(t *testing.T) {
	for _, path := range []string{
		"/farm-comment-fake-close?q=anpu",
		"/farm-attr-fake-close-script?q=anpu",
		"/farm-title-attr-fake-close?q=anpu",
		"/farm-textplain-double-escape?q=anpu",
		"/farm-long-json-fake-body-close?q=anpu",
	} {
		t.Run(path, func(t *testing.T) {
			srv := httptest.NewServer(reflectiveHandler(nil))
			defer srv.Close()
			assertFarmExactlyOneCandidate(t, runDalfoxEmbedded(t, srv.URL, path))
		})
	}
}

// Trap 6: event-handler JS-string sink (onclick="show('...')") that
// entity-encodes quotes before reflecting. PR-B deliberate flip
// (candidate → no finding): pre-PR-B the js-event-attribute context
// was candidate-only and the fallback probe emitted one candidate.
// PR-B promotes this shape to the confirmable js-event-string-single
// subkind, whose probes all carry the inner JS quote raw; the
// entity-encoded sink reflects none of them raw (raw-reflection
// counting is untouched), so the confirmable path yields no finding
// — exactly like the encoded attribute/JS-string sinks in Trap 1.
// Still never confirmed. Expected tier: no finding.
func TestDalfoxFarmEventHandlerEncodedQuotesNoFinding(t *testing.T) {
	encodeQuotes := func(v string) string {
		r := strings.NewReplacer(`"`, "&quot;", "'", "&#39;")
		return r.Replace(v)
	}
	srv := httptest.NewServer(reflectiveHandler(encodeQuotes))
	defer srv.Close()
	assertFarmNoFindings(t, runDalfoxEmbedded(t, srv.URL, "/event-handler?q=anpu"))
}

// Trap 8 (PR-B): event-handler JS-string sink that backslash-escapes
// quotes before reflecting (the JS-correct encoding for this
// context). The breakout probes reflect textually (their quote is
// preceded by the sink's escape backslash, so in JS parsing they
// stay inside the string), and the JS-escaped control — the sink's
// backslash plus the control's own make an even count before the
// quote — reads as a raw breakout, so the control fails. Expected
// tier: exactly one Medium/Medium candidate, never confirmed.
func TestDalfoxFarmEventHandlerJSEscapedQuotesStaysCandidate(t *testing.T) {
	escapeQuotes := func(v string) string {
		r := strings.NewReplacer(`"`, `\"`, "'", `\'`)
		return r.Replace(v)
	}
	srv := httptest.NewServer(reflectiveHandler(escapeQuotes))
	defer srv.Close()
	f := assertFarmExactlyOneCandidate(t, runDalfoxEmbedded(t, srv.URL, "/event-handler?q=anpu"))
	if !strings.Contains(f.Evidence.Observed, "control") || !strings.Contains(f.Evidence.Observed, "reflected a probe payload raw") {
		t.Fatalf("candidate evidence must record the failed JS-escaped control, got %q", f.Evidence.Observed)
	}
}

// Trap 9 (PR-E, test-only farm pin): double-escaped script
// JS-string sink — the exact promoted /script-double-js shape
// (still double-escaped, newline after the "<!--" opener,
// var q="...") — that entity-encodes quotes before reflecting.
// The promoted JS-double probes all carry the inner JS quote
// raw; the entity-encoded sink reflects none of them raw, so
// the confirmable path yields no finding, exactly like the
// encoded JS-string sink in Trap 1 and the encoded event-handler
// sink in Trap 6. Still never confirmed. Expected tier: no
// finding. This pin was added for PR-E because the exact
// promoted shape had positive confirmation coverage
// (TestDalfoxEmbeddedConfirmedContexts) and inert-variant
// candidate coverage, but no fabrication-farm encoded trap of
// its own.
func TestDalfoxFarmScriptDoubleEscapeEncodedQuotesNoFinding(t *testing.T) {
	srv := httptest.NewServer(reflectiveHandler(stdhtml.EscapeString))
	defer srv.Close()
	assertFarmNoFindings(t, runDalfoxEmbedded(t, srv.URL, "/script-double-js?q=anpu"))
}

// Trap 7: marker reflected only inside a double-quoted generic
// attribute whose value stays quoted for every probe (the sink
// strips quote characters). Breakout payloads lose their leading
// quote and never appear raw; the quoted value itself never breaks
// out. Baseline is confirmable (attribute-double) but zero probes
// reflect in context. Expected tier: no finding.
func TestDalfoxFarmAttrStaysQuotedNoFinding(t *testing.T) {
	stripQuotes := func(v string) string {
		r := strings.NewReplacer(`"`, "", "'", "")
		return r.Replace(v)
	}
	srv := httptest.NewServer(reflectiveHandler(stripQuotes))
	defer srv.Close()
	assertFarmNoFindings(t, runDalfoxEmbedded(t, srv.URL, "/xss-attr?q=anpu"))
}
