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
		{"url-single-nonnav-img", `<html><body><img src='MARKERx'></body></html>`, dalfoxCtxURLNonNav},
		{"url-unquoted", `<html><body><a href=MARKERx>x</a></body></html>`, dalfoxCtxURLUnquoted},
		{"url-form-action", `<html><body><form action="MARKERx"></form></body></html>`, dalfoxCtxURLDouble},
		{"url-input-formaction", `<html><body><input formaction='MARKERx'></body></html>`, dalfoxCtxURLSingle},
		{"url-nonnav-cite", `<html><body><blockquote cite="MARKERx">x</blockquote></body></html>`, dalfoxCtxURLNonNav},
		{"url-nonnav-iframe-src", `<html><body><iframe src="MARKERx"></iframe></body></html>`, dalfoxCtxURLNonNav},
		{"js-double", `<html><script>var q="MARKERx";</script></html>`, dalfoxCtxJSDouble},
		{"js-single", `<html><script>var q='MARKERx';</script></html>`, dalfoxCtxJSSingle},
		{"js-backtick", "<html><script>var q=`MARKERx`;</script></html>", dalfoxCtxJSBacktick},
		{"script-raw", `<html><script>var q=MARKERx;</script></html>`, dalfoxCtxScript},
		{"script-module-double", `<html><script type="module">var q="MARKERx";</script></html>`, dalfoxCtxJSDouble},
		{"script-explicit-js", `<html><script type="text/javascript">var q="MARKERx";</script></html>`, dalfoxCtxJSDouble},
		{"script-json-data", `<html><script type="application/json">{"q":"MARKERx"}</script></html>`, dalfoxCtxScriptData},
		{"script-text-plain", `<html><script type="text/plain">var q="MARKERx";</script></html>`, dalfoxCtxScriptData},
		{"script-data-attr", `<html><script data-x="MARKERx">var q=1;</script></html>`, dalfoxCtxScriptData},
		{"script-double-escape-content", `<html><body><script><!--<script></script><p>MARKERx</p></script></body></html>`, dalfoxCtxScriptDoubleEscaped},
		{"script-double-escape-in-jsstring", `<html><body><script><!--<script>var q="MARKERx";</script></script></body></html>`, dalfoxCtxScriptDoubleEscaped},
		// PR-B promoted subkinds: still double-escaped at the marker,
		// a newline after the "<!--" opener (past the JS Annex B
		// single-line comment), JS-type script, plain body context.
		{"script-double-js-double-newline", "<html><body><script><!--<script>\nvar q=\"MARKERx\";</script></script></body></html>", dalfoxCtxScriptDoubleJSDouble},
		{"script-double-js-single-newline", "<html><body><script><!--<script>\nvar q='MARKERx';</script></script></body></html>", dalfoxCtxScriptDoubleJSSingle},
		{"script-double-js-backtick-newline", "<html><body><script><!--<script>\nvar q=`MARKERx`;</script></script></body></html>", dalfoxCtxScriptDoubleJSBacktick},
		{"script-double-code-newline", "<html><body><script><!--<script>\nvar q=MARKERx;</script></script></body></html>", dalfoxCtxScriptDoubleCode},
		// Fix round B2: a marker still inside a JS comment (block
		// comment unterminated at the marker, or trailing // comment
		// on the marker line) is inert text, never code — retained
		// candidate. A terminated comment before the marker is fine.
		{"script-double-code-block-comment", "<html><body><script><!--<script>\n/* var q=MARKERx; */</script></script></body></html>", dalfoxCtxScriptDoubleEscaped},
		{"script-double-code-line-comment", "<html><body><script><!--<script>\n// var q=MARKERx;</script></script></body></html>", dalfoxCtxScriptDoubleEscaped},
		{"script-double-js-after-terminated-comment", "<html><body><script><!--<script>\n/* x */ var q=\"MARKERx\";</script></script></body></html>", dalfoxCtxScriptDoubleJSDouble},
		{"script-double-code-sameline", `<html><body><script><!--<script>var q=MARKERx;</script></script></body></html>`, dalfoxCtxScriptDoubleEscaped},
		{"script-double-markup-after-deescape-newline", "<html><body><script><!--<script>\n</script><p>MARKERx</p></script></body></html>", dalfoxCtxScriptDoubleEscaped},
		{"script-double-js-nonjs-type-newline", "<html><body><script type=\"application/json\"><!--<script>\nvar q=\"MARKERx\";</script></script></body></html>", dalfoxCtxScriptData},
		{"template-double-js-newline", "<html><body><template><script><!--<script>\nvar q=\"MARKERx\";</script></script></template></body></html>", dalfoxCtxTemplate},
		{"select-double-js-newline", "<html><body><select><script><!--<script>\nvar q=\"MARKERx\";</script></script></select></body></html>", dalfoxCtxSelect},
		{"frameset-double-js-newline", "<html><frameset><script><!--<script>\nvar q=\"MARKERx\";</script></script></frameset></html>", dalfoxCtxFrameset},
		{"script-single-escape-closes", `<html><body><script><!--</script><p>MARKERx</p></body></html>`, dalfoxCtxElement},
		{"script-double-escape-genuine-close", `<html><body><script><!--<script></script></script><p>MARKERx</p></body></html>`, dalfoxCtxElement},
		{"scriptx-not-opener-single-escape", `<html><body><script><!--<scriptx></script><p>MARKERx</p></body></html>`, dalfoxCtxElement},
		{"script-double-pattr-quoted", `<html><body><script><!--<script></script a="<script>"></script><p>MARKERx</p></script></body></html>`, dalfoxCtxScriptDoubleEscaped},
		{"script-double-pattr-unquoted", `<html><body><script><!--<script></script a=<script>></script><p>MARKERx</p></script></body></html>`, dalfoxCtxScriptDoubleEscaped},
		{"script-double-pattr-genuine-resume", `<html><body><script><!--<script></script a="<script>"></script><p>PRE</p></script><p>MARKERx</p></body></html>`, dalfoxCtxElement},
		{"script-double-pattr-note3", `<html><body><script><!--<script></script a="</script>"><p>MARKERx</p></body></html>`, dalfoxCtxElement},
		{"script-dashdash-exit", `<html><body><script><!-- x --><script></script><p>MARKERx</p></body></html>`, dalfoxCtxElement},
		{"script-double-dashdash-exit", `<html><body><script><!--<script> --></script><p>MARKERx</p></body></html>`, dalfoxCtxElement},
		{"script-genuine-close-attrs", `<html><body><script>var q=1;</script a=">"><p>MARKERx</p></body></html>`, dalfoxCtxElement},
		{"template-double-pattr", `<html><body><template><script><!--<script></script a="<script>"></script></template><p>MARKERx</script></template></body></html>`, dalfoxCtxTemplate},
		{"select-double-pattr", `<html><body><select><script><!--<script></script a="<script>"></script></select><p>MARKERx</script></select></body></html>`, dalfoxCtxSelect},
		{"script-double-bang-no-exit", `<html><body><script><!--<script> x --!></script><p>MARKERx</p></script></body></html>`, dalfoxCtxScriptDoubleEscaped},
		{"script-escaped-bang-no-exit", `<html><body><script><!-- --!><script></script><p>MARKERx</p></script></body></html>`, dalfoxCtxScriptDoubleEscaped},
		{"script-escaped-bang-in-jsstring", `<html><body><script><!-- --!><script>var q="MARKERx";</script></body></html>`, dalfoxCtxScriptDoubleEscaped},
		{"script-empty-comment-dash-shape", `<html><body><script><!---><script></script><p>MARKERx</p></script></body></html>`, dalfoxCtxScriptDoubleEscaped},
		{"template-double-escape", `<html><body><template><script><!--<script></script><p>MARKERx</p></script></template></body></html>`, dalfoxCtxTemplate},
		{"frameset-double-escape", `<html><frameset><script><!--<script></script><p>MARKERx</p></script></frameset></html>`, dalfoxCtxFrameset},
		{"select-double-escape", `<html><body><select><script><!--<script></script><p>MARKERx</p></script></select></body></html>`, dalfoxCtxSelect},
		// PR-B: a JS string inside a quoted handler attribute is
		// confirmable (subkind by inner quote); code position,
		// unquoted values, and handlers on inert opening tags stay
		// the retained candidate kind (or the container kind).
		{"event-inner-single", `<html><body><button onclick="show('MARKERx')">x</button></body></html>`, dalfoxCtxJSEventStrSingle},
		{"event-inner-double", `<html><body><button onclick='show("MARKERx")'>x</button></body></html>`, dalfoxCtxJSEventStrDouble},
		{"event-inner-backtick", "<html><body><button onclick=\"show(`MARKERx`)\">x</button></body></html>", dalfoxCtxJSEventStrBacktick},
		{"event-code-double", `<html><body><button onclick="var q=MARKERx">x</button></body></html>`, dalfoxCtxJSEvent},
		{"event-unquoted-jsstring", `<html><body><button onclick=show('MARKERx')>x</button></body></html>`, dalfoxCtxJSEvent},
		{"event-on-template-tag", `<html><body><template onclick="show('MARKERx')"></template></body></html>`, dalfoxCtxTemplate},
		{"event-on-select-tag", `<html><body><select onclick="show('MARKERx')"></select></body></html>`, dalfoxCtxSelect},
		// Fix round B1: only compiling handler attributes promote —
		// end-tag attributes are ignored, duplicates are dropped
		// (first wins), and unknown on* names never compile. The
		// uppercase pin verifies the classifier's lowercased prefix
		// (ONCLICK still promotes).
		{"event-endtag", `<html><body></button onclick="show('MARKERx')">x</button></body></html>`, dalfoxCtxJSEvent},
		{"event-duplicate-second", `<html><body><button onclick="show('x')" onclick="show('MARKERx')">x</button></body></html>`, dalfoxCtxJSEvent},
		{"event-onfoo-nonhandler", `<html><body><button onfoo="show('MARKERx')">x</button></body></html>`, dalfoxCtxJSEvent},
		{"event-uppercase-onclick", `<html><body><BUTTON ONCLICK="show('MARKERx')">x</BUTTON></body></html>`, dalfoxCtxJSEventStrSingle},
		// PR-C (P0-1): element-scoped handlers confirm only on a
		// dispatching element; wrong-element stays the retained
		// candidate kind (never silent). Fix round: animation
		// handlers additionally require <svg> ancestry (svg-depth
		// ≥1 at the tag; source animateMotion lowercases to
		// animatemotion in the harness), so bare animation elements
		// are candidate; onzoom is scoped to nothing (no current
		// dispatch evidence) and stays candidate everywhere,
		// <svg> included. Template ancestry still wins over svg.
		{"event-onbegin-button-wrong-element", `<html><body><button onbegin="show('MARKERx')">x</button></body></html>`, dalfoxCtxJSEvent},
		{"event-onend-button-wrong-element", `<html><body><button onend="show('MARKERx')">x</button></body></html>`, dalfoxCtxJSEvent},
		{"event-onrepeat-button-wrong-element", `<html><body><button onrepeat="show('MARKERx')">x</button></body></html>`, dalfoxCtxJSEvent},
		{"event-onbegin-svg-animate", `<html><body><svg><animate onbegin="show('MARKERx')"></animate></svg></body></html>`, dalfoxCtxJSEventStrSingle},
		{"event-onbegin-svg-animatemotion", `<html><body><svg><animateMotion onbegin="show('MARKERx')"></animateMotion></svg></body></html>`, dalfoxCtxJSEventStrSingle},
		{"event-onbegin-svg-set", `<html><body><svg><set onbegin="show('MARKERx')"></set></svg></body></html>`, dalfoxCtxJSEventStrSingle},
		{"event-onend-svg-animate", `<html><body><svg><animate onend="show('MARKERx')"></animate></svg></body></html>`, dalfoxCtxJSEventStrSingle},
		{"event-onrepeat-svg-animate", `<html><body><svg><animate onrepeat="show('MARKERx')"></animate></svg></body></html>`, dalfoxCtxJSEventStrSingle},
		{"event-onbegin-svg-uppercase-animate", `<html><body><SVG><ANIMATE ONBEGIN="show('MARKERx')"></ANIMATE></SVG></body></html>`, dalfoxCtxJSEventStrSingle},
		{"event-onbegin-bare-animate-no-svg", `<html><body><animate onbegin="show('MARKERx')"></animate></body></html>`, dalfoxCtxJSEvent},
		{"event-onbegin-bare-animatemotion-no-svg", `<html><body><animateMotion onbegin="show('MARKERx')"></animateMotion></body></html>`, dalfoxCtxJSEvent},
		{"event-onbegin-bare-set-no-svg", `<html><body><set onbegin="show('MARKERx')"></set></body></html>`, dalfoxCtxJSEvent},
		{"event-onbegin-animate-after-selfclosing-svg", `<html><body><svg/><animate onbegin="show('MARKERx')"></animate></body></html>`, dalfoxCtxJSEvent},
		{"event-onbegin-animate-after-closed-svg", `<html><body><svg></svg><animate onbegin="show('MARKERx')"></animate></body></html>`, dalfoxCtxJSEvent},
		{"event-onbegin-animate-nested-svg-one-close", `<html><body><svg><svg></svg><animate onbegin="show('MARKERx')"></animate></svg></body></html>`, dalfoxCtxJSEventStrSingle},
		{"event-onbegin-template-svg-animate", `<html><body><template><svg><animate onbegin="show('MARKERx')"></animate></svg></template></body></html>`, dalfoxCtxTemplate},
		{"event-onzoom-div-wrong-element", `<html><body><div onzoom="show('MARKERx')">x</div></body></html>`, dalfoxCtxJSEvent},
		{"event-onzoom-svg-no-dispatch-evidence", `<html><body><svg onzoom="show('MARKERx')"></svg></body></html>`, dalfoxCtxJSEvent},
		{"event-comment-in-string", `<html><body><button onclick="show('/*', 'MARKERx')">x</button></body></html>`, dalfoxCtxJSEventStrSingle},
		{"comment", `<html><!-- MARKERx --><p>hi</p></html>`, dalfoxCtxComment},
		{"script-src-nonnav", `<html><head><script src="MARKERx"></script></head></html>`, dalfoxCtxURLNonNav},
		{"title-rcdata", `<html><head><title>Results MARKERx</title></head></html>`, dalfoxCtxRCDATA},
		{"textarea-rcdata", `<html><body><textarea>MARKERx</textarea></body></html>`, dalfoxCtxRCDATA},
		{"title-attr-rcdata", `<html><head><title data-x="MARKERx">t</title></head></html>`, dalfoxCtxRCDATA},
		{"style-rawtext", `<html><head><style>.x{content:"MARKERx"}</style></head></html>`, dalfoxCtxRawText},
		{"plaintext-rawtext", `<html><body><plaintext>MARKERx</html>`, dalfoxCtxRawText},
		{"script-type-x-suffix", `<html><script type="text/javascriptx">var q="MARKERx";</script></html>`, dalfoxCtxScriptData},
		{"script-type-legacy-15", `<html><script type="text/javascript1.5">var q="MARKERx";</script></html>`, dalfoxCtxJSDouble},
		{"script-type-x-javascript", `<html><script type="application/x-javascript">var q="MARKERx";</script></html>`, dalfoxCtxJSDouble},
		{"script-type-parameterised", `<html><script type="text/javascript; charset=utf-8">var q="MARKERx";</script></html>`, dalfoxCtxJSDouble},
		{"template-content", `<html><body><template>MARKERx</template></body></html>`, dalfoxCtxTemplate},
		{"template-attr", `<html><body><template data-x="MARKERx"></template></body></html>`, dalfoxCtxTemplate},
		{"template-nested", `<html><body><template><template>MARKERx</template></template></body></html>`, dalfoxCtxTemplate},
		{"after-template-body", `<html><body><template>x</template><p>MARKERx</p></body></html>`, dalfoxCtxElement},
		{"select-content", `<html><body><select><option>MARKERx</option></select></body></html>`, dalfoxCtxSelect},
		{"select-attr", `<html><body><select data-x="MARKERx"><option>1</option></select></body></html>`, dalfoxCtxSelect},
		{"frameset-content", `<html><frameset><frame>MARKERx</frameset></html>`, dalfoxCtxFrameset},
		{"after-select-body", `<html><body><select><option>1</option></select><p>MARKERx</p></body></html>`, dalfoxCtxElement},
		{"quoted-gt-attr", `<html><body><input value="x>y MARKERx"></body></html>`, dalfoxCtxAttrDouble},
		{"attr-after-long-text-truncated", strings.Repeat("x", 500) + `<input value="MARKERx">`, dalfoxCtxUnknown},
		{"frameset-nested-content", `<html><frameset><frameset><frame></frameset>MARKERx</frameset></html>`, dalfoxCtxFrameset},
		{"after-outer-frameset-body", `<html><body><frameset><frameset></frameset></frameset><p>MARKERx</p></body></html>`, dalfoxCtxElement},
	}
	for _, c := range cases {
		if got := classifyDalfoxReflectionContext(strings.ToLower(c.body), "markerx"); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
	if got := classifyDalfoxReflectionContext("no marker", "markerx"); got != dalfoxCtxUnknown {
		t.Errorf("absent marker must be unknown, got %q", got)
	}
	// Truncated window (marker >400 bytes in) with no in-window tag
	// evidence: UNKNOWN candidate-only, even when the true region is
	// body text or a <title> whose opener fell outside the window.
	longText := strings.Repeat("x", 500) + " markerx"
	if got := classifyDalfoxReflectionContext(longText, "markerx"); got != dalfoxCtxUnknown {
		t.Errorf("truncated text-only prefix must be unknown, got %q", got)
	}
	longTitle := "<title>" + strings.Repeat("x", 500) + " markerx</title>"
	if got := classifyDalfoxReflectionContext(longTitle, "markerx"); got != dalfoxCtxUnknown {
		t.Errorf("opener outside window must be unknown, got %q", got)
	}
	longBody := "<p>" + strings.Repeat("x", 500) + " markerx</p>"
	if got := classifyDalfoxReflectionContext(longBody, "markerx"); got != dalfoxCtxUnknown {
		t.Errorf("closed tag outside window must not confirm element, got %q", got)
	}
	// B1 regressions: a stray closed tag INSIDE a truncated window
	// (inside a long <title>, JSON script island, or comment whose
	// opener is outside the window) must not promote to element.
	longTitleTag := "<title>" + strings.Repeat("x", 500) + "<b>markerx</title>"
	if got := classifyDalfoxReflectionContext(longTitleTag, "markerx"); got != dalfoxCtxUnknown {
		t.Errorf("long title with in-window <b> must be unknown, got %q", got)
	}
	longJSON := `<script type="application/json">` + strings.Repeat("x", 500) + "<b>markerx</script>"
	if got := classifyDalfoxReflectionContext(longJSON, "markerx"); got != dalfoxCtxUnknown {
		t.Errorf("long JSON script with in-window <b> must be unknown, got %q", got)
	}
	longComment := "<!--" + strings.Repeat("x", 500) + "<b>markerx-->"
	if got := classifyDalfoxReflectionContext(longComment, "markerx"); got != dalfoxCtxUnknown {
		t.Errorf("long comment with in-window <b> must be unknown, got %q", got)
	}
	// Genuine long body: even a real in-window <body> cannot promote
	// a truncated prefix — suffix-only scanning cannot rule out a
	// fake <body> inside a pre-window opaque region, so truncated
	// reflections are unknown without exception (recall limit).
	longRealBody := strings.Repeat("x", 500) + "<body>" + strings.Repeat("x", 100) + "markerx"
	if got := classifyDalfoxReflectionContext(longRealBody, "markerx"); got != dalfoxCtxUnknown {
		t.Errorf("truncated reflections must never confirm, even with in-window <body>, got %q", got)
	}
	// B1' fake-body variants: a fake <body>/<html> inside a truncated
	// opaque region (opener before the window) must not promote.
	fakeBody := []struct{ name, body string }{
		{"title+body", "<title>" + strings.Repeat("x", 500) + "<body>markerx</title>"},
		{"title+html", "<title>" + strings.Repeat("x", 500) + "<html>markerx</title>"},
		{"comment+body", "<!--" + strings.Repeat("x", 500) + "<body>markerx-->"},
		{"json-script+body", `<script type="application/json">` + strings.Repeat("x", 500) + "<body>markerx</script>"},
		{"attr-value+body", `<input value="` + strings.Repeat("x", 500) + "<body>markerx\">"},
		{"js-string+body", `<script>var q="` + strings.Repeat("x", 500) + "<body>markerx\";</script>"},
		{"template+body", "<template>" + strings.Repeat("x", 500) + "<body>markerx</template>"},
		{"select+body", "<select>" + strings.Repeat("x", 500) + "<body>markerx</select>"},
		{"style+body", "<style>" + strings.Repeat("x", 500) + "<body>markerx</style>"},
		{"textarea+body", "<textarea>" + strings.Repeat("x", 500) + "<body>markerx</textarea>"},
	}
	for _, c := range fakeBody {
		if got := classifyDalfoxReflectionContext(c.body, "markerx"); got != dalfoxCtxUnknown {
			t.Errorf("fake-body %s: got %q want unknown", c.name, got)
		}
	}
	// Window boundaries: idx==400 is fully scanned; idx==401 is not.
	if got := classifyDalfoxReflectionContext(strings.Repeat("x", 400)+"markerx", "markerx"); got != dalfoxCtxElement {
		t.Errorf("marker at exactly 400 must be fully-scanned element, got %q", got)
	}
	if got := classifyDalfoxReflectionContext(strings.Repeat("x", 401)+"markerx", "markerx"); got != dalfoxCtxUnknown {
		t.Errorf("marker at 401 with no body evidence must be unknown, got %q", got)
	}
}

// TestDalfoxScriptTypeDefensiveLowercase: callers pass lowercased
// bodies today, but the type check must not depend on that.
func TestDalfoxScriptTypeDefensiveLowercase(t *testing.T) {
	for _, tc := range []struct {
		v    string
		want bool
	}{
		{"TEXT/JAVASCRIPT", true},
		{"Text/JavaScript1.5", true},
		{"TEXT/JAVASCRIPTX", false},
		{"Module", true},
		{"APPLICATION/JSON", false},
	} {
		if got := dalfoxScriptTypeIsJS(map[string]string{"type": tc.v}); got != tc.want {
			t.Errorf("type %q: got %v want %v", tc.v, got, tc.want)
		}
	}
}

// TestScanJSStringQuoteExPins pins the fix-round B2 in-comment
// report (and that the scanJSStringQuote wrapper keeps its
// quote-only semantics): unterminated block comments and trailing
// line comments reaching the snippet end are in-comment; terminated
// comments and comment markers inside JS strings are not.
func TestScanJSStringQuoteExPins(t *testing.T) {
	cases := []struct {
		s         string
		wantQuote byte
		wantIn    bool
	}{
		{"var q=1;", 0, false},
		{`var q="x`, '"', false},
		{"/* x", 0, true},
		{"/* x */ var q=", 0, false},
		{"// x", 0, true},
		{"// x\nvar q=", 0, false},
		{"show('/*', '", '\'', false},
		{"show('x') /*", 0, true},
		{"var q='/*", '\'', false},
	}
	for _, c := range cases {
		q, in := scanJSStringQuoteEx(c.s)
		if q != c.wantQuote || in != c.wantIn {
			t.Errorf("scanJSStringQuoteEx(%q) = (%q,%v) want (%q,%v)", c.s, q, in, c.wantQuote, c.wantIn)
		}
		if got := scanJSStringQuote(c.s); got != c.wantQuote {
			t.Errorf("scanJSStringQuote(%q) = %q want %q (wrapper must not change quote semantics)", c.s, got, c.wantQuote)
		}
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
		{"rcdata context", true, dalfoxCtxRCDATA, 3, true, true, false},
		{"rawtext context", true, dalfoxCtxRawText, 3, true, true, false},
		{"script-data context", true, dalfoxCtxScriptData, 3, true, true, false},
		{"url-nonnav context", true, dalfoxCtxURLNonNav, 3, true, true, false},
		{"js-event context", true, dalfoxCtxJSEvent, 3, true, true, false},
		{"js-event-string-double context", true, dalfoxCtxJSEventStrDouble, 2, true, true, true},
		{"js-event-string-single context", true, dalfoxCtxJSEventStrSingle, 2, true, true, true},
		{"js-event-string-backtick context", true, dalfoxCtxJSEventStrBacktick, 2, true, true, true},
		{"script-double-js-double context", true, dalfoxCtxScriptDoubleJSDouble, 2, true, true, true},
		{"script-double-js-single context", true, dalfoxCtxScriptDoubleJSSingle, 2, true, true, true},
		{"script-double-code context", true, dalfoxCtxScriptDoubleCode, 2, true, true, true},
		{"tag context", true, dalfoxCtxTag, 3, true, true, false},
		{"template context", true, dalfoxCtxTemplate, 3, true, true, false},
		{"select context", true, dalfoxCtxSelect, 3, true, true, false},
		{"frameset context", true, dalfoxCtxFrameset, 3, true, true, false},
		{"script-double-escaped context", true, dalfoxCtxScriptDoubleEscaped, 3, true, true, false},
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
		{dalfoxCtxScript, ";alert(1);//tok-p", "</script><svg/onload=alert(1)>tok-s"},
	}
	for _, c := range cases {
		probes, ok := dalfoxProbesForContext(c.ctx, tokenFor)
		if !ok {
			t.Fatalf("%s: no probes", c.ctx)
		}
		// Script-raw's code primary has no percent-encodable markup,
		// so no double-encoded probe is emitted for it (3 probes).
		wantLen := 4
		if c.ctx == dalfoxCtxScript {
			wantLen = 3
		}
		if len(probes) != wantLen {
			t.Fatalf("%s: want %d probes, got %d", c.ctx, wantLen, len(probes))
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
		if len(probes) == 4 {
			if probes[3].Role != "double-encoded" || probes[3].detect != probes[0].detect {
				t.Errorf("%s double-encoded probe wrong: %+v", c.ctx, probes[3])
			}
			if !strings.Contains(probes[3].Payload, "%2") && !strings.Contains(probes[3].Payload, "%3") {
				t.Errorf("%s double-encoded payload not percent-encoded: %q", c.ctx, probes[3].Payload)
			}
		}
	}
	for _, ctx := range []string{dalfoxCtxComment, dalfoxCtxUnknown, dalfoxCtxTag, dalfoxCtxRCDATA, dalfoxCtxRawText, dalfoxCtxScriptData, dalfoxCtxURLNonNav, dalfoxCtxJSEvent, dalfoxCtxTemplate, dalfoxCtxSelect, dalfoxCtxFrameset, dalfoxCtxScriptDoubleEscaped} {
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
	// Role-aware allowed contexts: script-raw primary counts only in
	// raw script code; its breakout second/variant also count when
	// the token lands in element content after </script>. The
	// JS-string breakout second likewise counts post-breakout.
	scriptProbes, _ := dalfoxProbesForContext(dalfoxCtxScript, tokenFor)
	if len(scriptProbes[0].allowed) != 1 || scriptProbes[0].allowed[0] != dalfoxCtxScript {
		t.Errorf("script-raw primary must count only in script context, got %v", scriptProbes[0].allowed)
	}
	hasElement := func(p dalfoxProbe) bool {
		for _, a := range p.allowed {
			if a == dalfoxCtxElement {
				return true
			}
		}
		return false
	}
	if !hasElement(scriptProbes[1]) || !hasElement(scriptProbes[2]) {
		t.Errorf("script breakouts must count post-breakout element tokens: %+v", scriptProbes)
	}
	jsProbes, _ := dalfoxProbesForContext(dalfoxCtxJSDouble, tokenFor)
	if !hasElement(jsProbes[1]) {
		t.Errorf("js-string breakout second must count post-breakout element, got %v", jsProbes[1].allowed)
	}
	if hasElement(jsProbes[0]) {
		t.Errorf("js-string primary must not count element tokens, got %v", jsProbes[0].allowed)
	}
}

// TestDalfoxProbesForContextPromotedFamilies pins the PR-B probe
// shapes: JS-only breakouts appropriate to the inner JS string
// quote (no markup/script breakout — unsound inside a handler
// attribute and in double-escaped script content), counting only
// in the promoted subkind, plus the JS-escaped control and its
// parity-aware clean check.
func TestDalfoxProbesForContextPromotedFamilies(t *testing.T) {
	tokenFor := func(role string) string { return "tok-" + role[:1] }
	cases := []struct {
		ctx        string
		wantPfx    string
		wantSecond string
		wantLen    int
	}{
		{dalfoxCtxJSEventStrSingle, `';alert(1);//tok-p`, `'-alert(1)-'tok-s`, 4},
		{dalfoxCtxJSEventStrDouble, `";alert(1);//tok-p`, `"-alert(1)-"tok-s`, 4},
		{dalfoxCtxJSEventStrBacktick, "`;alert(1);//tok-p", "`-alert(1)-`tok-s", 4},
		{dalfoxCtxScriptDoubleJSDouble, `";alert(1);//tok-p`, `"-alert(1)-"tok-s`, 4},
		{dalfoxCtxScriptDoubleJSSingle, `';alert(1);//tok-p`, `'-alert(1)-'tok-s`, 4},
		{dalfoxCtxScriptDoubleJSBacktick, "`;alert(1);//tok-p", "`-alert(1)-`tok-s", 4},
		{dalfoxCtxScriptDoubleCode, ";alert(1);//tok-p", "\nalert(1);//tok-s", 3},
	}
	for _, c := range cases {
		probes, ok := dalfoxProbesForContext(c.ctx, tokenFor)
		if !ok {
			t.Fatalf("%s: no probes", c.ctx)
		}
		if len(probes) != c.wantLen {
			t.Fatalf("%s: want %d probes, got %d (%+v)", c.ctx, c.wantLen, len(probes), probes)
		}
		if probes[0].Payload != c.wantPfx || probes[1].Payload != c.wantSecond {
			t.Errorf("%s: primary/second = %q / %q", c.ctx, probes[0].Payload, probes[1].Payload)
		}
		for _, p := range probes {
			if strings.Contains(strings.ToLower(p.Payload), "</script>") || strings.Contains(strings.ToLower(p.Payload), "<svg") {
				t.Errorf("%s: %s payload must be JS-only (no markup breakout): %q", c.ctx, p.Name, p.Payload)
			}
			if len(p.allowed) != 1 || p.allowed[0] != c.ctx {
				t.Errorf("%s: %s must count only in its promoted subkind, got %v", c.ctx, p.Name, p.allowed)
			}
		}
	}
	// Handler control: backslash-escaped-quote variant of the
	// primary (retaining the primary token), not entity-encoded.
	probes, _ := dalfoxProbesForContext(dalfoxCtxJSEventStrSingle, tokenFor)
	primary := probes[0]
	ctlTokenFor := func(role string) string { return "tok-" + role }
	if got := dalfoxControlValue(dalfoxCtxJSEventStrSingle, primary, ctlTokenFor); got != "\\"+primary.Payload {
		t.Errorf("handler control must be backslash-escaped primary: got %q want %q", got, "\\"+primary.Payload)
	}
	if dalfoxControlIsInert(dalfoxCtxJSEventStrSingle, primary) {
		t.Errorf("handler JS-escaped control must not report inert")
	}
	// Parity-aware clean check: one preceding backslash (the
	// control's own escape on a raw sink) is inert; two (a
	// JS-escaping sink adds its own) is a raw breakout.
	rawBody := `<button onclick="show('\` + primary.detect + `')">`
	escBody := `<button onclick="show('\\` + primary.detect + `')">`
	if dalfoxControlReflectedRaw(rawBody, dalfoxCtxJSEventStrSingle, primary) {
		t.Errorf("single-backslash (JS-escaped) control occurrence must be clean")
	}
	if !dalfoxControlReflectedRaw(escBody, dalfoxCtxJSEventStrSingle, primary) {
		t.Errorf("double-backslash control occurrence (JS-escaping sink) must fail the control")
	}
	if !dalfoxControlReflectedRaw(rawBody, dalfoxCtxElement, primary) {
		t.Errorf("generic contexts must keep plain substring control semantics")
	}
	// Double-escaped JS-string control stays the entity-encoded
	// primary (script data is not entity-decoded by browsers).
	dprobes, _ := dalfoxProbesForContext(dalfoxCtxScriptDoubleJSDouble, tokenFor)
	if got := dalfoxControlValue(dalfoxCtxScriptDoubleJSDouble, dprobes[0], ctlTokenFor); !strings.HasPrefix(got, "&quot;;alert(1);") {
		t.Errorf("double-escape JS control must be entity-encoded primary, got %q", got)
	}
}

func TestDalfoxMaxTargetsProfiles(t *testing.T) {
	if got := dalfoxMaxTargets(models.ProfileAdvanced, 0); got != 10 {
		t.Errorf("advanced targets: got %d want 10", got)
	}
	if got := dalfoxMaxTargets(models.ProfileUltra, 0); got != 25 {
		t.Errorf("ultra targets: got %d want 25", got)
	}
	if got := dalfoxMaxTargets(models.ProfileDeep, 0); got != 25 {
		t.Errorf("deep targets: got %d want 25", got)
	}
	if got := dalfoxMaxTargets(models.ProfileUltra, 3); got != 3 {
		t.Errorf("override must win: got %d want 3", got)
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
		case "/title":
			_, _ = w.Write([]byte(`<html><head><title>Results for ` + q + `</title></head><body>x</body></html>`))
		case "/textarea":
			_, _ = w.Write([]byte(`<html><body><textarea>` + q + `</textarea></body></html>`))
		case "/img-src":
			_, _ = w.Write([]byte(`<html><body><img src="` + q + `"></body></html>`))
		case "/script-src":
			_, _ = w.Write([]byte(`<html><body><script src="` + q + `"></script></body></html>`))
		case "/script-json":
			_, _ = w.Write([]byte(`<html><body><script type="application/json">{"q":"` + q + `"}</script></body></html>`))
		case "/event-handler":
			_, _ = w.Write([]byte(`<html><body><button onclick="show('` + q + `')">x</button></body></html>`))
		case "/event-handler-single-attr":
			_, _ = w.Write([]byte(`<html><body><button onclick='show("` + q + `")'>x</button></body></html>`))
		case "/event-handler-code":
			_, _ = w.Write([]byte(`<html><body><button onclick="` + q + `">x</button></body></html>`))
		case "/event-handler-unquoted":
			_, _ = w.Write([]byte(`<html><body><button onclick=show('` + q + `')>x</button></body></html>`))
		case "/event-handler-endtag":
			_, _ = w.Write([]byte(`<html><body></button onclick="show('` + q + `')">x</button></body></html>`))
		case "/event-handler-duplicate":
			_, _ = w.Write([]byte(`<html><body><button onclick="show('x')" onclick="show('` + q + `')">x</button></body></html>`))
		case "/event-handler-onfoo":
			_, _ = w.Write([]byte(`<html><body><button onfoo="show('` + q + `')">x</button></body></html>`))
		// PR-C (P0-1) element×event sinks: scoped handlers on a
		// wrong element — or, for animation handlers, without
		// <svg> ancestry (bare-animate) — stay candidate; onbegin
		// on <animate> inside <svg> confirms (JS-string single
		// inside a double-quoted attribute).
		case "/event-handler-onbegin-button":
			_, _ = w.Write([]byte(`<html><body><button onbegin="show('` + q + `')">x</button></body></html>`))
		case "/event-handler-onbegin-animate":
			_, _ = w.Write([]byte(`<html><body><svg><animate onbegin="show('` + q + `')"></animate></svg></body></html>`))
		case "/event-handler-onbegin-bare-animate":
			// Fix round: bare <animate> (no <svg> ancestor) is an
			// unknown HTML element — candidate, never confirmed.
			_, _ = w.Write([]byte(`<html><body><animate onbegin="show('` + q + `')"></animate></body></html>`))
		case "/event-handler-onzoom-div":
			_, _ = w.Write([]byte(`<html><body><div onzoom="show('` + q + `')">x</div></body></html>`))
		case "/script-raw":
			_, _ = w.Write([]byte(`<html><body><script>var q=` + q + `;</script></body></html>`))
		case "/quoted-gt":
			_, _ = w.Write([]byte(`<html><body><input value="x>y ` + q + `"></body></html>`))
		case "/long-title":
			_, _ = w.Write([]byte(`<html><head><title>` + strings.Repeat("x", 500) + q + `</title></head></html>`))
		case "/long-title-tag":
			_, _ = w.Write([]byte(`<html><head><title>` + strings.Repeat("x", 500) + `<b>` + q + `</title></head></html>`))
		case "/long-json":
			_, _ = w.Write([]byte(`<html><body><script type="application/json">` + strings.Repeat("x", 500) + `<b>` + q + `</script></body></html>`))
		case "/template":
			_, _ = w.Write([]byte(`<html><body><template>` + q + `</template></body></html>`))
		case "/template-attr":
			_, _ = w.Write([]byte(`<html><body><template data-x="` + q + `">x</template></body></html>`))
		case "/select":
			_, _ = w.Write([]byte(`<html><body><select><option>` + q + `</option></select></body></html>`))
		case "/long-body":
			_, _ = w.Write([]byte(strings.Repeat("x", 500) + `<body><p>` + q + `</p></body>`))
		case "/long-title-fake-body":
			_, _ = w.Write([]byte(`<html><head><title>` + strings.Repeat("x", 500) + `<body>` + q + `</title></head></html>`))
		case "/long-comment-fake-body":
			_, _ = w.Write([]byte(`<html><body><!--` + strings.Repeat("x", 500) + `<body>` + q + `--></body></html>`))
		case "/long-attr-fake-body":
			_, _ = w.Write([]byte(`<html><body><input value="` + strings.Repeat("x", 500) + `<body>` + q + `"></body></html>`))
		case "/frameset-nested":
			_, _ = w.Write([]byte(`<html><frameset><frameset><frame></frameset>` + q + `</frameset></html>`))
		case "/script-double-escape":
			_, _ = w.Write([]byte(`<html><body><script><!--<script></script><p>` + q + `</p></script></body></html>`))
		case "/script-double-js":
			_, _ = w.Write([]byte("<html><body><script><!--<script>\nvar q=\"" + q + "\";</script></script></body></html>"))
		case "/script-double-js-sameline":
			_, _ = w.Write([]byte(`<html><body><script><!--<script>var q="` + q + `";</script></script></body></html>`))
		case "/script-double-code":
			_, _ = w.Write([]byte("<html><body><script><!--<script>\nvar q=" + q + ";</script></script></body></html>"))
		case "/script-double-code-comment":
			_, _ = w.Write([]byte("<html><body><script><!--<script>\n/* var q=" + q + "; */</script></script></body></html>"))
		case "/template-double-js-newline":
			_, _ = w.Write([]byte("<html><body><template><script><!--<script>\nvar q=\"" + q + "\";</script></script></template></body></html>"))
		case "/template-double-escape":
			_, _ = w.Write([]byte(`<html><body><template><script><!--<script></script><p>` + q + `</p></script></template></body></html>`))
		case "/frameset-double-escape":
			_, _ = w.Write([]byte(`<html><frameset><script><!--<script></script><p>` + q + `</p></script></frameset></html>`))
		case "/script-single-escape":
			_, _ = w.Write([]byte(`<html><body><script><!--</script><p>` + q + `</p></body></html>`))
		case "/script-double-pattr":
			_, _ = w.Write([]byte(`<html><body><script><!--<script></script a="<script>"></script><p>` + q + `</p></script></body></html>`))
		case "/template-double-pattr":
			_, _ = w.Write([]byte(`<html><body><template><script><!--<script></script a="<script>"></script></template><p>` + q + `</p></script></template></body></html>`))
		case "/select-double-pattr":
			_, _ = w.Write([]byte(`<html><body><select><script><!--<script></script a="<script>"></script></select><p>` + q + `</p></script></select></body></html>`))
		case "/script-double-bang":
			_, _ = w.Write([]byte(`<html><body><script><!--<script> x --!></script><p>` + q + `</p></script></body></html>`))
		case "/script-escaped-bang":
			_, _ = w.Write([]byte(`<html><body><script><!-- --!><script></script><p>` + q + `</p></script></body></html>`))
		// Fabrication-farm shapes (fabrication_farm_test.go): lookalike
		// closers inside inert regions precede the marker, which stays
		// inside that region — honouring the fake closer would wrongly
		// promote the marker to element content.
		case "/farm-comment-fake-close":
			_, _ = w.Write([]byte(`<html><body><!-- </script> <p>` + q + `</p> --></body></html>`))
		case "/farm-attr-fake-close-script":
			_, _ = w.Write([]byte(`<html><body><script type="text/plain" data-x="</script>">` + q + `</script></body></html>`))
		case "/farm-title-attr-fake-close":
			_, _ = w.Write([]byte(`<html><head><title data-x="</script> ` + q + `">t</title></head><body>x</body></html>`))
		case "/farm-textplain-double-escape":
			_, _ = w.Write([]byte(`<html><body><script type="text/plain"><!--<script></script><p>` + q + `</p></script></body></html>`))
		case "/farm-long-json-fake-body-close":
			_, _ = w.Write([]byte(`<html><body><script type="application/json">` + strings.Repeat("x", 500) + `</script><body></body><p>` + q + `</p></body></html>`))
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
	// PR-B promotions join the confirmed suite: /event-handler
	// (JS string in a quoted onclick — moved here from the
	// candidate-only suite), its single-quoted-attribute variant,
	// and double-escaped script JS-string/code positions after a
	// newline past the "<!--" JS-comment line.
	// PR-C: /event-handler-onbegin-animate joins the confirmed
	// suite (scoped handler on its dispatching element).
	for _, path := range []string{"/search?q=anpu", "/xss-attr?q=anpu", "/xss-js?q=anpu", "/xss-url?q=anpu", "/event-handler?q=anpu", "/event-handler-single-attr?q=anpu", "/event-handler-onbegin-animate?q=anpu", "/script-double-js?q=anpu", "/script-double-code?q=anpu"} {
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
	if !strings.Contains(f.Evidence.Observed, "distinct-payload corroboration incomplete") {
		t.Fatalf("candidate evidence must record incomplete corroboration: %q", f.Evidence.Observed)
	}
}

// TestDalfoxEmbeddedCandidateOnlySinks is the false-confirmation
// regression suite: sinks whose reflection position never executes
// injected markup/JS/URL must never produce a CONFIRMED finding,
// however faithfully they reflect every probe.
func TestDalfoxEmbeddedCandidateOnlySinks(t *testing.T) {
	for _, path := range []string{
		"/title?q=anpu",
		"/textarea?q=anpu",
		"/img-src?q=anpu",
		"/script-src?q=anpu",
		"/script-json?q=anpu",
		// PR-B retained candidates: handler JS code position and
		// unquoted handler values never confirm (the JS-string
		// handler shape moved to the confirmed suite above).
		"/event-handler-code?q=anpu",
		"/event-handler-unquoted?q=anpu",
		// Fix round B1/B2 non-compiling/inert shapes: end-tag and
		// duplicate handler attributes and unknown on* names never
		// compile; a JS-comment reflection in double-escaped code
		// position is inert text. All stay exactly one candidate.
		"/event-handler-endtag?q=anpu",
		"/event-handler-duplicate?q=anpu",
		"/event-handler-onfoo?q=anpu",
		// PR-C (P0-1): scoped handlers on wrong elements
		// (onbegin on a button never dispatches; onzoom on a
		// div likewise) stay exactly one candidate, never
		// confirmed, never silent. Fix round: a bare <animate>
		// onbegin with no <svg> ancestor is likewise candidate.
		"/event-handler-onbegin-button?q=anpu",
		"/event-handler-onbegin-bare-animate?q=anpu",
		"/event-handler-onzoom-div?q=anpu",
		"/script-double-code-comment?q=anpu",
		"/long-title?q=anpu",
		"/long-title-tag?q=anpu",
		"/long-json?q=anpu",
		"/template?q=anpu",
		"/template-attr?q=anpu",
		"/select?q=anpu",
		"/long-title-fake-body?q=anpu",
		"/long-comment-fake-body?q=anpu",
		"/long-attr-fake-body?q=anpu",
		"/frameset-nested?q=anpu",
		"/script-double-escape?q=anpu",
		"/script-double-js-sameline?q=anpu",
		"/template-double-js-newline?q=anpu",
		"/template-double-escape?q=anpu",
		"/frameset-double-escape?q=anpu",
		"/script-double-pattr?q=anpu",
		"/template-double-pattr?q=anpu",
		"/select-double-pattr?q=anpu",
		"/script-double-bang?q=anpu",
		"/script-escaped-bang?q=anpu",
	} {
		t.Run(path, func(t *testing.T) {
			srv := httptest.NewServer(reflectiveHandler(nil))
			defer srv.Close()
			findings := runDalfoxEmbedded(t, srv.URL, path)
			// Strengthened per review: every candidate-only sink
			// reflects the fallback probe, so each must emit exactly
			// one Medium/Medium candidate (never confirmed, never
			// High/High, never silent).
			if len(findings) != 1 {
				t.Fatalf("%s: expected exactly one candidate finding, got %+v", path, findings)
			}
			f := findings[0]
			if strings.Contains(f.Title, "Reflected XSS confirmed") {
				t.Fatalf("%s: candidate-only sink fabricated a CONFIRMED finding: %+v", path, f)
			}
			if !strings.Contains(f.Title, "candidate") {
				t.Fatalf("%s: expected candidate title, got %q", path, f.Title)
			}
			if f.Severity != models.SeverityMedium || f.Confidence != models.ConfidenceMedium {
				t.Fatalf("%s: candidate must be Medium/Medium, got %s/%s", path, f.Severity, f.Confidence)
			}
			if f.Source != models.SourceDalfox {
				t.Fatalf("%s: candidate must come from the dalfox embedded stage, got source %q", path, f.Source)
			}
		})
	}
}

// TestDalfoxEmbeddedTruncatedLongBodyStaysCandidate is the B1'
// rework of the old positive control: that test was unsound — its
// sink (500 bytes of text, then <body>) is locally indistinguishable
// from a fake <body> inside a pre-window opaque region. Truncated
// reflections now never confirm, so this sink must stay candidate.
func TestDalfoxEmbeddedTruncatedLongBodyStaysCandidate(t *testing.T) {
	srv := httptest.NewServer(reflectiveHandler(nil))
	defer srv.Close()
	findings := runDalfoxEmbedded(t, srv.URL, "/long-body?q=anpu")
	if len(findings) != 1 {
		t.Fatalf("truncated long-body sink must emit exactly one candidate, got %+v", findings)
	}
	f := findings[0]
	if strings.Contains(f.Title, "Reflected XSS confirmed") {
		t.Fatalf("truncated long-body sink fabricated a CONFIRMED finding: %+v", f)
	}
	if f.Severity != models.SeverityMedium || f.Confidence != models.ConfidenceMedium {
		t.Fatalf("truncated long-body candidate must be Medium/Medium, got %s/%s", f.Severity, f.Confidence)
	}
}

// TestDalfoxEmbeddedSingleEscapeStillConfirms is the positive
// control against over-suppression: in single-escaped state the
// first </script> genuinely closes the element, so body reflection
// after it confirms as element-content.
func TestDalfoxEmbeddedSingleEscapeStillConfirms(t *testing.T) {
	srv := httptest.NewServer(reflectiveHandler(nil))
	defer srv.Close()
	findings := runDalfoxEmbedded(t, srv.URL, "/script-single-escape?q=anpu")
	var confirmed *models.Finding
	for i := range findings {
		if strings.Contains(findings[i].Title, "Reflected XSS confirmed") {
			confirmed = &findings[i]
		}
	}
	if confirmed == nil {
		t.Fatalf("single-escape sink must still confirm as element, got %+v", findings)
	}
	if confirmed.Severity != models.SeverityHigh || confirmed.Confidence != models.ConfidenceHigh {
		t.Fatalf("single-escape confirmation must be High/High, got %s/%s", confirmed.Severity, confirmed.Confidence)
	}
	if !strings.Contains(confirmed.Evidence.Observed, dalfoxCtxElement+" context") {
		t.Fatalf("single-escape confirmation must be element-content tier: %q", confirmed.Evidence.Observed)
	}
}

// TestDalfoxEmbeddedQuotedGtAttrSink: a '>' inside a quoted attribute
// value must not flip classification to element-content. The sink
// legitimately confirms as ATTRIBUTE only if the breakout probes
// genuinely close the attribute; an element-confirmed finding here
// would be the fabricated-confirmation defect.
func TestDalfoxEmbeddedQuotedGtAttrSink(t *testing.T) {
	srv := httptest.NewServer(reflectiveHandler(nil))
	defer srv.Close()
	findings := runDalfoxEmbedded(t, srv.URL, "/quoted-gt?q=anpu")
	for _, f := range findings {
		if strings.Contains(f.Title, "Reflected XSS confirmed") &&
			!strings.Contains(f.Evidence.Observed, dalfoxCtxAttrDouble+" context") {
			t.Fatalf("quoted-> sink must not confirm as element-content: %+v", f)
		}
	}
}

// TestDalfoxEmbeddedScriptRawConfirms: raw JS code position confirms
// via the repaired role-aware matrix (code-alert primary in script
// context + script-breakout second counted post-breakout).
func TestDalfoxEmbeddedScriptRawConfirms(t *testing.T) {
	srv := httptest.NewServer(reflectiveHandler(nil))
	defer srv.Close()
	findings := runDalfoxEmbedded(t, srv.URL, "/script-raw?q=anpu")
	var confirmed *models.Finding
	for i := range findings {
		if strings.Contains(findings[i].Title, "Reflected XSS confirmed") {
			confirmed = &findings[i]
		}
	}
	if confirmed == nil {
		t.Fatalf("script-raw sink must confirm via repaired roles, got %+v", findings)
	}
	if !strings.Contains(confirmed.Evidence.Observed, "primary:code-alert") ||
		!strings.Contains(confirmed.Evidence.Observed, "second:script-breakout-svg") {
		t.Fatalf("script-raw evidence must name counted roles: %q", confirmed.Evidence.Observed)
	}
}

// TestDalfoxEmbeddedJSStringEvidenceRoles: the JS-string fixture
// confirmation counts the script-breakout second probe (post-breakout
// token) among its distinct payloads; evidence must say so.
func TestDalfoxEmbeddedJSStringEvidenceRoles(t *testing.T) {
	srv := httptest.NewServer(reflectiveHandler(nil))
	defer srv.Close()
	findings := runDalfoxEmbedded(t, srv.URL, "/xss-js?q=anpu")
	var confirmed *models.Finding
	for i := range findings {
		if strings.Contains(findings[i].Title, "Reflected XSS confirmed") {
			confirmed = &findings[i]
		}
	}
	if confirmed == nil {
		t.Fatalf("expected confirmed JS-string finding, got %+v", findings)
	}
	if !strings.Contains(confirmed.Evidence.Observed, "second:script-breakout-svg") {
		t.Fatalf("JS evidence must count breakout second role: %q", confirmed.Evidence.Observed)
	}
}

// TestDalfoxEmbeddedPanicRecoveryPerParam: a nil Target panics inside
// the per-parameter unit (finding construction dereferences it); the
// stage must recover per parameter, preserve its (empty) results,
// warn, and never propagate the panic.
func TestDalfoxEmbeddedPanicRecoveryPerParam(t *testing.T) {
	srv := httptest.NewServer(reflectiveHandler(nil))
	defer srv.Close()
	ledger := anpuhttp.NewLedger(100000)
	ledger.SetCap("Dalfox", 180)
	sc := &scanner.ScanContext{
		Target:     nil,
		Ledger:     ledger,
		StageLabel: "Dalfox",
		Config:     models.ScanConfig{Target: srv.URL, Profile: models.ProfileAdvanced},
		Endpoints:  []models.Endpoint{{URL: srv.URL + "/search?q=anpu&r=anpu", Category: models.EndpointPage}},
	}
	s := NewDalfoxScannerWithClient(anpuhttp.NewClientWithLocalNetworkAllowed(true))
	s.BinaryPath = filepath.Join(t.TempDir(), "dalfox-nonexistent")
	res, err := s.Run(context.Background(), sc)
	if err != nil {
		t.Fatalf("Run must recover per-parameter panics, got err %v", err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("panicking units must yield no findings, got %+v", res.Findings)
	}
	warned := false
	for _, w := range res.Warnings {
		if strings.Contains(w, "skipped after panic") {
			warned = true
		}
	}
	if !warned {
		t.Fatalf("expected per-parameter panic warnings, got %v", res.Warnings)
	}
}
