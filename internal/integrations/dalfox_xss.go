// Package integrations — dalfox_xss.go: embedded reflected-XSS
// corroboration for the dalfox fallback (internal/integrations/dalfox.go).
//
// Corroboration contract (CONFIRMED tier):
//
// A finding is CONFIRMED (High severity / High confidence, no
// needs-review bundle — the tier internal/scoring's confirmedForGrade
// lets drive the aggregate grade) only when ALL of these hold for one
// parameter:
//
//  1. Baseline: a benign unique marker value reflects verbatim and its
//     reflection context is classified as CONFIRMABLE (see the context
//     table below; classification requires positive in-window evidence).
//  2. Probes: at least two DISTINCT context-appropriate payloads from
//     the family for that context reflect unencoded in the expected
//     context. Distinctness is by probe role (primary / second /
//     variant / double-encoded): a different construction (e.g. a
//     script-breakout probe) is a stronger second signal than a
//     case/whitespace variant of the primary breakout, and the
//     finding evidence records exactly which role:name probes counted.
//  3. Control: an encoded/neutralized variant of the primary payload
//     was actually requested and its response does NOT contain any
//     reflected probe payload raw-as-executable. Per family: the
//     HTML-entity encoded primary (or an inert marker/URL where the
//     primary carries no markup to encode), except event-handler
//     JS-string contexts (PR-B), where browsers entity-decode the
//     handler attribute value before compiling it as JS (HTML
//     attribute-value states decode character references before the
//     event-handler content attribute is compiled), so an entity
//     control would NOT neutralize there. Their control is the
//     backslash-escaped-quote variant of the primary (e.g.
//     \');alert(1);//…), which stays inside the JS string under JS
//     parsing regardless of entity decoding; its clean check is
//     parity-aware (a primary occurrence preceded by an odd number
//     of backslashes is JS-escaped/inert, an even number is a raw
//     breakout — so a JS-escaping sink, whose own backslash plus the
//     control's makes an even count, fails the control).
//
// Anything weaker — a single reflected payload, a reflected baseline
// with no probe, a missing/failed control, a candidate-only or
// unclassifiable context — stays a CANDIDATE (Medium/Medium; candidate
// titles and tier are identical to the pre-corroboration embedded-dalfox
// findings) or produces no finding. Single-payload reflection therefore
// never drives the grade on its own. The candidate-only fallback path
// sends one generic markup payload; that fallback can only ever produce
// a candidate, never a confirmation.
//
// Context classification is deliberately dependency-free: it scans up
// to 400 bytes before the first marker occurrence with a quote-aware
// tag scanner. CONFIRMABLE contexts (confirmation possible):
//
//   - element-content: entered body text on a FULLY SCANNED prefix
//     (marker offset ≤ 400 bytes, so the scan starts at the document
//     start and reaching text mode proves no opener is unclosed).
//     A TRUNCATED prefix (marker offset > 400 bytes) is ALWAYS
//     unknown/candidate-only, without exception: suffix-only
//     classification cannot distinguish real tags from lookalike text
//     inside an opaque region (title/comment/script-data/attribute
//     value/JS string/template/select/style/textarea) whose opener
//     precedes the window, so NO in-window evidence — not <body>,
//     not <html>, not any closed tag — can soundly promote a
//     truncated reflection. (Recall limit on large pages: genuine
//     reflections deep in a page stay candidates.)
//   - attribute-{double,single,unquoted}: inside a generic attribute
//     value, found by the in-tag scan in-window.
//   - url-attribute-{double,single,unquoted}: ONLY the navigational
//     allowlist pairs a[href], area[href], form[action],
//     button[formaction], input[formaction].
//   - js-string-{double,single,backtick} and script (raw JS code):
//     inside a <script> in-window whose type is absent/empty, a
//     JavaScript MIME type, or module.
//   - js-event-string-{double,single,backtick} (PR-B): inside a JS
//     string literal within a double- or single-quoted event-handler
//     attribute value (on*), on an ordinary element (not a
//     template/select/frameset/script/RCDATA/raw-text opening tag —
//     those keep their candidate kinds below), found by the in-tag
//     scan; the inner JS string quote is tracked with
//     scanJSStringQuote against the attribute value prefix. The
//     attribute must be one browsers actually compile (fix round):
//     a known event-handler name (dalfoxKnownEventHandlerAttrs —
//     arbitrary on* names never compile), its first occurrence in
//     the tag (duplicates are dropped, first wins), on a start tag
//     (end-tag attributes are ignored). Events need interaction
//     (a click), like the navigational-URL javascript: precedent,
//     which is also confirmable. PR-C element×event gate (P0-1
//     fix): the whitelist splits into GLOBAL handlers, which
//     dispatch on (effectively) all HTML elements and confirm
//     exactly as before (the bulk of the whitelist — onclick,
//     onerror, onmouseover, onload, media events, etc.; existing
//     contract retained), and ELEMENT-SCOPED handlers
//     (dalfoxScopedHandlerElements), which confirm ONLY on an
//     element that can dispatch that event. The SVG animation
//     handlers (onbegin/onend/onrepeat) additionally require
//     <svg> ancestry — a bare <animate> in HTML body is an unknown
//     element and never dispatches — counted as svg-depth ≥1 at
//     the tag in the prefix scan (a self-closing <svg/> does not
//     count; see dalfoxScopedHandlerElements and the Limits note
//     on the approximation). onzoom is scoped to NO element: it
//     stays candidate on every element, <svg> included, because
//     no current dispatch evidence exists for it. A scoped
//     handler on any other element (or without the required
//     ancestry) keeps the retained candidate kind
//     (dalfoxCtxJSEvent) — never silent, never no-finding (explicit
//     ruling: do not repeat the candidate→no-finding pattern). Other
//     interface-specific handlers (media/form-associated events and
//     the onload/onerror class) stay name-only/global in this PR:
//     that is a deliberate accepted residual, documented here and in
//     docs/scanners.md, not a silent extension of the scoped set.
//   - script-double-escaped-js-{double,single,backtick} and
//     script-double-escaped-code (PR-B): inside a JS-typed <script>
//     in plain body context (template/select/frameset ancestors win
//     earlier with their candidate kinds) where ALL hold: (i) the
//     HTML tokenizer state at the marker is script-data
//     double-escaped (WHATWG HTML §13.2.5 tokenizer states: script
//     data --"<!--"--> script-data-escaped; escaped --"<script>"-->
//     double-escaped; double-escaped --"</script>"--> back to
//     escaped, NOT an element close; escaped --"</script>"--> emits
//     the end tag; "-->" in escaped/double-escaped dash-dash states
//     exits to script data), (ii) a newline occurs after the most
//     recent "<!--" opener and before the marker — ECMAScript Annex B
//     HTML-like comments make "<!--" a single-line JS comment, so
//     content on that same line does not execute, while content after
//     the newline does when the element closes (script text executes
//     as JS on close regardless of escape state), and (iii) the
//     marker is in a JS-string (per quote) or raw JS-code position
//     (scanJSStringQuote on the script content prefix) and NOT
//     inside a JS comment (unterminated block comment or trailing
//     // comment at the marker — scanJSStringQuoteEx; in-comment
//     reflections are inert text and keep the retained candidate
//     kind).
//
// CANDIDATE-ONLY contexts (a candidate finding is possible, a
// confirmation never is — the sink position does not execute injected
// markup/JS/URL as such):
//
//   - rcdata: inside <title> / <textarea> (RCDATA: tags are text).
//   - rawtext: inside <style>, <xmp>, <iframe>, <noembed>, <noframes>,
//     <noscript>, <plaintext> (raw text until the matching close tag).
//   - script-data: inside a <script> whose type is present and not
//     JavaScript (application/json, importmap, text/plain, …), or in
//     the opening tag attributes of a <script>/RCDATA/raw-text element.
//   - script-double-escaped (retained candidate kind; only the
//     PR-B subkinds above promote): every other position in script
//     content after the HTML script-data double-escape sequence was
//     entered — markup-position reflections (after a `</script>`
//     drop back to escaped the following markup is still inert
//     script text: a probe there only de-escapes, it does not
//     execute), same-line-as-`<!--` reflections (JS Annex B
//     single-line comment), in-JS-comment reflections (block/line
//     comments reaching the marker), markers no longer in
//     double-escaped
//     state (escaped after a drop, or data after a "-->" exit), and
//     all template/select/frameset-wrapped variants (the container
//     kinds win). Script closes are honoured only per the escape
//     state machine (dalfoxFindScriptClose): single-escape
//     `<!--</script>` closes; double-escape closes only at a
//     `</script>` seen in data/escaped state.
//   - url-attribute-nonnav: URL-bearing attributes outside the
//     navigational allowlist (<img src>, <script src>, <link href>,
//     <iframe src>, <video src>, <blockquote cite>, <object data>, …).
//   - js-event-attribute (retained candidate kind; only the PR-B
//     JS-string subkinds above promote): every other position in an
//     event-handler attribute value (on*) — JS code directly in the
//     handler (onclick="MARKER"), unquoted handler values, handler
//     attribute-name/tag positions, handlers on
//     template/select/frameset/script/RCDATA/raw-text opening tags,
//     non-compiling attributes (end-tag, duplicate, unknown on*
//     names — browsers never run those), element-scoped handlers
//     on a non-matching element or without the required ancestry
//     (PR-C/P0-1 fix round: onbegin on a <button>, and a bare
//     <animate onbegin> with no <svg> ancestor — an unknown HTML
//     element there; retained candidate, never silent), and
//     onzoom on every element (scoped to nothing: no current
//     dispatch evidence, so candidate everywhere incl. <svg>).
//     Browsers entity-decode handler attribute values before running
//     them, so an entity-encoded control does not neutralize there
//     (the promoted subkinds use the JS-escaped control instead —
//     see control 3 above); the code-position primary carries no
//     encodable markup at all.
//   - template-content: inside <template>…</template> (nesting-aware)
//     or in the <template> opening tag's attributes. Template
//     contents are inert by the probe payloads that matter here.
//   - select / frameset: inside <select>…</select> (incl.
//     option/optgroup content) or <frameset>…</frameset>, or in those
//     elements' opening-tag attributes. In select insertion modes
//     <svg>/<img> tokens are dropped; frameset content is frames only.
//   - html-comment, tag (tag-name / between-attributes position), and
//     unknown (marker absent, or ANY truncated reflection: marker
//     offset > 400 bytes — candidate-only without exception).
//
// Limits (documented, accepted): first marker occurrence only; no DOM
// parsing and no JS grammar validation beyond string-quote state, so
// SVG/MathML foreign content, CDATA, template literals with ${}
// nesting, JS regex literals, quotes/`<!--` sequences inside JS
// strings/comments/regexes, and markup-looking text in a JS-code
// position can misclassify *between* contexts (the PR-B double-escape
// subkinds model JS position by scanJSStringQuote exactly as plain
// script contexts already do). The PR-C svg-depth counter is part of
// that approximation: it counts terminated <svg> start tags (not
// self-closing) minus </svg> closes in the sequential prefix scan,
// without modelling foreignObject HTML subtrees or MathML
// integration points (pre-existing foreign-content limit) — so
// "P0-1 fixed" claims for animation handlers hold only under that
// prefix-scan model, not as a full DOM ancestry proof. The design
// rule that keeps that from fabricating confirmations is that every
// confirmable result requires a fully scanned prefix (marker offset
// ≤ 400 bytes) plus positive in-window evidence (a scanned
// tag/attribute pair, an in-window <script> opener with a determined
// JS type), and everything else degrades to a candidate-only kind
// or UNKNOWN.
package integrations

import (
	"fmt"
	"strings"
	"time"

	"github.com/Marwanmorsy999/anpu/internal/evidence"
	"github.com/Marwanmorsy999/anpu/pkg/models"
)

// Reflection contexts returned by classifyDalfoxReflectionContext.
// Confirmable kinds are listed first; candidate-only kinds follow.
const (
	dalfoxCtxElement      = "element-content"
	dalfoxCtxAttrDouble   = "attribute-double"
	dalfoxCtxAttrSingle   = "attribute-single"
	dalfoxCtxAttrUnquoted = "attribute-unquoted"
	dalfoxCtxURLDouble    = "url-attribute-double"
	dalfoxCtxURLSingle    = "url-attribute-single"
	dalfoxCtxURLUnquoted  = "url-attribute-unquoted"
	dalfoxCtxJSDouble     = "js-string-double"
	dalfoxCtxJSSingle     = "js-string-single"
	dalfoxCtxJSBacktick   = "js-string-backtick"
	dalfoxCtxScript       = "script"
	// PR-B promoted subkinds: JS-string contexts inside quoted
	// event-handler attributes (inner quote names the subkind).
	dalfoxCtxJSEventStrDouble   = "js-event-string-double"
	dalfoxCtxJSEventStrSingle   = "js-event-string-single"
	dalfoxCtxJSEventStrBacktick = "js-event-string-backtick"
	// PR-B promoted subkinds: JS-string/code positions inside
	// double-escaped script content after the JS-comment line.
	dalfoxCtxScriptDoubleJSDouble   = "script-double-escaped-js-double"
	dalfoxCtxScriptDoubleJSSingle   = "script-double-escaped-js-single"
	dalfoxCtxScriptDoubleJSBacktick = "script-double-escaped-js-backtick"
	dalfoxCtxScriptDoubleCode       = "script-double-escaped-code"
	dalfoxCtxRCDATA                 = "rcdata"
	dalfoxCtxRawText                = "rawtext"
	dalfoxCtxScriptData             = "script-data"
	dalfoxCtxScriptDoubleEscaped    = "script-double-escaped"
	dalfoxCtxURLNonNav              = "url-attribute-nonnav"
	dalfoxCtxJSEvent                = "js-event-attribute"
	dalfoxCtxTemplate               = "template-content"
	dalfoxCtxSelect                 = "select"
	dalfoxCtxFrameset               = "frameset"
	dalfoxCtxComment                = "html-comment"
	dalfoxCtxTag                    = "tag"
	dalfoxCtxUnknown                = "unknown"
)

// dalfoxMaxParamsPerTarget bounds embedded-fallback parameters tested
// per target URL (sorted by name, deterministic — parameters beyond
// the alphabetically first three are not tested by this fallback; the
// Active engine still tests every parameter vector individually).
// This cap only bounds the dalfox embedded corroboration matrix.
const dalfoxMaxParamsPerTarget = 3

// dalfoxMaxMinedParamsPerPage bounds corroboration attempts per mined
// page (first reflected canaries in miningParams order).
const dalfoxMaxMinedParamsPerPage = 3

// dalfoxCorroborated is the pure confirmation predicate (unit-tested
// without HTTP). distinctSignals counts distinct probe roles
// (primary/second/variant/double-encoded) reflected unencoded in the
// expected context; confirmation needs at least two AND a confirmable
// baseline context. The shared legs (eligible baseline + ≥2 distinct
// signals + attempted clean control) live in internal/evidence; the
// XSS-specific eligibility (confirmable context) is supplied here.
func dalfoxCorroborated(baselineReflected bool, baselineContext string, distinctSignals int, controlAttempted, controlClean bool) bool {
	return evidence.Corroborated(evidence.Legs{
		BaselineOK:       baselineReflected && dalfoxConfirmableContext(baselineContext),
		DistinctSignals:  distinctSignals,
		ControlAttempted: controlAttempted,
		ControlClean:     controlClean,
	})
}

// dalfoxConfirmableContext reports whether a baseline context can ever
// support a confirmed finding. Candidate-only kinds (RCDATA, raw
// text, script data, retained script-double-escaped and
// js-event-attribute, non-navigational URL attributes, comments, tag
// position, unknown) return false: markup reflected there is not
// executed by a browser as HTML/JS/URL in that position. The PR-B
// subkinds (js-event-string-*, script-double-escaped-js-*/-code) are
// confirmable: browsers execute them as JS (on interaction for
// handlers, on script close for double-escaped content).
func dalfoxConfirmableContext(ctx string) bool {
	switch ctx {
	case dalfoxCtxElement,
		dalfoxCtxAttrDouble, dalfoxCtxAttrSingle, dalfoxCtxAttrUnquoted,
		dalfoxCtxURLDouble, dalfoxCtxURLSingle, dalfoxCtxURLUnquoted,
		dalfoxCtxJSDouble, dalfoxCtxJSSingle, dalfoxCtxJSBacktick,
		dalfoxCtxScript,
		dalfoxCtxJSEventStrDouble, dalfoxCtxJSEventStrSingle, dalfoxCtxJSEventStrBacktick,
		dalfoxCtxScriptDoubleJSDouble, dalfoxCtxScriptDoubleJSSingle, dalfoxCtxScriptDoubleJSBacktick,
		dalfoxCtxScriptDoubleCode:
		return true
	}
	return false
}

// dalfoxIsJSEventStringContext reports whether ctx is a PR-B promoted
// event-handler JS-string subkind (JS-escaped control family).
func dalfoxIsJSEventStringContext(ctx string) bool {
	switch ctx {
	case dalfoxCtxJSEventStrDouble, dalfoxCtxJSEventStrSingle, dalfoxCtxJSEventStrBacktick:
		return true
	}
	return false
}

// scanJSStringQuote returns the quote byte (' " or `) a JS snippet ends
// inside, or 0 when it ends in code. Backslash escapes inside strings
// and // / /* */ comments are skipped. Regex literals are not modelled
// (documented limit): a quote inside a regex can flip the state.
func scanJSStringQuote(s string) byte {
	q, _ := scanJSStringQuoteEx(s)
	return q
}

// scanJSStringQuoteEx is scanJSStringQuote plus an explicit
// in-comment report: inComment is true when the snippet ends inside
// an unterminated /*…*/ block comment or a // line comment that
// reaches the end of the snippet without a newline (so a marker at
// the snippet end sits inside that comment, where JS payloads are
// inert text). Comment openers inside JS strings are string content,
// not comments (the string state is tracked first). The PR-B
// double-escape promotion gates on this; the plain scanJSStringQuote
// callers keep the pre-existing quote-only semantics.
func scanJSStringQuoteEx(s string) (byte, bool) {
	var state byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if state == 0 {
			if c == '/' && i+1 < len(s) && s[i+1] == '/' {
				j := i + 2
				for j < len(s) && s[j] != '\n' {
					j++
				}
				if j >= len(s) {
					return 0, true
				}
				i = j // loop increment moves past the newline
				continue
			}
			if c == '/' && i+1 < len(s) && s[i+1] == '*' {
				end := strings.Index(s[i+2:], "*/")
				if end < 0 {
					return 0, true
				}
				i = i + 2 + end + 1 // land on the closing slash; loop increment moves past
				continue
			}
			if c == '"' || c == '\'' || c == '`' {
				state = c
			}
			continue
		}
		if c == '\\' {
			i++ // skip escaped char
			continue
		}
		if c == state {
			state = 0
		}
	}
	return state, false
}

func dalfoxJSContextForQuote(q byte) string {
	switch q {
	case '"':
		return dalfoxCtxJSDouble
	case '\'':
		return dalfoxCtxJSSingle
	case '`':
		return dalfoxCtxJSBacktick
	}
	return dalfoxCtxUnknown
}

// dalfoxJSEventStringContextForQuote maps an inner JS string quote
// inside a quoted event-handler attribute value to its PR-B subkind.
func dalfoxJSEventStringContextForQuote(q byte) string {
	switch q {
	case '"':
		return dalfoxCtxJSEventStrDouble
	case '\'':
		return dalfoxCtxJSEventStrSingle
	case '`':
		return dalfoxCtxJSEventStrBacktick
	}
	return dalfoxCtxUnknown
}

// dalfoxScriptDoubleJSContextForQuote maps an inner JS string quote
// inside double-escaped script content to its PR-B subkind.
func dalfoxScriptDoubleJSContextForQuote(q byte) string {
	switch q {
	case '"':
		return dalfoxCtxScriptDoubleJSDouble
	case '\'':
		return dalfoxCtxScriptDoubleJSSingle
	case '`':
		return dalfoxCtxScriptDoubleJSBacktick
	}
	return dalfoxCtxUnknown
}

func dalfoxIsSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f'
}

// dalfoxTagParse is the result of scanning one tag starting at '<' in
// an already-lowercased document prefix. attrs holds first-occurrence
// attribute values. When the tag is unterminated at the end of the
// prefix (the marker sits inside it), curAttr/curQuote/curValue
// describe the attribute value containing the marker (curAttr empty
// when the marker is in tag-name or between-attributes position);
// curDuplicate reports whether curAttr repeats an earlier attribute
// name in the same tag (browsers drop duplicate attributes — the
// first occurrence wins, matching attrs — so a handler in a later
// duplicate never compiles). selfClosing reports that a '/'
// separator immediately preceded the terminating '>' (raw "/>"):
// in foreign content (inline SVG) the self-closing flag is
// acknowledged, so the element closes at once and must not open
// an ancestor scope (the svg-depth counter in the classifier
// relies on this). A '/' consumed as part of an attribute value
// (quoted or unquoted) never sets it.
type dalfoxTagParse struct {
	name         string
	closing      bool
	attrs        map[string]string
	end          int // index just past '>' when terminated; len(s) otherwise
	terminated   bool
	selfClosing  bool
	curAttr      string
	curQuote     byte
	curValue     string
	curDuplicate bool
}

// parseDalfoxTag scans one tag quote-aware: '>' / '<' / '=' inside a
// quoted attribute value do not end the tag or start a new attribute.
// Unquoted values run to whitespace or '>'.
func parseDalfoxTag(s string, lt int) dalfoxTagParse {
	out := dalfoxTagParse{attrs: map[string]string{}, end: len(s)}
	i := lt + 1
	if i < len(s) && s[i] == '/' {
		out.closing = true
		i++
	}
	nameStart := i
	for i < len(s) && ((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= '0' && s[i] <= '9') || s[i] == '-' || s[i] == ':') {
		i++
	}
	out.name = s[nameStart:i]
	for i < len(s) {
		// Track the last between-attributes separator consumed:
		// a '/' immediately before '>' marks the tag self-closing
		// (raw "/>"); whitespace after the '/' clears it, and a
		// '/' inside an attribute value is consumed by the value
		// scans below, never here, so it cannot set it.
		sepSlash := false
		for i < len(s) && (dalfoxIsSpace(s[i]) || s[i] == '/') {
			sepSlash = s[i] == '/'
			i++
		}
		if i >= len(s) {
			return out // unterminated, between attributes
		}
		if s[i] == '>' {
			out.terminated = true
			out.selfClosing = sepSlash
			out.end = i + 1
			return out
		}
		aStart := i
		for i < len(s) && s[i] != '=' && !dalfoxIsSpace(s[i]) && s[i] != '>' && s[i] != '/' {
			i++
		}
		if aStart == i {
			i++ // stray character; guarantee progress
			continue
		}
		aName := s[aStart:i]
		for i < len(s) && dalfoxIsSpace(s[i]) {
			i++
		}
		if i >= len(s) {
			return out // unterminated, in attribute-name position
		}
		if s[i] != '=' {
			if _, ok := out.attrs[aName]; !ok {
				out.attrs[aName] = ""
			}
			continue // valueless attribute
		}
		i++
		for i < len(s) && dalfoxIsSpace(s[i]) {
			i++
		}
		if i >= len(s) {
			_, dup := out.attrs[aName]
			out.curAttr, out.curQuote, out.curValue, out.curDuplicate = aName, 0, "", dup
			return out // marker starts an unquoted value
		}
		if s[i] == '"' || s[i] == '\'' {
			q := s[i]
			vstart := i + 1
			j := vstart
			for j < len(s) && s[j] != q {
				j++
			}
			val := s[vstart:j]
			_, dup := out.attrs[aName]
			if !dup {
				out.attrs[aName] = val
			}
			if j >= len(s) {
				out.curAttr, out.curQuote, out.curValue, out.curDuplicate = aName, q, val, dup
				return out // marker inside quoted value
			}
			i = j + 1
			continue
		}
		vstart := i
		for i < len(s) && !dalfoxIsSpace(s[i]) && s[i] != '>' {
			i++
		}
		val := s[vstart:i]
		_, dup := out.attrs[aName]
		if !dup {
			out.attrs[aName] = val
		}
		if i >= len(s) {
			out.curAttr, out.curQuote, out.curValue, out.curDuplicate = aName, 0, val, dup
			return out // marker inside unquoted value
		}
	}
	return out
}

func dalfoxIsRCDATA(name string) bool {
	return name == "title" || name == "textarea"
}

func dalfoxIsRawText(name string) bool {
	switch name {
	case "style", "xmp", "iframe", "noembed", "noframes", "noscript", "plaintext":
		return true
	}
	return false
}

// dalfoxScriptTypeIsJS reports whether a <script> with these
// attributes holds JavaScript. Absent/empty type and type=module are
// JS; explicit JavaScript MIME types (including legacy versioned
// text/javascript1.x spellings and parameters after ';') are JS.
// Anything else present (application/json, importmap, text/plain, …)
// is inert data: candidate-only.
func dalfoxScriptTypeIsJS(attrs map[string]string) bool {
	v, ok := attrs["type"]
	if !ok {
		return true
	}
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" {
		return true
	}
	if i := strings.Index(v, ";"); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	if v == "module" {
		return true
	}
	switch v {
	case "text/javascript", "application/javascript",
		"text/ecmascript", "application/ecmascript",
		"text/jscript", "application/jscript",
		"text/x-javascript", "application/x-javascript":
		// application/x-javascript and text/x-javascript are real
		// JavaScript MIME types in the HTML spec list — kept
		// deliberately as exact matches.
		return true
	}
	// Legacy versioned spellings only: text/javascript1.5,
	// application/javascript1.2 — a '.' and digits immediately after
	// the trailing "1". Bare prefixes such as text/javascriptx are
	// NOT JavaScript types and stay candidate-only.
	for _, p := range []string{"text/javascript1", "application/javascript1"} {
		if strings.HasPrefix(v, p) {
			rest := v[len(p):]
			if len(rest) < 2 || rest[0] != '.' {
				return false
			}
			for _, c := range rest[1:] {
				if c < '0' || c > '9' {
					return false
				}
			}
			return true
		}
	}
	return false
}

// dalfoxFindScriptClose scans script-data content starting at
// contentStart (just past a <script…> opener's '>') with the HTML
// tokenizer's escape states, over already-lowercased text:
//
//   - data: "<!--" enters escaped; an appropriate </script end tag
//     is a genuine close.
//   - escaped: a <script start tag enters double-escaped; an
//     appropriate </script end tag is a genuine close (a lone
//     "<!--</script>" DOES close); "<!--" stays escaped.
//   - double-escaped: an appropriate </script end tag drops back to
//     escaped — it is NOT a close; <script stays double-escaped.
//   - escaped/double-escaped: "-->" exits to data. "--!>" does NOT
//     exit: in the dash-dash escape states '!' is anything-else
//     text (there is no comment-end-bang state in script data), so
//     bang shapes stay in their escape state.
//
// Tag recognition requires a delimiter (whitespace, '/', '>', or EOF)
// after the name, so <scriptx is not an opener. Genuine closes in
// data/escaped state parse attributes (callers skip the close tag
// quote-aware). Double-escape start/end TRANSITIONS do not parse
// attributes — per spec those tokenizer states do not consume tag
// attributes: "</script" + delimiter in double-escaped emits the
// delimiter and returns to escaped TEXT scanning, so a following
// a="<script>" is escaped text whose <script> re-enters
// double-escape. Transitions therefore advance past the name only
// and continue char-by-char. Returns the genuine close tag's index,
// or -1 when the prefix ends first (EOF), whether double-escaped
// state was ever entered before the close/EOF (sticky: skipping
// callers treat any double-escape entry conservatively), whether
// the state at EOF is double-escaped, and whether a newline occurs
// after the most recent "<!--" opener before EOF (the PR-B JS
// Annex B gates: only double-escaped content past the
// single-line-comment line executes as JS on script close — see
// the file header). Every </script> search in this package goes
// through here; dalfoxFindCloseTag is only for non-script
// elements, which have no escape states.
func dalfoxFindScriptClose(s string, contentStart int) (closePos int, doubleEscaped, inDoubleEscaped, newlineAfterComment bool) {
	const (
		stData = iota
		stEscaped
		stDoubleEscaped
	)
	// Known safe-direction false negative: the empty-comment shapes
	// <!--> and <!---> stay candidate-only here because "<!--" is
	// consumed as a unit, jumping over the dash states (the
	// following '>' / "->" is treated as escaped text). Recall
	// only; never a fabricated confirmation. Intentionally unfixed.
	state := stData
	lastCommentOpen := -1
	tagAt := func(i int, prefix string) bool {
		if !strings.HasPrefix(s[i:], prefix) {
			return false
		}
		after := i + len(prefix)
		return after >= len(s) || dalfoxIsSpace(s[after]) || s[after] == '/' || s[after] == '>'
	}
	for i := contentStart; i < len(s); {
		if state != stData {
			if strings.HasPrefix(s[i:], "-->") {
				state = stData
				i += 3
				continue
			}
			// No "--!>" handling: '!' is anything-else text in the
			// escape states (no comment-end-bang state exists for
			// script data), so char-by-char scanning is spec-correct.
		}
		if s[i] != '<' {
			i++
			continue
		}
		if strings.HasPrefix(s[i:], "<!--") {
			if state == stData {
				state = stEscaped
			}
			lastCommentOpen = i
			i += 4
			continue
		}
		if tagAt(i, "</script") {
			if state == stDoubleEscaped {
				// Drops back to escaped; NOT a close. No
				// attribute parsing in this state: advance
				// past the name only (the delimiter char is
				// processed next iteration as escaped text).
				state = stEscaped
				i += len("</script")
				continue
			}
			return i, doubleEscaped, false, false
		}
		if tagAt(i, "<script") && state != stData {
			// No attribute parsing on start-tag transitions
			// either: advance past the name only.
			state = stDoubleEscaped
			doubleEscaped = true
			i += len("<script")
			continue
		}
		i++
	}
	if lastCommentOpen >= 0 {
		// HTML input preprocessing normalizes CR/CRLF to LF; accept
		// either byte as the JS line terminator ending the Annex B
		// single-line comment.
		newlineAfterComment = strings.ContainsAny(s[lastCommentOpen+4:], "\n\r")
	}
	return -1, doubleEscaped, state == stDoubleEscaped, newlineAfterComment
}

// dalfoxFindCloseTag returns the index of a plausible "</name" close
// tag at or after from, requiring a name boundary (whitespace, '/',
// '>', or end of the prefix) after the name; -1 when none. For
// NON-script elements only — script closes must go through
// dalfoxFindScriptClose (escape states).
func dalfoxFindCloseTag(s string, from int, name string) int {
	needle := "</" + name
	for off := 0; ; {
		idx := strings.Index(s[from+off:], needle)
		if idx < 0 {
			return -1
		}
		pos := from + off + idx
		after := pos + len(needle)
		if after >= len(s) || dalfoxIsSpace(s[after]) || s[after] == '/' || s[after] == '>' {
			return pos
		}
		off = idx + 1
	}
}

// dalfoxScanRawText scans raw-text/RCDATA content starting at
// contentStart. done=true means the marker is inside the element
// (return ctx) or inside its close tag (dalfoxCtxTag); done=false
// means the element closed in-window and scanning resumes at next.
func dalfoxScanRawText(before string, contentStart int, name, kind string) (ctx string, next int, done bool) {
	closePos := dalfoxFindCloseTag(before, contentStart, name)
	if closePos < 0 {
		return kind, 0, true
	}
	ctag := parseDalfoxTag(before, closePos)
	if !ctag.terminated {
		return dalfoxCtxTag, 0, true
	}
	return "", ctag.end, false
}

// dalfoxSkipRawContent skips a script/RCDATA/raw-text element's
// content starting at contentStart (used inside container scans).
// ok=false means the marker sits inside that element or its close
// tag (the caller treats the whole container as candidate-only).
func dalfoxSkipRawContent(before string, contentStart int, name string) (next int, ok bool) {
	var closePos int
	if name == "script" {
		// Genuine close only, per the escape state machine: a
		// </script> seen while double-escaped does not end the
		// element and must not expose container content early.
		closePos, _, _, _ = dalfoxFindScriptClose(before, contentStart)
	} else {
		closePos = dalfoxFindCloseTag(before, contentStart, name)
	}
	if closePos < 0 {
		return 0, false
	}
	ctag := parseDalfoxTag(before, closePos)
	if !ctag.terminated {
		return 0, false
	}
	return ctag.end, true
}

// dalfoxScanContainer scans <select>/<frameset> content starting at
// contentStart. Marker inside the container — including inside any
// nested element, raw content, comment, or unterminated tag — is
// done=true (candidate-only kind). A terminated matching close tag
// resumes scanning at next. Nested script/RCDATA/raw-text/template
// content is skipped properly so a "</select>" inside a script
// string cannot prematurely exit the container; ambiguity always
// resolves to done=true (candidate-only wins). Frameset nesting is
// depth-tracked (an inner </frameset> must not exit the outer
// container). Select keeps first-close semantics deliberately: a
// nested <select> start tag acts as </select> in the HTML parser,
// so the first matching close is the parser's exit too.
func dalfoxScanContainer(before string, contentStart int, name string) (next int, done bool) {
	depth := 1
	i := contentStart
	for i < len(before) {
		if before[i] != '<' {
			i++
			continue
		}
		if strings.HasPrefix(before[i:], "<!--") {
			end := strings.Index(before[i+4:], "-->")
			if end < 0 {
				return 0, true
			}
			i += 4 + end + 3
			continue
		}
		var c byte
		if i+1 < len(before) {
			c = before[i+1]
		}
		if (c < 'a' || c > 'z') && c != '/' && c != '!' && c != '?' {
			i++
			continue
		}
		tag := parseDalfoxTag(before, i)
		if !tag.terminated {
			return 0, true
		}
		if tag.closing && tag.name == name {
			if name == "frameset" {
				depth--
				if depth == 0 {
					return tag.end, false
				}
				i = tag.end
				continue
			}
			return tag.end, false
		}
		if !tag.closing {
			switch {
			case tag.name == name && name == "frameset":
				depth++
			case tag.name == "plaintext":
				return 0, true
			case tag.name == "script" || dalfoxIsRCDATA(tag.name) || dalfoxIsRawText(tag.name):
				next, ok := dalfoxSkipRawContent(before, tag.end, tag.name)
				if !ok {
					return 0, true
				}
				i = next
				continue
			case tag.name == "template":
				next, tdone := dalfoxScanTemplate(before, tag.end)
				if tdone {
					return 0, true
				}
				i = next
				continue
			}
		}
		i = tag.end
	}
	return 0, true
}

// dalfoxScanTemplate scans <template> content starting at
// contentStart with nesting-depth tracking for nested <template>
// elements. Marker inside the template (including inside nested
// elements, script/RCDATA/raw-text content, select/frameset
// containers, comments, or unterminated tags) is done=true
// (candidate-only). Nested raw/script/select/frameset content is
// skipped properly so closes inside strings cannot prematurely exit.
func dalfoxScanTemplate(before string, contentStart int) (next int, done bool) {
	depth := 1
	i := contentStart
	for i < len(before) {
		if before[i] != '<' {
			i++
			continue
		}
		if strings.HasPrefix(before[i:], "<!--") {
			end := strings.Index(before[i+4:], "-->")
			if end < 0 {
				return 0, true
			}
			i += 4 + end + 3
			continue
		}
		var c byte
		if i+1 < len(before) {
			c = before[i+1]
		}
		if (c < 'a' || c > 'z') && c != '/' && c != '!' && c != '?' {
			i++
			continue
		}
		tag := parseDalfoxTag(before, i)
		if !tag.terminated {
			return 0, true
		}
		if tag.closing && tag.name == "template" {
			depth--
			if depth == 0 {
				return tag.end, false
			}
			i = tag.end
			continue
		}
		if !tag.closing {
			switch {
			case tag.name == "template":
				depth++
			case tag.name == "plaintext":
				return 0, true
			case tag.name == "script" || dalfoxIsRCDATA(tag.name) || dalfoxIsRawText(tag.name):
				next, ok := dalfoxSkipRawContent(before, tag.end, tag.name)
				if !ok {
					return 0, true
				}
				i = next
				continue
			case tag.name == "select":
				next, sdone := dalfoxScanContainer(before, tag.end, "select")
				if sdone {
					return 0, true
				}
				i = next
				continue
			case tag.name == "frameset":
				next, sdone := dalfoxScanContainer(before, tag.end, "frameset")
				if sdone {
					return 0, true
				}
				i = next
				continue
			}
		}
		i = tag.end
	}
	return 0, true
}

func dalfoxIsURLAttr(attr string) bool {
	switch attr {
	case "href", "src", "action", "formaction", "cite", "data",
		"poster", "background", "longdesc", "dynsrc", "lowsrc",
		"ping", "xlink:href":
		return true
	}
	return false
}

// dalfoxNavigationalURLPair is the confirmable URL allowlist: only
// navigation/fetch-triggering URL attributes pairings where a
// javascript:/data: scheme executes on user activation.
func dalfoxNavigationalURLPair(tag, attr string) bool {
	switch tag + "[" + attr + "]" {
	case "a[href]", "area[href]", "form[action]", "button[formaction]", "input[formaction]":
		return true
	}
	return false
}

// dalfoxKnownEventHandlerAttrs is the standard HTML event-handler
// content attribute names — the global on* attributes browsers
// actually compile as event handlers (WHATWG HTML event-handler
// content attributes). The SVG animation handler names
// onbegin/onend/onrepeat and onzoom are included here for name
// membership, but PR-C splits them out as element-scoped (see
// dalfoxScopedHandlerElements): name membership alone is NOT
// sufficient for those — the promotion gate also requires the
// reflected element to be one that dispatches the event (and, for
// the animation handlers, <svg> ancestry; onzoom is scoped to no
// element at all) (P0-1).
// Every other name in this set keeps the pre-PR-C global contract:
// it confirms on an ordinary element exactly as before, including
// handlers that are interface-specific in a fuller model (media
// events, form-associated events, the onload/onerror class). That
// remaining name-only surface is the documented accepted residual
// of PR-C — extending the scoped set beyond the evidence-backed
// minimum requires fetched per-handler evidence and is not done
// here (only the scoped map below changes behavior; wrong-element
// scoped handlers degrade CONFIRMED→candidate, never to silent).
//
// Browsers never compile other on* names (onfoo, one, …), so the
// PR-B handler promotion requires a name in this set; a whitelist
// miss stays candidate-only, which is a safe recall loss
// (newer/unknown handler names simply never confirm here).
// curAttr comes from an already-lowercased prefix in the classifier
// pipeline, but the lookup lowercases defensively so ONCLICK in
// source still matches.
var dalfoxKnownEventHandlerAttrs = map[string]bool{
	"onclick": true, "ondblclick": true, "onmousedown": true, "onmouseup": true,
	"onmouseover": true, "onmousemove": true, "onmouseout": true, "onmouseenter": true,
	"onmouseleave": true, "onauxclick": true, "oncontextmenu": true, "onwheel": true,
	"onkeydown": true, "onkeyup": true, "onkeypress": true, "onfocus": true,
	"onblur": true, "onfocusin": true, "onfocusout": true, "oninput": true,
	"onchange": true, "onsubmit": true, "onreset": true, "onselect": true,
	"oninvalid": true, "onsearch": true, "onformdata": true, "onbeforeinput": true,
	"onscroll": true, "ondrag": true, "ondragstart": true, "ondragend": true,
	"ondragenter": true, "ondragover": true, "ondragleave": true, "ondrop": true,
	"oncopy": true, "oncut": true, "onpaste": true, "onload": true,
	"onunload": true, "onerror": true, "onabort": true, "oncanplay": true,
	"oncanplaythrough": true, "ondurationchange": true, "onemptied": true, "onended": true,
	"onloadeddata": true, "onloadedmetadata": true, "onloadstart": true, "onpause": true,
	"onplay": true, "onplaying": true, "onprogress": true, "onratechange": true,
	"onseeked": true, "onseeking": true, "onstalled": true, "onsuspend": true,
	"ontimeupdate": true, "onvolumechange": true, "onwaiting": true, "onopen": true,
	"ontoggle": true, "onclose": true, "oncancel": true, "onpointerdown": true,
	"onpointerup": true, "onpointermove": true, "onpointerenter": true, "onpointerleave": true,
	"onpointercancel": true, "onpointerover": true, "onpointerout": true, "ongotpointercapture": true,
	"onlostpointercapture": true, "ontouchstart": true, "ontouchend": true, "ontouchmove": true,
	"ontouchcancel": true, "onanimationstart": true, "onanimationend": true, "onanimationiteration": true,
	"onanimationcancel": true, "ontransitionstart": true, "ontransitionrun": true, "ontransitionend": true,
	"ontransitioncancel": true, "onbegin": true, "onend": true, "onrepeat": true,
	"onzoom": true,
}

func dalfoxIsKnownEventHandlerAttr(attr string) bool {
	return dalfoxKnownEventHandlerAttrs[strings.ToLower(attr)]
}

// dalfoxScopedHandlerElements is the PR-C (P0-1) element-scoped
// subset of dalfoxKnownEventHandlerAttrs: handler name → the only
// (lowercased) tag names on which that event ever dispatches. The
// promotion gate requires known-name AND (not scoped OR tag ∈
// allowed) AND, for the handlers in
// dalfoxScopedHandlersRequireSVGAncestor, svg-ancestry evidence
// (svg-depth ≥1 at the tag, threaded through
// dalfoxInTagContext). Map presence alone marks a handler scoped
// even when its allow-list is EMPTY (onzoom: scoped to nothing,
// candidate on every element). A scoped handler on any other
// element — or, for animation handlers, without <svg> ancestry —
// keeps the retained candidate kind dalfoxCtxJSEvent (never
// silent).
//
// Evidence (fetched 2026-12-13 for this PR):
//   - onbegin/onend/onrepeat: MDN SVGAnimationElement defines
//     beginEvent/endEvent/repeatEvent as events "of the
//     SVGAnimationElement interface" with onbegin/onend/onrepeat
//     handler properties (https://developer.mozilla.org/en-US/docs/Web/API/SVGAnimationElement/beginEvent_event,
//     .../endEvent_event, .../repeatEvent_event), and
//     SVGAnimationElement "is the base interface for ... :
//     SVGAnimateElement, SVGSetElement, SVGAnimateMotionElement
//     and SVGAnimateTransformElement"
//     (https://developer.mozilla.org/en-US/docs/Web/API/SVGAnimationElement).
//     SVG 2 §15.8.1/§15.2.1: animation event attributes "can be
//     specified on the animation elements" and "have no effect on
//     other elements" (https://w3c.github.io/svgwg/svg2-draft/interact.html).
//     Allowed tags (classifier input is body-lowercased, so camelCase
//     tags match lowercased): animate, animatemotion,
//     animatetransform, set. Tag match alone is NOT sufficient:
//     in HTML parsing a bare <animate> outside <svg> is an unknown
//     HTML element, never an SVGAnimationElement instance, so the
//     animation handlers additionally require svg-depth ≥1 at the
//     tag (terminated, non-self-closing <svg> opens minus </svg>
//     closes in the sequential prefix scan, floor 0; a
//     self-closing <svg/> is acknowledged in foreign content and
//     closes at once, so it never increments). That counter is a
//     prefix-scan approximation — foreignObject HTML subtrees and
//     MathML integration points are not modelled (pre-existing
//     foreign-content limit, see the file-header Limits note).
//   - onzoom: scoped to NO element (empty allow-list below). No
//     current dispatch evidence exists: MDN's SVGSVGElement page
//     lists no onzoom handler and its zoom_event pages 404, and
//     SVG 2 §15.2's events table has no zoom row; the only text
//     naming an svg target is the obsolete SVG 1.1 §16.2 (2011,
//     currentScale magnification, https://www.w3.org/TR/SVG11/interact.html).
//     Promotion on <svg> would itself claim a dispatch no current
//     evidence supports, so onzoom stays candidate (dalfoxCtxJSEvent)
//     on EVERY element, <svg> included, until evidence exists.
//
// No other whitelist handler is scoped here (see the accepted
// residual note on dalfoxKnownEventHandlerAttrs).
var dalfoxScopedHandlerElements = map[string][]string{
	"onbegin":  {"animate", "animatemotion", "animatetransform", "set"},
	"onend":    {"animate", "animatemotion", "animatetransform", "set"},
	"onrepeat": {"animate", "animatemotion", "animatetransform", "set"},
	// onzoom: empty allow-list = scoped to nothing (see evidence
	// above). Map presence is what marks it scoped; the gate
	// helper must not treat an empty slice as "global".
	"onzoom": {},
}

// dalfoxScopedHandlersRequireSVGAncestor is the subset of
// dalfoxScopedHandlerElements whose events dispatch only to
// SVGAnimationElement instances inside an SVG tree: the tag must
// match the allow-list AND sit at svg-depth ≥1 (see the ancestry
// note above). Global handlers and onzoom are unaffected by depth.
var dalfoxScopedHandlersRequireSVGAncestor = map[string]bool{
	"onbegin": true, "onend": true, "onrepeat": true,
}

// dalfoxHandlerAllowedOnElement reports whether a known handler
// (attr) may dispatch on tag at the given svg-depth (number of
// enclosing <svg> elements counted in the prefix scan before this
// tag): global handlers (not in the scoped map) are allowed on
// any element at any depth; scoped handlers only on their listed
// tags — an EMPTY allow-list (onzoom) matches no tag, so it is
// candidate everywhere while still scoped (map presence, not
// slice length, decides). Animation handlers additionally
// require svgDepth ≥1. Tag and attr are lowercased defensively —
// the classifier already lowercases the prefix, but direct
// callers must not depend on that.
func dalfoxHandlerAllowedOnElement(tag, attr string, svgDepth int) bool {
	attr = strings.ToLower(attr)
	allowed, scoped := dalfoxScopedHandlerElements[attr]
	if !scoped {
		return true
	}
	if dalfoxScopedHandlersRequireSVGAncestor[attr] && svgDepth < 1 {
		return false
	}
	tag = strings.ToLower(tag)
	for _, t := range allowed {
		if tag == t {
			return true
		}
	}
	return false
}

// dalfoxInTagContext classifies a marker inside an unterminated
// tag. svgDepth is the <svg> nesting depth counted from tags
// completed before this tag in the classifier's sequential prefix
// scan (terminated non-self-closing <svg> opens minus </svg>
// closes, floor 0); scoped animation handlers require it ≥1.
func dalfoxInTagContext(tag dalfoxTagParse, svgDepth int) string {
	if tag.curAttr == "" {
		return dalfoxCtxTag
	}
	attr := tag.curAttr
	if strings.HasPrefix(attr, "on") {
		// Event-handler JS. PR-B promotes ONLY a JS string literal
		// inside a quoted handler value on an ordinary element:
		// browsers entity-decode the attribute value before running
		// it, so the promoted family uses the JS-escaped control
		// (see dalfoxControlValue), and interaction-required
		// handlers are confirmable like javascript: URLs.
		// Container/opening-tag precedence is preserved: handlers
		// on template/select/frameset keep those candidate kinds,
		// and handlers on script/RCDATA/raw-text opening tags stay
		// candidate-only. Everything else (JS code position,
		// unquoted values) keeps the retained candidate kind.
		//
		// The promotion gate additionally requires a COMPILING
		// attribute (fix round): a start tag (!tag.closing — end-tag
		// attributes are ignored by browsers), the first occurrence
		// of the attribute name in this tag (!tag.curDuplicate —
		// duplicate attributes are dropped, first wins), and a
		// known event-handler name (dalfoxIsKnownEventHandlerAttrs
		// — arbitrary on* names like onfoo/one never compile), and
		// (PR-C/P0-1) element×event dispatchability: a scoped
		// handler (dalfoxScopedHandlerElements, e.g. onbegin) only
		// promotes on a tag that dispatches it — animation handlers
		// additionally only inside <svg> ancestry (svgDepth ≥1 at
		// this tag; a bare <animate> is an unknown HTML element),
		// and onzoom (empty allow-list) nowhere; in every other
		// case it falls through to the retained candidate kind
		// below — candidate, never silent. Global handlers are
		// unaffected by tag scope and by svgDepth.
		// The generic attribute-* contexts below are deliberately NOT
		// gated this way (their breakout probes execute even from
		// end-tag/duplicate positions in the reflection model);
		// the JS-only handler family has no breakout probe, so
		// only genuinely compiled handlers may confirm.
		if tag.name == "template" {
			return dalfoxCtxTemplate
		}
		if tag.name == "select" {
			return dalfoxCtxSelect
		}
		if tag.name == "frameset" {
			return dalfoxCtxFrameset
		}
		if !tag.closing && !tag.curDuplicate && dalfoxIsKnownEventHandlerAttr(attr) &&
			dalfoxHandlerAllowedOnElement(tag.name, attr, svgDepth) &&
			(tag.curQuote == '"' || tag.curQuote == '\'') &&
			tag.name != "script" && !dalfoxIsRCDATA(tag.name) && !dalfoxIsRawText(tag.name) {
			if jsq := scanJSStringQuote(tag.curValue); jsq != 0 {
				return dalfoxJSEventStringContextForQuote(jsq)
			}
		}
		return dalfoxCtxJSEvent
	}
	suffix := "unquoted"
	switch tag.curQuote {
	case '"':
		suffix = "double"
	case '\'':
		suffix = "single"
	}
	// Opening-tag attributes of template/select/frameset: a breakout
	// quote only moves the payload into inert template/select/
	// frameset content, so these stay candidate-only.
	if tag.name == "template" {
		return dalfoxCtxTemplate
	}
	if tag.name == "select" {
		return dalfoxCtxSelect
	}
	if tag.name == "frameset" {
		return dalfoxCtxFrameset
	}
	if dalfoxIsURLAttr(attr) {
		if dalfoxNavigationalURLPair(tag.name, attr) {
			return "url-attribute-" + suffix
		}
		return dalfoxCtxURLNonNav
	}
	// Attributes of RCDATA/raw-text/script opening tags: once the tag
	// closes, following content is text/data, so markup breakout
	// cannot inject an element there.
	if dalfoxIsRCDATA(tag.name) {
		return dalfoxCtxRCDATA
	}
	if dalfoxIsRawText(tag.name) {
		return dalfoxCtxRawText
	}
	if tag.name == "script" {
		return dalfoxCtxScriptData
	}
	return "attribute-" + suffix
}

// classifyDalfoxReflectionContext classifies where markerLower sits in
// bodyLower (both must already be lowercased). It quote-aware scans
// the prefix before the first marker occurrence and returns a
// confirmable context only on a fully scanned prefix (marker offset
// ≤ 400 bytes) with positive in-window evidence (see the file header
// for the full context table and limits). A truncated prefix
// (offset > 400) is ALWAYS unknown: suffix-only classification
// cannot distinguish real tags from text inside an opaque region
// whose opener precedes the window, so no in-window evidence can
// soundly promote it.
func classifyDalfoxReflectionContext(bodyLower, markerLower string) string {
	idx := strings.Index(bodyLower, markerLower)
	if idx < 0 || markerLower == "" {
		return dalfoxCtxUnknown
	}
	if idx > 400 {
		return dalfoxCtxUnknown
	}
	before := bodyLower[:idx]

	// svgDepth counts <svg> ancestry for the PR-C animation-
	// handler gate: terminated non-self-closing <svg> start tags
	// minus </svg> closes walked by this sequential scan (floor
	// 0). It is updated only from tags COMPLETED before the tag
	// holding the marker — the marker's own tag is unterminated
	// and never counted — and container/raw/script scans jump
	// over their content, so <svg> tags inside them never affect
	// the depth (template/select/frameset ancestors still win
	// earlier with their candidate kinds). Prefix-scan
	// approximation: foreignObject/MathML not modelled (see the
	// file-header Limits note).
	svgDepth := 0
	i := 0
	for i < len(before) {
		if before[i] != '<' {
			i++
			continue
		}
		if strings.HasPrefix(before[i:], "<!--") {
			end := strings.Index(before[i+4:], "-->")
			if end < 0 {
				return dalfoxCtxComment
			}
			i += 4 + end + 3
			continue
		}
		var c byte
		if i+1 < len(before) {
			c = before[i+1]
		}
		isTagStart := (c >= 'a' && c <= 'z') || c == '/' || c == '!' || c == '?'
		if !isTagStart {
			i++
			continue
		}
		tag := parseDalfoxTag(before, i)
		if !tag.terminated {
			return dalfoxInTagContext(tag, svgDepth)
		}
		if tag.closing {
			if tag.name == "svg" && svgDepth > 0 {
				svgDepth--
			}
			i = tag.end
			continue
		}
		if tag.name == "svg" && !tag.selfClosing {
			svgDepth++
		}
		switch {
		case dalfoxIsRCDATA(tag.name):
			ctx, next, done := dalfoxScanRawText(before, tag.end, tag.name, dalfoxCtxRCDATA)
			if done {
				return ctx
			}
			i = next
		case dalfoxIsRawText(tag.name):
			if tag.name == "plaintext" {
				return dalfoxCtxRawText
			}
			ctx, next, done := dalfoxScanRawText(before, tag.end, tag.name, dalfoxCtxRawText)
			if done {
				return ctx
			}
			i = next
		case tag.name == "script":
			contentStart := tag.end
			closePos, doubleEscaped, inDoubleEscaped, newlineAfterComment := dalfoxFindScriptClose(before, contentStart)
			if closePos < 0 {
				if !dalfoxScriptTypeIsJS(tag.attrs) {
					return dalfoxCtxScriptData
				}
				if doubleEscaped {
					// PR-B promotion gates (all required): the
					// tokenizer state at the marker is still
					// double-escaped, a newline follows the most
					// recent "<!--" opener (past the JS Annex B
					// single-line comment line), and the marker is
					// in a JS-string or raw JS-code position. Script
					// text executes as JS when the element closes
					// regardless of escape state, so those
					// positions execute; everything else in
					// double-escaped-ever content (markup after a
					// de-escaping </script>, same-line reflections,
					// escaped/data states after a drop or "-->"
					// exit) keeps the retained candidate kind.
					// Container ancestors never reach this branch:
					// template/select/frameset scans win earlier.
					// A marker still inside a JS comment (unterminated
					// block comment, or a // comment reaching the
					// marker on its line) is inert text — the code
					// probes would reflect inside the comment and
					// never execute — so in-comment reflections keep
					// the retained candidate kind regardless of the
					// quote scan. (JS-string subkinds require jsq!=0,
					// which the scanner only reports outside comments,
					// so they are unaffected.)
					if inDoubleEscaped && newlineAfterComment {
						jsq, inComment := scanJSStringQuoteEx(before[contentStart:])
						if inComment {
							return dalfoxCtxScriptDoubleEscaped
						}
						if jsq != 0 {
							return dalfoxScriptDoubleJSContextForQuote(jsq)
						}
						return dalfoxCtxScriptDoubleCode
					}
					return dalfoxCtxScriptDoubleEscaped
				}
				if jsq := scanJSStringQuote(before[contentStart:]); jsq != 0 {
					return dalfoxJSContextForQuote(jsq)
				}
				return dalfoxCtxScript
			}
			ctag := parseDalfoxTag(before, closePos)
			if !ctag.terminated {
				return dalfoxCtxTag
			}
			i = ctag.end
		case tag.name == "template":
			next, done := dalfoxScanTemplate(before, tag.end)
			if done {
				return dalfoxCtxTemplate
			}
			i = next
		case tag.name == "select":
			next, done := dalfoxScanContainer(before, tag.end, "select")
			if done {
				return dalfoxCtxSelect
			}
			i = next
		case tag.name == "frameset":
			next, done := dalfoxScanContainer(before, tag.end, "frameset")
			if done {
				return dalfoxCtxFrameset
			}
			i = next
		default:
			i = tag.end
		}
	}

	// Marker reached in text mode on a fully scanned prefix (the
	// truncated case returned UNKNOWN above): reaching text mode
	// after scanning from the document start proves no opener is
	// unclosed, so this is element content.
	return dalfoxCtxElement
}

// dalfoxProbe is one context-appropriate payload. Payload is sent as
// the parameter value (transport URL-encoding is applied by
// url.Values on the client and decoded once by the server — that
// standard decode is part of every probe). detect is the literal
// payload lowercased; allowed lists probe-response contexts that
// count as "reflected in the expected context" for THIS probe role
// (role-aware: e.g. a script-breakout probe legitimately lands its
// token in element content after it closes the script element).
type dalfoxProbe struct {
	Role    string // primary | second | variant | double-encoded
	Name    string
	Payload string
	detect  string
	allowed []string
}

func (p dalfoxProbe) reflectedInContext(bodyLower string) bool {
	idx := strings.Index(bodyLower, p.detect)
	if idx < 0 {
		return false
	}
	if len(p.allowed) == 0 {
		return true
	}
	ctx := classifyDalfoxReflectionContext(bodyLower, p.detect)
	for _, a := range p.allowed {
		if ctx == a {
			return true
		}
	}
	return false
}

type dalfoxProbeTemplate struct {
	role, name, tmpl string
	allowed          []string
}

var dalfoxURLAllowed = []string{dalfoxCtxURLDouble, dalfoxCtxURLSingle, dalfoxCtxURLUnquoted}
var dalfoxScriptBreakoutAllowed = []string{dalfoxCtxScript, dalfoxCtxJSDouble, dalfoxCtxJSSingle, dalfoxCtxJSBacktick, dalfoxCtxElement}

// dalfoxTemplates are payload templates per family, with TOKEN
// replaced by a per-probe unique token. Candidate-only contexts have
// no family here (they use the candidate-only fallback probe).
var dalfoxTemplates = map[string][]dalfoxProbeTemplate{
	"html-body": {
		{"primary", "svg-onload", "<svg/onload=alert(1)>TOKEN", []string{dalfoxCtxElement}},
		{"second", "img-onerror", "<img src=x onerror=alert(1)>TOKEN", []string{dalfoxCtxElement}},
		{"variant", "svg-tab-space", "<svg\t/onload = alert(1)>TOKEN", []string{dalfoxCtxElement}},
	},
	"script-raw": {
		{"primary", "code-alert", ";alert(1);//TOKEN", []string{dalfoxCtxScript}},
		{"second", "script-breakout-svg", "</script><svg/onload=alert(1)>TOKEN", dalfoxScriptBreakoutAllowed},
		{"variant", "script-breakout-case", "</ScRiPt><svg/onload=alert(1)>TOKEN", dalfoxScriptBreakoutAllowed},
	},
	"url-attribute": {
		{"primary", "javascript-scheme", "javascript:alert(1)//TOKEN", dalfoxURLAllowed},
		{"second", "data-text-html", "data:text/html,<svg/onload=alert(1)>TOKEN", dalfoxURLAllowed},
		{"variant", "scheme-case", "JaVaScRiPt:alert(1)//TOKEN", dalfoxURLAllowed},
	},
}

func dalfoxAttrTemplates(q, ctx string) []dalfoxProbeTemplate {
	return []dalfoxProbeTemplate{
		{"primary", "attr-breakout-svg", q + "><svg/onload=alert(1)>TOKEN", []string{ctx}},
		{"second", "attr-event-handler", q + " onfocus=alert(1) autofocus=" + q + "TOKEN", []string{ctx}},
		{"variant", "attr-breakout-img", q + " ><img src=x onerror=alert(1)>TOKEN", []string{ctx}},
	}
}

func dalfoxAttrUnquotedTemplates() []dalfoxProbeTemplate {
	return []dalfoxProbeTemplate{
		{"primary", "attr-breakout-svg", "><svg/onload=alert(1)>TOKEN", []string{dalfoxCtxAttrUnquoted}},
		{"second", "attr-breakout-img", "><img src=x onerror=alert(1)>TOKEN", []string{dalfoxCtxAttrUnquoted}},
		{"variant", "attr-case-space", "><SVG/onload = alert(1)>TOKEN", []string{dalfoxCtxAttrUnquoted}},
	}
}

func dalfoxJSTemplates(q, jsCtx string) []dalfoxProbeTemplate {
	return []dalfoxProbeTemplate{
		{"primary", "js-string-breakout", q + ";alert(1);//TOKEN", []string{jsCtx}},
		{"second", "script-breakout-svg", "</script><svg/onload=alert(1)>TOKEN", dalfoxScriptBreakoutAllowed},
		{"variant", "js-string-space", q + " ; alert(1) ; //TOKEN", []string{jsCtx}},
	}
}

// dalfoxJSOnlyTemplates is the PR-B JS-string breakout family for
// contexts where a markup/script breakout is unsound: inside a
// quoted event-handler attribute (there is no script element to
// break out of, and payloads must not needlessly break the
// attribute) and inside double-escaped script content (a
// "</script>" probe there only drops back to escaped state — the
// following markup is inert script text). Every payload starts
// with the inner JS string quote and counts only in the promoted
// subkind itself. The primary/variant are statement breakouts
// commented to line end (which also comments any trailing
// handler/script text on the line); the second is an
// expression-valid breakout (q-alert(1)-qTOKEN…) that stays inside
// the surrounding expression — valid as a call argument
// (show(”-alert(1)-'…')) and as a statement-initializer value
// alike, where a statement breakout after a nested call argument
// would leave outer parentheses unclosed and SyntaxError.
func dalfoxJSOnlyTemplates(q, jsCtx string) []dalfoxProbeTemplate {
	return []dalfoxProbeTemplate{
		{"primary", "js-string-breakout", q + ";alert(1);//TOKEN", []string{jsCtx}},
		{"second", "js-string-expression-breakout", q + "-alert(1)-" + q + "TOKEN", []string{jsCtx}},
		{"variant", "js-string-space", q + " ; alert(1) ; //TOKEN", []string{jsCtx}},
	}
}

// dalfoxScriptDoubleCodeTemplates is the PR-B raw-JS-code family
// for double-escaped script content: JS-only payloads (the
// script-raw family's script-breakout second/variant are unsound
// there — see dalfoxJSOnlyTemplates), counting only in the
// promoted code subkind.
func dalfoxScriptDoubleCodeTemplates(ctx string) []dalfoxProbeTemplate {
	return []dalfoxProbeTemplate{
		{"primary", "code-alert", ";alert(1);//TOKEN", []string{ctx}},
		{"second", "code-newline-alert", "\nalert(1);//TOKEN", []string{ctx}},
		{"variant", "code-space", " ; alert(1) ; //TOKEN", []string{ctx}},
	}
}

// dalfoxProbesForContext builds the probe matrix for a CONFIRMABLE
// baseline context. tokenFor must return a distinct token per call.
// Order is primary, second, variant, and — only when the primary
// actually has percent-encodable markup — a double-encoded probe
// derived from the primary (a code-context primary like
// ";alert(1);//TOKEN" percent-encodes to itself, so no such probe is
// emitted rather than counting the primary twice).
func dalfoxProbesForContext(ctx string, tokenFor func(role string) string) ([]dalfoxProbe, bool) {
	var templates []dalfoxProbeTemplate
	switch ctx {
	case dalfoxCtxElement:
		templates = dalfoxTemplates["html-body"]
	case dalfoxCtxAttrDouble:
		templates = dalfoxAttrTemplates(`"`, dalfoxCtxAttrDouble)
	case dalfoxCtxAttrSingle:
		templates = dalfoxAttrTemplates(`'`, dalfoxCtxAttrSingle)
	case dalfoxCtxAttrUnquoted:
		templates = dalfoxAttrUnquotedTemplates()
	case dalfoxCtxURLDouble, dalfoxCtxURLSingle, dalfoxCtxURLUnquoted:
		templates = dalfoxTemplates["url-attribute"]
	case dalfoxCtxJSDouble:
		templates = dalfoxJSTemplates(`"`, dalfoxCtxJSDouble)
	case dalfoxCtxJSSingle:
		templates = dalfoxJSTemplates(`'`, dalfoxCtxJSSingle)
	case dalfoxCtxJSBacktick:
		templates = dalfoxJSTemplates("`", dalfoxCtxJSBacktick)
	case dalfoxCtxScript:
		templates = dalfoxTemplates["script-raw"]
	case dalfoxCtxJSEventStrDouble:
		templates = dalfoxJSOnlyTemplates(`"`, dalfoxCtxJSEventStrDouble)
	case dalfoxCtxJSEventStrSingle:
		templates = dalfoxJSOnlyTemplates(`'`, dalfoxCtxJSEventStrSingle)
	case dalfoxCtxJSEventStrBacktick:
		templates = dalfoxJSOnlyTemplates("`", dalfoxCtxJSEventStrBacktick)
	case dalfoxCtxScriptDoubleJSDouble:
		templates = dalfoxJSOnlyTemplates(`"`, dalfoxCtxScriptDoubleJSDouble)
	case dalfoxCtxScriptDoubleJSSingle:
		templates = dalfoxJSOnlyTemplates(`'`, dalfoxCtxScriptDoubleJSSingle)
	case dalfoxCtxScriptDoubleJSBacktick:
		templates = dalfoxJSOnlyTemplates("`", dalfoxCtxScriptDoubleJSBacktick)
	case dalfoxCtxScriptDoubleCode:
		templates = dalfoxScriptDoubleCodeTemplates(dalfoxCtxScriptDoubleCode)
	default:
		return nil, false
	}
	var probes []dalfoxProbe
	for _, t := range templates {
		payload := strings.ReplaceAll(t.tmpl, "TOKEN", tokenFor(t.role))
		probes = append(probes, dalfoxProbe{
			Role: t.role, Name: t.name, Payload: payload,
			detect: strings.ToLower(payload), allowed: t.allowed,
		})
	}
	// Double-encoding variant, derived from the primary: the literal
	// percent-encoded form is sent as the value. A sink that decodes
	// twice renders the raw primary payload (detect = primary raw);
	// a normal single-decoding sink reflects harmless %XX text, so
	// this probe simply misses there. It never counts unless the raw
	// payload actually appears.
	primary := probes[0]
	if enc := dalfoxDoubleEncode(primary.Payload); enc != primary.Payload {
		probes = append(probes, dalfoxProbe{
			Role: "double-encoded", Name: primary.Name + "-double-encoded",
			Payload: enc,
			detect:  primary.detect, allowed: primary.allowed,
		})
	}
	return probes, true
}

// dalfoxDoubleEncode percent-encodes markup-significant characters so
// the result is the literal double-encoded form of payload.
func dalfoxDoubleEncode(payload string) string {
	r := strings.NewReplacer(
		"<", "%3C", ">", "%3E", `"`, "%22", "'", "%27", "`", "%60", ":", "%3A",
	)
	return r.Replace(payload)
}

// dalfoxEntityEncode HTML-entity encodes payload (simultaneous
// replacer: generated entities are not re-encoded).
func dalfoxEntityEncode(payload string) string {
	r := strings.NewReplacer(
		"&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;",
	)
	return r.Replace(payload)
}

// dalfoxControlValue builds the neutralized control for a context:
// the HTML-entity encoded primary payload; an inert https URL for
// URL-attribute contexts (scheme payloads carry no markup to encode);
// the backslash-escaped-quote variant of the primary for PR-B
// event-handler JS-string contexts — browsers entity-decode handler
// attribute values before compiling them as JS, so an entity-encoded
// control would decode back to the raw breakout there, while a
// backslash-escaped inner quote stays inside the JS string under JS
// parsing regardless of entity decoding (primary payloads in this
// family start with the inner JS string quote, so prefixing one
// backslash escapes exactly that quote); or an inert marker token
// when the primary carries no encodable markup at all (code-context
// probes such as ";alert(1);//…", whose entity encoding would be
// byte-identical to the primary). Control tokens stay distinct from
// probe tokens via tokenFor, except the entity/JS-escaped forms,
// which deliberately retain the primary token so a sink that
// decodes/unescapes them back to the raw primary fails the control.
func dalfoxControlValue(ctx string, primary dalfoxProbe, tokenFor func(role string) string) string {
	if strings.HasPrefix(ctx, "url-attribute") {
		return "https://example.invalid/" + tokenFor("control")
	}
	if dalfoxIsJSEventStringContext(ctx) {
		return "\\" + primary.Payload
	}
	if enc := dalfoxEntityEncode(primary.Payload); enc != primary.Payload {
		return enc
	}
	return tokenFor("control")
}

// dalfoxControlReflectedRaw reports whether a control response
// contains any reflected probe payload as a raw (executable)
// breakout. Generic contexts: any raw occurrence. PR-B
// event-handler JS-string contexts: the JS-escaped control
// legitimately contains the primary detect text preceded by the
// control's own backslash (odd count = JS-escaped quote, inert);
// only an occurrence preceded by an even number of backslashes is
// an unescaped breakout — which is what a JS-escaping sink
// produces (its own escape backslash plus the control's make an
// even count, and the quote closes the string in JS parsing), so
// such sinks correctly fail the control and stay candidates.
func dalfoxControlReflectedRaw(bodyLower, ctx string, p dalfoxProbe) bool {
	if !dalfoxIsJSEventStringContext(ctx) {
		return strings.Contains(bodyLower, p.detect)
	}
	for off := 0; off < len(bodyLower); {
		idx := strings.Index(bodyLower[off:], p.detect)
		if idx < 0 {
			return false
		}
		pos := off + idx
		backslashes := 0
		for j := pos - 1; j >= 0 && bodyLower[j] == '\\'; j-- {
			backslashes++
		}
		if backslashes%2 == 0 {
			return true
		}
		off = pos + 1
	}
	return false
}

// dalfoxControlIsInert reports whether the control for this context
// is the inert-marker/URL form rather than the entity-encoded form.
// Event-handler JS-string contexts use neither: their JS-escaped
// control is reported separately by the caller.
func dalfoxControlIsInert(ctx string, primary dalfoxProbe) bool {
	if dalfoxIsJSEventStringContext(ctx) {
		return false
	}
	if strings.HasPrefix(ctx, "url-attribute") {
		return true
	}
	return dalfoxEntityEncode(primary.Payload) == primary.Payload
}

// embeddedXSSCorroboratedFinding builds the CONFIRMED finding: High
// severity / High confidence with no needs-review bundle, so scoring
// counts it as confirmedForGrade. Evidence records the baseline
// context, the distinct reflected probe names, and the clean control.
func embeddedXSSCorroboratedFinding(target, url, param, baselineMarker, baselineContext string, reflected []dalfoxProbe, controlDesc string, mined bool) models.Finding {
	names := make([]string, len(reflected))
	payloads := make([]string, len(reflected))
	for i, p := range reflected {
		names[i] = p.Role + ":" + p.Name
		payloads[i] = p.Payload
	}
	title := fmt.Sprintf("Reflected XSS confirmed at %s (embedded dalfox)", url)
	if mined && param != "" {
		title = fmt.Sprintf("Reflected XSS confirmed in mined parameter %q at %s (embedded dalfox)", param, url)
	}
	observed := fmt.Sprintf(
		"baseline marker %q reflected in %s context; %d distinct payloads reflected unencoded in context (%s); %s",
		baselineMarker, baselineContext, len(reflected), strings.Join(names, ", "), controlDesc)
	return models.Finding{
		ID:              fmt.Sprintf("dalfox-embed-xss-%d", time.Now().UnixNano()),
		Title:           title,
		Description:     "Embedded dalfox fallback corroborated reflected XSS: a benign baseline marker reflected in a classified HTML/JS/URL context, two or more distinct context-appropriate payloads reflected unencoded in that context, and an encoded/inert control did not reflect executably. This meets ANPU's corroboration contract for a confirmed finding.",
		Severity:        models.SeverityHigh,
		Confidence:      models.ConfidenceHigh,
		Category:        models.CategoryVulnerability,
		CWE:             "CWE-79",
		Target:          target,
		URL:             url,
		Parameter:       param,
		Evidence:        models.Evidence{Observed: observed, Location: "dalfox-embedded corroborated reflection", RequestSummary: "GET " + url + " (payloads: " + strings.Join(payloads, " | ") + ")"},
		Source:          models.SourceDalfox,
		DetectionMethod: "embedded dalfox corroborated reflection check (baseline + encoded/inert control + second distinct payload)",
		Impact:          "An attacker can execute JavaScript in victims' browsers: session theft, defacement, or phishing on the trusted origin.",
		Remediation:     "Encode output for its context, validate input, and deploy a nonce-based Content-Security-Policy without 'unsafe-inline'.",
		References:      []string{"https://owasp.org/www-community/attacks/xss/"},
		FirstSeen:       time.Now(),
	}
}
