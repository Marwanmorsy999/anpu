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
//     (HTML-entity encoded, or an inert marker/URL where the primary
//     carries no markup to encode) was actually requested and its
//     response does NOT contain any reflected probe payload raw.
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
//   - script-double-escaped: inside script content after the HTML
//     script-data double-escape sequence (`<!--` then a nested
//     `<script>` opener) was entered before the marker. In that
//     state a `</script>` only drops back to single-escaped — the
//     element does not close there — so apparent body content after
//     it is still inert script text. Script closes are honoured
//     only per the escape state machine (dalfoxFindScriptClose):
//     single-escape `<!--</script>` closes; double-escape closes
//     only at a `</script>` seen in data/escaped state.
//   - url-attribute-nonnav: URL-bearing attributes outside the
//     navigational allowlist (<img src>, <script src>, <link href>,
//     <iframe src>, <video src>, <blockquote cite>, <object data>, …).
//   - js-event-attribute: inside an event-handler attribute value
//     (on*), whether in JS code or a JS string there. Browsers
//     entity-decode handler attribute values before running them, so
//     an entity-encoded control does not neutralize there, and the
//     code-position primary carries no encodable markup at all.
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
// parsing, so SVG/MathML foreign content, CDATA, template literals
// with ${} nesting, JS regex literals, and quotes inside JS
// comments/regexes can misclassify *between* contexts; the design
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

	"github.com/Marwanmorsy999/anpu/pkg/models"
)

// Reflection contexts returned by classifyDalfoxReflectionContext.
// Confirmable kinds are listed first; candidate-only kinds follow.
const (
	dalfoxCtxElement             = "element-content"
	dalfoxCtxAttrDouble          = "attribute-double"
	dalfoxCtxAttrSingle          = "attribute-single"
	dalfoxCtxAttrUnquoted        = "attribute-unquoted"
	dalfoxCtxURLDouble           = "url-attribute-double"
	dalfoxCtxURLSingle           = "url-attribute-single"
	dalfoxCtxURLUnquoted         = "url-attribute-unquoted"
	dalfoxCtxJSDouble            = "js-string-double"
	dalfoxCtxJSSingle            = "js-string-single"
	dalfoxCtxJSBacktick          = "js-string-backtick"
	dalfoxCtxScript              = "script"
	dalfoxCtxRCDATA              = "rcdata"
	dalfoxCtxRawText             = "rawtext"
	dalfoxCtxScriptData          = "script-data"
	dalfoxCtxScriptDoubleEscaped = "script-double-escaped"
	dalfoxCtxURLNonNav           = "url-attribute-nonnav"
	dalfoxCtxJSEvent             = "js-event-attribute"
	dalfoxCtxTemplate            = "template-content"
	dalfoxCtxSelect              = "select"
	dalfoxCtxFrameset            = "frameset"
	dalfoxCtxComment             = "html-comment"
	dalfoxCtxTag                 = "tag"
	dalfoxCtxUnknown             = "unknown"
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
// baseline context.
func dalfoxCorroborated(baselineReflected bool, baselineContext string, distinctSignals int, controlAttempted, controlClean bool) bool {
	if !baselineReflected || distinctSignals < 2 || !controlAttempted || !controlClean {
		return false
	}
	return dalfoxConfirmableContext(baselineContext)
}

// dalfoxConfirmableContext reports whether a baseline context can ever
// support a confirmed finding. Candidate-only kinds (RCDATA, raw
// text, script data, non-navigational URL attributes, event-handler
// JS, comments, tag position, unknown) return false: markup reflected
// there is not executed by a browser as HTML/JS/URL in that position.
func dalfoxConfirmableContext(ctx string) bool {
	switch ctx {
	case dalfoxCtxElement,
		dalfoxCtxAttrDouble, dalfoxCtxAttrSingle, dalfoxCtxAttrUnquoted,
		dalfoxCtxURLDouble, dalfoxCtxURLSingle, dalfoxCtxURLUnquoted,
		dalfoxCtxJSDouble, dalfoxCtxJSSingle, dalfoxCtxJSBacktick,
		dalfoxCtxScript:
		return true
	}
	return false
}

// scanJSStringQuote returns the quote byte (' " or `) a JS snippet ends
// inside, or 0 when it ends in code. Backslash escapes inside strings
// and // / /* */ comments are skipped. Regex literals are not modelled
// (documented limit): a quote inside a regex can flip the state.
func scanJSStringQuote(s string) byte {
	var state byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if state == 0 {
			if c == '/' && i+1 < len(s) && s[i+1] == '/' {
				for i < len(s) && s[i] != '\n' {
					i++
				}
				continue
			}
			if c == '/' && i+1 < len(s) && s[i+1] == '*' {
				i += 2
				for i+1 < len(s) && (s[i] != '*' || s[i+1] != '/') {
					i++
				}
				i++ // land on the closing slash; loop increment moves past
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
	return state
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

func dalfoxIsSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f'
}

// dalfoxTagParse is the result of scanning one tag starting at '<' in
// an already-lowercased document prefix. attrs holds first-occurrence
// attribute values. When the tag is unterminated at the end of the
// prefix (the marker sits inside it), curAttr/curQuote/curValue
// describe the attribute value containing the marker (curAttr empty
// when the marker is in tag-name or between-attributes position).
type dalfoxTagParse struct {
	name       string
	closing    bool
	attrs      map[string]string
	end        int // index just past '>' when terminated; len(s) otherwise
	terminated bool
	curAttr    string
	curQuote   byte
	curValue   string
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
		for i < len(s) && (dalfoxIsSpace(s[i]) || s[i] == '/') {
			i++
		}
		if i >= len(s) {
			return out // unterminated, between attributes
		}
		if s[i] == '>' {
			out.terminated = true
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
			out.curAttr, out.curQuote, out.curValue = aName, 0, ""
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
			if _, ok := out.attrs[aName]; !ok {
				out.attrs[aName] = val
			}
			if j >= len(s) {
				out.curAttr, out.curQuote, out.curValue = aName, q, val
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
		if _, ok := out.attrs[aName]; !ok {
			out.attrs[aName] = val
		}
		if i >= len(s) {
			out.curAttr, out.curQuote, out.curValue = aName, 0, val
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
// or -1 when the prefix ends first (EOF), plus whether
// double-escaped state was ever entered before the close/EOF —
// sticky by design: once entered, in-script markers stay
// candidate-only (deliberate conservative recall loss). Every
// </script> search in this package goes through here;
// dalfoxFindCloseTag is only for non-script elements, which have no
// escape states.
func dalfoxFindScriptClose(s string, contentStart int) (closePos int, doubleEscaped bool) {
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
			return i, doubleEscaped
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
	return -1, doubleEscaped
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
		closePos, _ = dalfoxFindScriptClose(before, contentStart)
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

// dalfoxInTagContext classifies a marker inside an unterminated tag.
func dalfoxInTagContext(tag dalfoxTagParse) string {
	if tag.curAttr == "" {
		return dalfoxCtxTag
	}
	attr := tag.curAttr
	if strings.HasPrefix(attr, "on") {
		// Event-handler JS (code or inner string): candidate-only.
		// Browsers entity-decode the attribute value before running
		// it, so an entity-encoded control cannot neutralize, and
		// the code-position primary carries no encodable markup.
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
			return dalfoxInTagContext(tag)
		}
		if tag.closing {
			i = tag.end
			continue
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
			closePos, doubleEscaped := dalfoxFindScriptClose(before, contentStart)
			if closePos < 0 {
				if !dalfoxScriptTypeIsJS(tag.attrs) {
					return dalfoxCtxScriptData
				}
				if doubleEscaped {
					// Double-escape entered before the marker:
					// apparent closes were only state drops, the
					// payload sits in (inert) script text.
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
// or an inert marker token when the primary carries no encodable
// markup at all (code-context probes such as ";alert(1);//…", whose
// entity encoding would be byte-identical to the primary). Control
// tokens stay distinct from probe tokens via tokenFor.
func dalfoxControlValue(ctx string, primary dalfoxProbe, tokenFor func(role string) string) string {
	if strings.HasPrefix(ctx, "url-attribute") {
		return "https://example.invalid/" + tokenFor("control")
	}
	if enc := dalfoxEntityEncode(primary.Payload); enc != primary.Payload {
		return enc
	}
	return tokenFor("control")
}

// dalfoxControlIsInert reports whether the control for this context
// is the inert-marker/URL form rather than the entity-encoded form.
func dalfoxControlIsInert(ctx string, primary dalfoxProbe) bool {
	if strings.HasPrefix(ctx, "url-attribute") {
		return true
	}
	return dalfoxEntityEncode(primary.Payload) == primary.Payload
}

func dalfoxToken(prefix string) string {
	return fmt.Sprintf("%s%d", prefix, time.Now().UnixNano())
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
