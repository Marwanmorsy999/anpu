// Package redirectpack — redirect_classify.go: Location classification,
// corroboration predicate, and variant generation for the open-redirect
// corroboration contract documented in scanner.go.
//
// Location classification follows the WHATWG URL parser subset that
// browsers apply to a Location header resolved against an http(s) base:
//
//   - All ASCII tab (0x09), LF (0x0A) and CR (0x0D) bytes are removed
//     from the input anywhere they occur (URL parser step: remove all
//     ASCII tab or newline from input), and leading/trailing C0
//     controls or space are stripped.
//   - For special schemes (http/https) and for relative references
//     resolved against a special-scheme base, a backslash is treated
//     exactly like a slash, including in the authority.
//   - After a special scheme, ALL leading slashes/backslashes are
//     skipped before the authority (the "special authority ignore
//     slashes" state), so https:host, https:/host, https://host and
//     https:///host all parse with host == host. The same applies to
//     network-path references: ///host collapses to host == host.
//   - The host is extracted with a real URL parse of the normalized
//     form, so userinfo (https://own@sentinel/ has host sentinel),
//     ports (sentinel:8443 still has host sentinel) and fragments
//     (https://sentinel#@own has host sentinel; the fragment is never
//     part of the host) are handled by the parser, not by substring
//     matching.
//
// Non-special schemes (javascript:, data:, ...) are classified
// other-scheme and backslash normalization is not applied to them;
// the danger-scheme handling in scanner.go deals with those.
package redirectpack

import (
	"net"
	"net/url"
	"strings"

	"github.com/Marwanmorsy999/anpu/internal/evidence"
)

// redirectLocationClass is the classification of a Location value.
type redirectLocationClass string

const (
	locNone        redirectLocationClass = "none"
	locRelative    redirectLocationClass = "relative-path"
	locSameHost    redirectLocationClass = "same-host"
	locSubdomain   redirectLocationClass = "subdomain-of-target"
	locSentinel    redirectLocationClass = "external-sentinel"
	locExternal    redirectLocationClass = "external-other"
	locInvalid     redirectLocationClass = "invalid"
	locOtherScheme redirectLocationClass = "other-scheme"
)

// redirectBaselineValue is the benign internal baseline probe value.
const redirectBaselineValue = "/"

// redirectControlValue builds the encoded/neutralized control: a
// double-percent-encoded scheme-relative sentinel reference. Sent as
// the parameter value it is transport-decoded once by the server and
// (on a double-decoding sink) once more by the app, landing as the
// still-encoded relative path "%2f%2f<sentinel>/…" — never as the
// sentinel host. On a single-decoding sink it reflects as the literal
// "%252f%252f…" relative path. Either way a clean control does not
// classify as external-sentinel; a sink decoding a third layer turns
// it into //sentinel and the control correctly fails, blocking
// confirmation (candidate at most).
func redirectControlValue(sentinel string) string {
	return "%252f%252f" + sentinel + "/anpu"
}

// redirectCorroborated is the pure confirmation predicate (unit-tested
// without HTTP), mirroring dalfoxCorroborated in
// internal/integrations/dalfox_xss.go. Confirmation requires ALL of:
//
//   - a baseline request was actually issued and its Location class
//     is internal (none / relative-path / same-host /
//     subdomain-of-target) — a baseline that already redirects
//     off-site shows the parameter does not control an internal
//     redirect target;
//   - the control request was actually issued and its Location does
//     NOT classify as the sentinel host;
//   - at least two DISTINCT variant families redirected to the
//     sentinel host for the same parameter.
//
// The shared legs live in internal/evidence; the redirect-specific
// eligibility (internal baseline class, sentinel control class) is
// supplied here as BaselineOK / ControlClean.
func redirectCorroborated(baselineAttempted bool, baselineClass redirectLocationClass, distinctFamilies int, controlAttempted bool, controlClass redirectLocationClass) bool {
	baselineOK := false
	switch baselineClass {
	case locNone, locRelative, locSameHost, locSubdomain:
		baselineOK = baselineAttempted
	}
	return evidence.Corroborated(evidence.Legs{
		BaselineOK:       baselineOK,
		DistinctSignals:  distinctFamilies,
		ControlAttempted: controlAttempted,
		ControlClean:     controlClass != locSentinel,
	})
}

// redirectVariant is one sentinel probe. Family is the distinctness
// key counted by the corroboration predicate: sub-variants relying on
// a single normalization mechanism (all backslash forms; both
// encoding forms) share one family, while construction-distinct
// forms (absolute vs scheme-relative, and their userinfo
// counterparts) are distinct families, mirroring how a redirector's
// scheme handling treats them as separate branches.
type redirectVariant struct {
	Name    string
	Family  string
	Payload string
}

// redirectVariants builds the probe matrix for one parameter. The
// sentinel is a per-run unique external.invalid host the scanner
// controls; it is never resolved or fetched (probes are no-follow and
// only the Location header is inspected). The allowlist-userinfo
// forms derive the candidate allowlisted host from the target's own
// host: apps commonly allowlist only own-domain redirects, and naive
// prefix/substring checks on the authority are bypassed by userinfo
// (the real host after the last '@' is the sentinel). The scanner
// cannot know arbitrary third-party allowlist names; these
// own-host-derived forms plus the generic external forms are the
// coverage — no universal allowlist bypass is claimed. The
// "https://<own>%09@<sentinel>" form is deliberately not sent: a
// percent-encoded tab is userinfo data, not a literal tab the URL
// parser strips, so that construction adds nothing over the plain
// userinfo form while looking like encoding trickery it is not.
func redirectVariants(sentinel, targetHost string) []redirectVariant {
	variants := []redirectVariant{
		{"absolute-https", "absolute", "https://" + sentinel + "/anpu"},
		{"absolute-no-slashes", "absolute", "https:" + sentinel + "/anpu"},
		{"scheme-relative", "scheme-relative", "//" + sentinel + "/anpu"},
		{"triple-slash", "triple-slash", "///" + sentinel + "/anpu"},
		{"backslash", "backslash", `\\` + sentinel + "/anpu"},
		{"backslash-mixed", "backslash", `/\` + sentinel + "/anpu"},
		{"backslash-scheme", "backslash", `https:\\` + sentinel + "/anpu"},
		{"backslash-scheme-mixed", "backslash", `https:/\` + sentinel + "/anpu"},
		{"encoding-double", "encoding", "%2f%2f" + sentinel + "/anpu"},
		{"encoding-tab", "encoding", "/\t/" + sentinel + "/anpu"},
	}
	if targetHost != "" {
		variants = append(variants,
			redirectVariant{"allowlist-userinfo", "allowlist-absolute", "https://" + targetHost + "@" + sentinel + "/anpu"},
			redirectVariant{"allowlist-scheme-relative-userinfo", "allowlist-scheme-relative", "//" + targetHost + "@" + sentinel + "/anpu"},
		)
	}
	return variants
}

// classifyRedirectLocation classifies a raw Location header value
// against the target host and the sentinel host, using the WHATWG
// normalization subset documented at the top of this file. The
// fixture/server is NOT required to normalize anything: a raw
// reflected `\\<sentinel>` Location classifies as the sentinel host
// here, exactly as a browser would resolve it.
func classifyRedirectLocation(rawLoc, targetHost, sentinelHost string) redirectLocationClass {
	s := strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, rawLoc)
	s = strings.TrimFunc(s, func(r rune) bool { return r <= ' ' })
	if s == "" {
		return locNone
	}

	scheme, _, hasScheme := splitURLScheme(s)
	if hasScheme && scheme != "http" && scheme != "https" {
		return locOtherScheme
	}
	// Special-scheme context (explicit http/https, or a relative
	// reference against the http/https target): backslash == slash.
	s = strings.ReplaceAll(s, `\`, "/")
	if hasScheme {
		_, rest, _ := splitURLScheme(s)
		authorityPath := strings.TrimLeft(rest, "/")
		if authorityPath == "" {
			return locInvalid
		}
		u, err := url.Parse(scheme + "://" + authorityPath)
		if err != nil {
			return locInvalid
		}
		host := strings.ToLower(u.Hostname())
		if host == "" {
			return locInvalid
		}
		return classForRedirectHost(host, targetHost, sentinelHost)
	}
	if strings.HasPrefix(s, "//") {
		authorityPath := strings.TrimLeft(s, "/")
		if authorityPath == "" {
			return locInvalid
		}
		u, err := url.Parse("//" + authorityPath)
		if err != nil {
			return locInvalid
		}
		host := strings.ToLower(u.Hostname())
		if host == "" {
			return locInvalid
		}
		return classForRedirectHost(host, targetHost, sentinelHost)
	}
	return locRelative
}

// splitURLScheme splits a leading "scheme:" per RFC 3986 syntax (the
// scheme production the WHATWG URL parser also starts from), lowered.
// hasScheme is false when no valid scheme precedes any '/', '?' or
// '#'. The substring after the scheme colon is returned as rest.
func splitURLScheme(s string) (scheme, rest string, hasScheme bool) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == ':':
			if i == 0 {
				return "", "", false
			}
			return strings.ToLower(s[:i]), s[i+1:], true
		case c == '/' || c == '?' || c == '#':
			return "", "", false
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
			// scheme start / letter: ok anywhere in scheme
		case c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.':
			if i == 0 {
				return "", "", false
			}
		default:
			return "", "", false
		}
	}
	return "", "", false
}

func classForRedirectHost(host, targetHost, sentinelHost string) redirectLocationClass {
	host = strings.ToLower(strings.TrimSpace(host))
	sentinelHost = strings.ToLower(strings.TrimSpace(sentinelHost))
	targetHost = cleanRedirectHost(targetHost)
	if sentinelHost != "" && host == sentinelHost {
		return locSentinel
	}
	if targetHost == "" {
		return locExternal
	}
	if host == targetHost {
		return locSameHost
	}
	if strings.HasSuffix(host, "."+targetHost) {
		return locSubdomain
	}
	return locExternal
}

// cleanRedirectHost reduces a target host (which may carry a port or
// IPv6 brackets in some callers) to a bare lowercase hostname.
func cleanRedirectHost(h string) string {
	h = strings.TrimSpace(h)
	if h == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		return strings.ToLower(host)
	}
	return strings.ToLower(strings.Trim(h, "[]"))
}
