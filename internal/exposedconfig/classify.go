package exposedconfig

import (
	"fmt"
	"regexp"
	"strings"
)

// contentLevel is the sharpened confirmation level for one probed body.
// A CONFIRMED level (grade-driving High/High, see scanner.go) is earned
// only by content patterns in the response body: a primary pattern for
// the file class plus a second, distinct pattern family in the same
// body. Status/existence alone never confirms. A single primary
// pattern without the second family is a candidate (Medium/Medium).
// No primary pattern is no finding at all.
type contentLevel int

const (
	levelNone contentLevel = iota
	levelCandidate
	levelConfirmed
)

// Pattern regexes. They match shapes only; matched values are never
// copied into findings (see the redaction rule in classifyEnv and the
// package comment in scanner.go).
var (
	envLineRe         = regexp.MustCompile(`(?m)^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*([^\s].*)?$`)
	credAKIARe        = regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)
	credStripeRe      = regexp.MustCompile(`\bsk_(?:live|test)_[A-Za-z0-9]{8,}\b`)
	credConnStringRe  = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@`)
	webConfigRootRe   = regexp.MustCompile(`(?is)<\s*configuration(?:\s|>)`)
	webConfigConnRe   = regexp.MustCompile(`(?is)<\s*connectionStrings(?:\s|>)`)
	webConfigAppSetRe = regexp.MustCompile(`(?is)<\s*appSettings(?:\s|>)`)
	composeServicesRe = regexp.MustCompile(`(?m)^[ \t]*services[ \t]*:[ \t]*$`)
	composeImageRe    = regexp.MustCompile(`(?m)^[ \t]+(?:image|build)[ \t]*:`)
	composeEnvRe      = regexp.MustCompile(`(?m)^[ \t]+environment[ \t]*:`)
	composePortsRe    = regexp.MustCompile(`(?m)^[ \t]+ports[ \t]*:`)
	awsSectionRe      = regexp.MustCompile(`(?mi)^[ \t]*\[[A-Za-z0-9_.\-]+\][ \t]*$`)
	awsIDRe           = regexp.MustCompile(`(?mi)^[ \t]*aws_access_key_id[ \t]*=[ \t]*\S+`)
	awsSecretRe       = regexp.MustCompile(`(?mi)^[ \t]*aws_secret_access_key[ \t]*=[ \t]*\S+`)
	phpOpenRe         = regexp.MustCompile(`<\?php`)
	phpConfigRe       = regexp.MustCompile(`(?i)\bdefine[ \t]*\(|\$db_(?:host|name|user|pass|password)\b|\bDB_(?:HOST|NAME|USER|PASS|PASSWORD)\b`)
	phpCredNameRe     = regexp.MustCompile(`(?i)\b(?:DB_PASSWORD|DB_PASS|password|passwd|secret|api[_-]?key)\b`)
)

// sensitiveEnvKeySubstrings mark a key name as credential-like. Key
// NAMES are not secret and may appear in evidence; values never do.
// DATABASE_URL is deliberately absent: the name alone says nothing
// about whether the value carries credentials, so a DATABASE_URL
// key confirms only via the shaped connection-string leg below
// (a password-bearing `scheme://user:pass@host` value).
var sensitiveEnvKeySubstrings = []string{
	"SECRET", "TOKEN", "PASSWORD", "PASSWD", "API_KEY", "APIKEY",
	"PRIVATE_KEY", "ACCESS_KEY", "DB_PASS",
}

// maxEvidenceKeyNameLen bounds one key name in env evidence. Names
// longer than this are truncated with an ellipsis (the distinct-pair
// count is unaffected): key names are not secret, but unbounded
// evidence length from a single name is sloppy.
const maxEvidenceKeyNameLen = 64

func displayKeyName(k string) string {
	if len(k) > maxEvidenceKeyNameLen {
		return k[:maxEvidenceKeyNameLen] + "…"
	}
	return k
}

// placeholderEnvValues are whole-value placeholders (compared
// lowercased) that carry no credential signal: docs/example values,
// template defaults, and your-*-here style instructions. The
// structured rules in isPlaceholderEnvValue cover the rest.
var placeholderEnvValues = map[string]struct{}{
	"change-me": {}, "change_me": {}, "changethis": {}, "change-this": {},
	"change_this": {}, "replace-me": {}, "replace_me": {}, "insert-here": {},
	"example": {}, "sample": {}, "dummy": {}, "fake": {}, "demo": {},
	"test": {}, "testing": {}, "placeholder": {}, "todo": {}, "tbd": {},
	"none": {}, "null": {}, "your-api-key": {}, "your_api_key": {},
	"your-key": {}, "your-token": {}, "your-secret": {}, "your-password": {},
}

// envVarRefRe matches a whole value that is a bare $VAR reference;
// ${VAR...} forms are handled by prefix in isPlaceholderEnvValue.
var envVarRefRe = regexp.MustCompile(`^\$[A-Za-z_][A-Za-z0-9_]*$`)

// isPlaceholderEnvValue reports whether v (already unquoted by the
// caller) is an obvious placeholder rather than a credential value:
// ${VAR} / $VAR references, <angle-bracket> templates, the exact
// placeholder words above, changeme* and your-*-here instructions,
// and runs of x's or *'s (XXXX, ****; a single x stays a real short
// value). Whole-value only by design: a shaped value that merely
// contains such a word (sk_test_..., postgres://u:example@h) is not
// suppressed.
func isPlaceholderEnvValue(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" {
		return true
	}
	if strings.HasPrefix(v, "${") || envVarRefRe.MatchString(v) {
		return true
	}
	if len(v) > 1 && strings.HasPrefix(v, "<") && strings.HasSuffix(v, ">") {
		return true
	}
	lower := strings.ToLower(v)
	if _, ok := placeholderEnvValues[lower]; ok {
		return true
	}
	if strings.HasPrefix(lower, "changeme") {
		return true
	}
	if (strings.HasPrefix(lower, "your-") && strings.HasSuffix(lower, "-here")) ||
		(strings.HasPrefix(lower, "your_") && strings.HasSuffix(lower, "_here")) {
		return true
	}
	return len(lower) >= 3 && (allSameByte(lower, 'x') || allSameByte(lower, '*'))
}

func allSameByte(s string, c byte) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != c {
			return false
		}
	}
	return len(s) > 0
}

func classify(p probe, body string) (contentLevel, string) {
	switch p.kind {
	case kindEnv:
		return classifyEnv(body)
	case kindWebConfig:
		return classifyWebConfig(body)
	case kindCompose:
		return classifyCompose(body)
	case kindAWSCreds:
		return classifyAWSCreds(body)
	case kindPHPBak:
		return classifyPHPBak(body)
	default: // kindLegacy: pre-existing single-marker classes.
		if p.marker != nil && p.marker.MatchString(body) {
			return levelConfirmed, fmt.Sprintf("%s marker pattern matched (%d bytes)", p.legacyName, len(body))
		}
		return levelNone, ""
	}
}

// classifyEnv implements the env-file contract: CONFIRMED requires at
// least 2 distinct KEY=VALUE pairs with non-empty values AND a second
// distinct pattern family — a credential-shaped value (AKIA-style key,
// sk_live/sk_test-style token, or a connection string carrying a
// password) or a credential-like key NAME. One pair, or several pairs
// with neither credential family, is candidate-only. A pair whose
// value is an obvious placeholder (changeme, example, test,
// your-*-here, XXXX-style runs, ${VAR} references, ...) earns neither
// credential leg: the pair still counts toward the distinct-pair
// total, but a sensitive key NAME over a placeholder value is not a
// credential signal, so placeholder-only files stay candidates.
// Evidence names pattern types, counts, and key names only; values
// are redacted and never printed.
func classifyEnv(body string) (contentLevel, string) {
	values := map[string]string{}
	var keys []string
	for _, m := range envLineRe.FindAllStringSubmatch(body, -1) {
		key, val := m[1], strings.TrimSpace(m[2])
		val = strings.Trim(val, `"'`)
		if val == "" {
			continue
		}
		if _, seen := values[key]; !seen {
			keys = append(keys, key)
		}
		values[key] = val
	}
	if len(keys) == 0 {
		return levelNone, ""
	}
	shaped, sensitive := false, false
	for _, k := range keys {
		v := values[k]
		if isPlaceholderEnvValue(v) {
			// Placeholder values earn no credential leg (see the
			// classifyEnv contract): the pair counts, the signal
			// does not.
			continue
		}
		if credAKIARe.MatchString(v) || credStripeRe.MatchString(v) || credConnStringRe.MatchString(v) {
			shaped = true
		}
		upper := strings.ToUpper(k)
		for _, sub := range sensitiveEnvKeySubstrings {
			if strings.Contains(upper, sub) {
				sensitive = true
				break
			}
		}
	}
	shown := keys
	if len(shown) > 8 {
		shown = shown[:8]
	}
	display := make([]string, len(shown))
	for i, k := range shown {
		display[i] = displayKeyName(k)
	}
	names := strings.Join(display, ", ")
	if len(keys) > 8 {
		names += ", ..."
	}
	var families []string
	if shaped {
		families = append(families, "credential-shaped value pattern present")
	}
	if sensitive {
		families = append(families, "credential-like key name present")
	}
	pairs := fmt.Sprintf("%d distinct KEY=VALUE pair(s) (values redacted; key names: %s)", len(keys), names)
	if len(keys) >= 2 && (shaped || sensitive) {
		return levelConfirmed, "env-file content patterns: " + pairs + "; " + strings.Join(families, "; ")
	}
	if len(keys) == 1 {
		return levelCandidate, "env-file content patterns: " + pairs + "; single pair only, credential pattern " + ternary(shaped || sensitive, "present", "absent")
	}
	return levelCandidate, "env-file content patterns: " + pairs + "; credential pattern absent"
}

// classifyWebConfig: CONFIRMED requires an ASP.NET <configuration>
// root plus a second family (<connectionStrings> or <appSettings>).
// <configuration> alone is a candidate; those section elements
// without a <configuration> root are no finding (they occur in other
// XML vocabularies). Only element presence is recorded.
func classifyWebConfig(body string) (contentLevel, string) {
	if !webConfigRootRe.MatchString(body) {
		return levelNone, ""
	}
	conn := webConfigConnRe.MatchString(body)
	app := webConfigAppSetRe.MatchString(body)
	ev := fmt.Sprintf("IIS web.config content patterns: <configuration> present; connectionStrings %s; appSettings %s (values redacted)",
		present(conn), present(app))
	if conn || app {
		return levelConfirmed, ev
	}
	return levelCandidate, ev
}

// classifyCompose: CONFIRMED requires a top-level services: key plus
// at least two distinct subkey families among {image|build},
// {environment}, {ports}. services: alone or with one subkey family
// is a candidate. Only key presence is recorded.
func classifyCompose(body string) (contentLevel, string) {
	if !composeServicesRe.MatchString(body) {
		return levelNone, ""
	}
	fams := []struct {
		name string
		re   *regexp.Regexp
	}{
		{"image/build", composeImageRe},
		{"environment", composeEnvRe},
		{"ports", composePortsRe},
	}
	var presentFams []string
	for _, f := range fams {
		if f.re.MatchString(body) {
			presentFams = append(presentFams, f.name)
		}
	}
	ev := fmt.Sprintf("docker-compose content patterns: services present; subkey families present: %s (values redacted)",
		strings.Join(orNone(presentFams), ", "))
	if len(presentFams) >= 2 {
		return levelConfirmed, ev
	}
	return levelCandidate, ev
}

// classifyAWSCreds (AWS-style shared credentials INI): CONFIRMED
// requires a profile section plus BOTH aws_access_key_id and
// aws_secret_access_key keys. A section with one of the keys, or both
// keys without a section, is a candidate. A bare INI section or
// unrelated keys are no finding. Only key presence is recorded.
func classifyAWSCreds(body string) (contentLevel, string) {
	section := awsSectionRe.MatchString(body)
	id := awsIDRe.MatchString(body)
	secret := awsSecretRe.MatchString(body)
	ev := fmt.Sprintf("AWS credentials content patterns: profile section %s; aws_access_key_id %s; aws_secret_access_key %s (values redacted)",
		present(section), present(id), present(secret))
	switch {
	case section && id && secret:
		return levelConfirmed, ev
	case (section && (id || secret)) || (id && secret):
		return levelCandidate, ev
	default:
		return levelNone, ""
	}
}

// classifyPHPBak (PHP config backup served as plain text): CONFIRMED
// requires a <?php open tag, a config define/assignment, and a
// credential-named assignment (DB_PASSWORD/password/secret/api-key
// style). The credential-name leg is scoped to define/assignment
// lines only (lines matching phpConfigRe): a PASSWORD word in an
// unrelated comment or string does not confirm. <?php plus a config
// define without a credential name on such a line is a candidate.
// HTML or generic text without <?php is no finding, so a .bak path
// serving a web page never confirms.
func classifyPHPBak(body string) (contentLevel, string) {
	if !phpOpenRe.MatchString(body) {
		return levelNone, ""
	}
	cfg := false
	cred := false
	for _, line := range strings.Split(body, "\n") {
		if !phpConfigRe.MatchString(line) {
			continue
		}
		cfg = true
		if phpCredNameRe.MatchString(line) {
			cred = true
		}
	}
	if !cfg {
		return levelNone, ""
	}
	ev := fmt.Sprintf("PHP config content patterns: <?php present; config define/assignment present; credential-named assignment %s (values redacted)", present(cred))
	if cred {
		return levelConfirmed, ev
	}
	return levelCandidate, ev
}

func present(b bool) string {
	if b {
		return "present"
	}
	return "absent"
}

func ternary(b bool, yes, no string) string {
	if b {
		return yes
	}
	return no
}

func orNone(s []string) []string {
	if len(s) == 0 {
		return []string{"none"}
	}
	return s
}
