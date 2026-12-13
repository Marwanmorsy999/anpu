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
	awsIDRe           = regexp.MustCompile(`(?mi)^[ \t]*aws_access_key_id[ \t]*=[ \t]*(\S+)`)
	awsSecretRe       = regexp.MustCompile(`(?mi)^[ \t]*aws_secret_access_key[ \t]*=[ \t]*(\S+)`)
	phpOpenRe         = regexp.MustCompile(`<\?php`)
	phpConfigRe       = regexp.MustCompile(`(?i)\bdefine[ \t]*\(|\$db_(?:host|name|user|pass|password)\b|\bDB_(?:HOST|NAME|USER|PASS|PASSWORD)\b`)
	phpCredNameRe     = regexp.MustCompile(`(?i)\b(?:DB_PASSWORD|DB_PASS|password|passwd|secret|api[_-]?key)\b`)
	// Value-aware PHP legs (#144): capture the define() constant name
	// (group 1 single-quoted / 2 double-quoted) and its quoted second
	// argument (group 3 / 4), plus $var assignment names (group 1) with
	// quoted RHS values (group 2 / 3). These run BODY-WIDE with \s*
	// (RE2 \s includes newlines), so ordinary multi-line formatting
	// (define('DB_PASSWORD',\n'changeme')) extracts the same pair as
	// single-line (fix round B1). RE2 has no backreferences, so quote
	// styles are alternations; an escaped quote inside a value
	// truncates it at that quote (a documented extraction limit — see
	// classifyPHPBak). The name-only patterns extract constant/var
	// names touched by one (line-gated) config line for map lookup.
	phpDefineValueRe = regexp.MustCompile(`(?i)\bdefine\s*\(\s*(?:'([A-Za-z_][A-Za-z0-9_]*)'|"([A-Za-z_][A-Za-z0-9_]*)")\s*,\s*(?:'([^']*)'|"([^"]*)")`)
	phpAssignValueRe = regexp.MustCompile(`\$([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\])?\s*=\s*(?:'([^']*)'|"([^"]*)")`)
	phpDefineNameRe  = regexp.MustCompile(`(?i)\bdefine\s*\(\s*(?:'([A-Za-z_][A-Za-z0-9_]*)'|"([A-Za-z_][A-Za-z0-9_]*)")`)
	phpAssignNameRe  = regexp.MustCompile(`\$([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\])?\s*=`)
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
//
// Keep in sync: internal/backup/classify.go carries an intentional
// copy of this predicate and its word set as isPlaceholderTextValue
// (the backup text families need the same rule and no shared package
// was introduced for it, #144). Any change here must be mirrored
// there, and the parity tables in both packages' tests pin them.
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

// awsCredValue captures the first value for re (awsIDRe/awsSecretRe)
// and unquotes it for the placeholder predicate. Capture/compare
// only: the value is never copied into evidence.
func awsCredValue(re *regexp.Regexp, body string) (string, bool) {
	m := re.FindStringSubmatch(body)
	if m == nil {
		return "", false
	}
	return strings.Trim(strings.TrimSpace(m[1]), `"'`), true
}

// classifyAWSCreds (AWS-style shared credentials INI): CONFIRMED
// requires a profile section plus BOTH aws_access_key_id and
// aws_secret_access_key keys with non-placeholder values (#144: the
// captured values are tested with isPlaceholderEnvValue, so
// ${VAR}/$VAR references count as placeholders). If either value is
// an obvious placeholder (changeme, your-*-here, XXXX run, ...), the
// family degrades CONFIRMED->candidate — still emitted, never none.
// Non-placeholder values confirm exactly as before: presence legs are
// unchanged and no AKIA-shape requirement is added (a shaped value
// such as AKIAANPUFIXTURECANAR confirms via presence, not shape). A
// section with one of the keys, or both keys without a section, is a
// candidate. A bare INI section or unrelated keys are no finding.
// Only key presence (plus the placeholder note) is recorded; values
// are redacted.
func classifyAWSCreds(body string) (contentLevel, string) {
	section := awsSectionRe.MatchString(body)
	idVal, id := awsCredValue(awsIDRe, body)
	secretVal, secret := awsCredValue(awsSecretRe, body)
	placeholder := (id && isPlaceholderEnvValue(idVal)) || (secret && isPlaceholderEnvValue(secretVal))
	ev := fmt.Sprintf("AWS credentials content patterns: profile section %s; aws_access_key_id %s; aws_secret_access_key %s (values redacted)",
		present(section), present(id), present(secret))
	if placeholder && (id || secret) {
		ev += "; placeholder credential value(s) present, credential leg earns no confirmation"
	}
	switch {
	case section && id && secret && !placeholder:
		return levelConfirmed, ev
	case (section && (id || secret)) || (id && secret):
		return levelCandidate, ev
	default:
		return levelNone, ""
	}
}

// altSubmatch returns the participating alternative group (single-
// quoted group single / double-quoted group dbl) from a
// FindAllStringSubmatchIndex result over s. Participation is tested
// by index, so an empty quoted value still counts as found.
func altSubmatch(s string, idx []int, single, dbl int) (string, bool) {
	if idx[2*single] >= 0 {
		return s[idx[2*single]:idx[2*single+1]], true
	}
	if idx[2*dbl] >= 0 {
		return s[idx[2*dbl]:idx[2*dbl+1]], true
	}
	return "", false
}

// phpBodyWideQuotedValues builds the #144 value maps once per
// classifyPHPBak call (fix round B1): define-constant name ->
// quoted second-argument value, and $var name -> quoted RHS value,
// extracted BODY-WIDE with \s* so multi-line formatting
// (define('DB_PASSWORD',\n'changeme'), $db_pass =\n'changeme')
// yields the same pairs as single-line. Keys are lowercased names
// (phpCredNameRe is case-insensitive); the FIRST occurrence per name
// wins, mirroring the AWS first-match semantics in awsCredValue.
// Values are compared in memory only, never recorded in evidence.
func phpBodyWideQuotedValues(body string) (defines, assigns map[string]string) {
	defines = map[string]string{}
	assigns = map[string]string{}
	for _, idx := range phpDefineValueRe.FindAllStringSubmatchIndex(body, -1) {
		name, ok := altSubmatch(body, idx, 1, 2)
		if !ok {
			continue
		}
		key := strings.ToLower(name)
		if _, exists := defines[key]; exists {
			continue
		}
		val, _ := altSubmatch(body, idx, 3, 4)
		defines[key] = val
	}
	for _, idx := range phpAssignValueRe.FindAllStringSubmatchIndex(body, -1) {
		if idx[2] < 0 {
			continue
		}
		key := strings.ToLower(body[idx[2]:idx[3]])
		if _, exists := assigns[key]; exists {
			continue
		}
		val, _ := altSubmatch(body, idx, 2, 3)
		assigns[key] = val
	}
	return defines, assigns
}

// credWordTokens expands each phpCredNameRe match on line to its
// surrounding [A-Za-z0-9_] word (e.g. DB_PASSWORD on a line of its
// own in a multi-line define). Used only when no define/assignment
// name was extracted from the line (fix round B1).
func credWordTokens(line string) []string {
	var out []string
	isTok := func(c byte) bool {
		return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
	}
	for _, m := range phpCredNameRe.FindAllStringIndex(line, -1) {
		lo, hi := m[0], m[1]
		for lo > 0 && isTok(line[lo-1]) {
			lo--
		}
		for hi < len(line) && isTok(line[hi]) {
			hi++
		}
		out = append(out, line[lo:hi])
	}
	return out
}

// phpLineCredentialLeg applies the #144 value-aware credential leg to
// one config line (already matched by phpConfigRe and phpCredNameRe),
// consulting the BODY-WIDE value maps by credential name (fix round
// B1) instead of extracting values from the line. Names touched by
// the line come from define-name / $var-assignment-name patterns;
// when neither extracts a credential name (e.g. the constant name
// sits on its own line of a multi-line define), standalone credential
// words on the line are consulted in both maps. It returns
// earns=true when a touched credential-named define/assignment has a
// quoted non-placeholder map value, and sawPlaceholder=true when at
// least one touched credential name has a placeholder map value.
// A touched credential name with NO quoted literal anywhere in the
// body (constant/function-call/$var RHS, ...) keeps the pre-#144
// name-only leg (earns=true — accepted residual, unchanged); when
// no credential name is extractable from the line at all, the legacy
// fallback also earns (behavior unchanged). Only a positively
// extracted placeholder suppresses the leg.
func phpLineCredentialLeg(line string, defineValues, assignValues map[string]string) (earns, sawPlaceholder bool) {
	type touchedName struct {
		name       string
		fromAssign bool
	}
	var touched []touchedName
	for _, idx := range phpDefineNameRe.FindAllStringSubmatchIndex(line, -1) {
		if name, ok := altSubmatch(line, idx, 1, 2); ok {
			touched = append(touched, touchedName{name, false})
		}
	}
	for _, m := range phpAssignNameRe.FindAllStringSubmatch(line, -1) {
		touched = append(touched, touchedName{m[1], true})
	}
	if len(touched) == 0 {
		for _, tok := range credWordTokens(line) {
			touched = append(touched, touchedName{tok, false})
		}
	}
	credNames, sawNoValue := 0, false
	for _, tn := range touched {
		if !phpCredNameRe.MatchString(tn.name) {
			continue
		}
		credNames++
		key := strings.ToLower(tn.name)
		val, found := defineValues[key]
		if tn.fromAssign {
			val, found = assignValues[key]
		} else if !found {
			val, found = assignValues[key]
		}
		if !found {
			sawNoValue = true
			continue
		}
		if isPlaceholderEnvValue(val) {
			sawPlaceholder = true
		} else {
			earns = true
		}
	}
	switch {
	case earns:
		return true, sawPlaceholder
	case sawNoValue:
		return true, sawPlaceholder
	case credNames > 0:
		return false, sawPlaceholder
	default:
		return true, false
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
//
// Value-aware credential leg (#144): credential-named define()/ $var
// pairs whose QUOTED value (define second argument / assignment RHS)
// is an obvious placeholder earn no credential leg (mirroring
// classifyEnv: the pair still counts structurally via cfg, the
// credential signal does not), so a placeholder-only PHP backup
// degrades CONFIRMED->candidate, never to none. Non-placeholder
// quoted values confirm exactly as before. Pairs whose value is not
// an extractable quoted literal keep the pre-#144 name-only leg
// (see phpLineCredentialLeg). Value extraction is body-wide (fix
// round B1: multi-line defines/assignments extract like single-line,
// first occurrence per name wins); the cfg/struct gating above stays
// line-based. Residual: a placeholder phrase containing an escaped
// quote truncates capture at that quote and may still confirm.
func classifyPHPBak(body string) (contentLevel, string) {
	if !phpOpenRe.MatchString(body) {
		return levelNone, ""
	}
	defineValues, assignValues := phpBodyWideQuotedValues(body)
	cfg := false
	cred := false
	placeholderCred := false
	for _, line := range strings.Split(body, "\n") {
		if !phpConfigRe.MatchString(line) {
			continue
		}
		cfg = true
		if !phpCredNameRe.MatchString(line) {
			continue
		}
		earns, sawPlaceholder := phpLineCredentialLeg(line, defineValues, assignValues)
		if earns {
			cred = true
		}
		if sawPlaceholder {
			placeholderCred = true
		}
	}
	if !cfg {
		return levelNone, ""
	}
	ev := fmt.Sprintf("PHP config content patterns: <?php present; config define/assignment present; credential-named assignment %s (values redacted)", present(cred))
	if placeholderCred && !cred {
		ev += "; placeholder credential value(s) earn no credential leg"
	}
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
