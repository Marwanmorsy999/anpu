package backup

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// Archive safety (hard rule): archives are NEVER extracted to disk. Zip and
// tar listings are read from the in-memory response body only (bytes.Reader
// over at most the shared client's 5MiB body cap); tar entry NAMES come from
// archive/tar headers, zip entry names from the central directory, and entry
// contents are never opened, decompressed to disk, or printed. Gzip streams
// are read through io.LimitReader caps (compressed input, decompressed tar
// listing, and decompressed text prefix are each bounded below), so a
// decompression bomb can only ever cost the bounded in-memory prefix.

const (
	// maxGzipInputBytes bounds compressed bytes fed to a gzip reader when
	// classifying a .tar.gz/.tgz/.gz/.sql.gz probe.
	maxGzipInputBytes = 2 << 20
	// maxTarListDecompressedBytes bounds decompressed bytes examined while
	// listing tar headers inside a gzip stream.
	maxTarListDecompressedBytes = 1 << 20
	// maxDecompressedTextBytes bounds the decompressed prefix scanned for
	// text patterns in single-file gzip and sql.gz bodies.
	maxDecompressedTextBytes = 64 << 10
	// magicOnlyMinBytes is the size sanity floor for magic-only formats
	// (7z/rar/bzip2): a bare magic prefix shorter than this is a candidate,
	// never a confirmation.
	magicOnlyMinBytes = 32
	// maxEvidenceEntryNames caps archive entry names recorded in evidence.
	maxEvidenceEntryNames = 5
	// maxEvidenceEntryNameLen caps one recorded entry name.
	maxEvidenceEntryNameLen = 64
)

// backupFamily groups probe paths by the format proof their bodies must show.
type backupFamily int

const (
	famZip backupFamily = iota
	famTar
	famTarGz
	famGz
	famBz2
	fam7z
	famRar
	famSQL
	famSQLGz
	famSuffix
)

func (f backupFamily) String() string {
	switch f {
	case famZip:
		return "zip"
	case famTar:
		return "tar"
	case famTarGz:
		return "tar.gz"
	case famGz:
		return "gzip"
	case famBz2:
		return "bzip2"
	case fam7z:
		return "7z"
	case famRar:
		return "rar"
	case famSQL:
		return "sql"
	case famSQLGz:
		return "sql.gz"
	default:
		return "suffix-copy"
	}
}

// contentLevel is the sharpened confirmation level for one probed body.
// CONFIRMED (High/High — the grade-driving tier) requires format-specific
// content proof (magic bytes and, where a stdlib parser exists, a parseable
// listing) PLUS a second distinct signal per family (see classifyZip and
// friends). Weaker positive signals are Medium/Medium candidates preserving
// the pre-sharpening "Backup file exposed: …" title shape. No format signal
// at all is no finding: status/existence alone never confirms.
type contentLevel int

const (
	levelNone contentLevel = iota
	levelCandidate
	levelConfirmed
)

// classification is the outcome of classifying one response body.
type classification struct {
	level    contentLevel
	format   string // human format label, e.g. "zip", "tar.gz (tgz)", "sql"
	evidence string // redacted: magic hex, entry count/names, pattern names+counts
}

var (
	zipMagic      = []byte{'P', 'K', 0x03, 0x04}
	zipEmptyMagic = []byte{'P', 'K', 0x05, 0x06}
	gzipMagic     = []byte{0x1f, 0x8b}
	sevenZMagic   = []byte{0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c}
	rar5Magic     = []byte{0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00}
	rar4Magic     = []byte{0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00}
	envKVRe       = regexp.MustCompile(`(?m)^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*\S+`)
	phpDefineRe   = regexp.MustCompile(`(?i)\bdefine\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]`)
	phpAssignRe   = regexp.MustCompile(`\$([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\])?\s*=[^=]`)
	// Value-aware placeholder spans (#144): env KEY=VALUE with the
	// value captured (group 1), define() name (groups 1/2) with its
	// quoted/bare second argument (groups 3/4/5), and $var assignments
	// with quoted/bare RHS values (groups 2/3/4). A match whose
	// captured value is a placeholder (isPlaceholderTextValue) is
	// blanked before token matching, so tokens derived from that pair
	// (name token, credential-name word, env key) earn nothing. RE2
	// has no backreferences/lookahead, hence quote-style alternations
	// and a bare-token alternative; an escaped quote truncates a
	// quoted value at that quote. $var spans are restricted to
	// config-like variable names (isPhpConfigVar, mirroring the
	// phpAssignRe token-leg filter) so benign assignments such as
	// $foo = 'example' never blank and never count (fix round B2).
	envKVValueRe     = regexp.MustCompile(`(?m)^[ \t]*(?:export[ \t]+)?[A-Za-z_][A-Za-z0-9_]*[ \t]*=[ \t]*(\S+)`)
	phpDefineValueRe = regexp.MustCompile(`(?i)\bdefine\s*\(\s*(?:'([A-Za-z_][A-Za-z0-9_]*)'|"([A-Za-z_][A-Za-z0-9_]*)")\s*,\s*(?:'([^']*)'|"([^"]*)"|([^\s,\)]+))`)
	phpAssignValueRe = regexp.MustCompile(`\$([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\])?\s*=\s*(?:'([^']*)'|"([^"]*)"|([^\s;]+))`)
)

// placeholderTextValues mirrors placeholderEnvValues in
// internal/exposedconfig/classify.go EXACTLY (keep in sync — #144).
// Intentional copy: the backup text families need the same whole-
// value predicate and no shared package was introduced for it.
var placeholderTextValues = map[string]struct{}{
	"change-me": {}, "change_me": {}, "changethis": {}, "change-this": {},
	"change_this": {}, "replace-me": {}, "replace_me": {}, "insert-here": {},
	"example": {}, "sample": {}, "dummy": {}, "fake": {}, "demo": {},
	"test": {}, "testing": {}, "placeholder": {}, "todo": {}, "tbd": {},
	"none": {}, "null": {}, "your-api-key": {}, "your_api_key": {},
	"your-key": {}, "your-token": {}, "your-secret": {}, "your-password": {},
}

// envVarRefTextRe mirrors envVarRefRe in internal/exposedconfig
// (keep in sync — #144).
var envVarRefTextRe = regexp.MustCompile(`^\$[A-Za-z_][A-Za-z0-9_]*$`)

// isPlaceholderTextValue mirrors isPlaceholderEnvValue in
// internal/exposedconfig/classify.go EXACTLY — word set and logic
// (keep in sync — #144; parity tables in both packages pin them).
// Whole-value only: ${VAR}/$VAR refs, <angle-bracket> templates,
// the exact placeholder words, changeme* and your-*-here
// instructions, and runs of x's or *'s (a single x stays real).
// Callers pass the already-unquoted value.
func isPlaceholderTextValue(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" {
		return true
	}
	if strings.HasPrefix(v, "${") || envVarRefTextRe.MatchString(v) {
		return true
	}
	if len(v) > 1 && strings.HasPrefix(v, "<") && strings.HasSuffix(v, ">") {
		return true
	}
	lower := strings.ToLower(v)
	if _, ok := placeholderTextValues[lower]; ok {
		return true
	}
	if strings.HasPrefix(lower, "changeme") {
		return true
	}
	if (strings.HasPrefix(lower, "your-") && strings.HasSuffix(lower, "-here")) ||
		(strings.HasPrefix(lower, "your_") && strings.HasSuffix(lower, "_here")) {
		return true
	}
	return len(lower) >= 3 && (allSameByteText(lower, 'x') || allSameByteText(lower, '*'))
}

func allSameByteText(s string, c byte) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != c {
			return false
		}
	}
	return len(s) > 0
}

// placeholderPairSpan is one placeholder-valued assignment found in a
// text body: the byte span of the whole pair (env KEY=VALUE line,
// define() call through its second argument, or $var assignment
// through its RHS value).
type placeholderPairSpan struct {
	start, end int
}

// altTextValue returns the first participating group among groups in
// idx (SubmatchIndex pairs) for the given group numbers, so an empty
// quoted value still counts as extracted.
func altTextValue(s string, idx []int, groups ...int) (string, bool) {
	for _, g := range groups {
		if idx[2*g] >= 0 {
			return s[idx[2*g]:idx[2*g+1]], true
		}
	}
	return "", false
}

func normalizePlaceholderCandidate(v string) string {
	v = strings.TrimSpace(v)
	return strings.Trim(v, "\"'`,;")
}

// isPhpConfigVar reports whether a $variable name is config-like,
// mirroring the phpAssignRe token-leg filter in
// matchTextPatternsCore (fix round B2): only config-like variables
// earn a php-config-define token, so only they may blank a
// placeholder span. Benign assignments ($foo, $template) never do.
func isPhpConfigVar(name string) bool {
	lower := strings.ToLower(name)
	for _, sub := range phpConfigVarSubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

// placeholderSpans finds placeholder-valued assignment spans in body
// (envKVValueRe value group 1; phpDefineValueRe second-argument
// groups 3/4/5; phpAssignValueRe RHS groups 2/3/4, config-like $var
// names only) — the value-aware extraction for the backup suffix/gz
// text families (#144).
func placeholderSpans(body string) []placeholderPairSpan {
	var spans []placeholderPairSpan
	consider := func(idx []int, groups ...int) {
		val, ok := altTextValue(body, idx, groups...)
		if !ok {
			return
		}
		if isPlaceholderTextValue(normalizePlaceholderCandidate(val)) {
			spans = append(spans, placeholderPairSpan{idx[0], idx[1]})
		}
	}
	for _, idx := range envKVValueRe.FindAllStringSubmatchIndex(body, -1) {
		consider(idx, 1)
	}
	for _, idx := range phpDefineValueRe.FindAllStringSubmatchIndex(body, -1) {
		consider(idx, 3, 4, 5)
	}
	for _, idx := range phpAssignValueRe.FindAllStringSubmatchIndex(body, -1) {
		if idx[2] < 0 || !isPhpConfigVar(body[idx[2]:idx[3]]) {
			continue
		}
		consider(idx, 2, 3, 4)
	}
	return spans
}

// blankPlaceholderSpans returns body with every placeholder-pair span
// replaced by spaces (newlines preserved), plus whether any span was
// blanked. Blanking the whole pair — key/constant/variable name
// included — is the #144 placeholder-token exclusion: the name token
// and any credential-name word derived from that pair earn nothing
// toward the >=2-family/>=2-token contract, while every other pair
// (and structural text such as <?php) is untouched. Mixed bodies keep
// their real tokens (pinned in the fabrication-farm tests).
func blankPlaceholderSpans(body []byte) ([]byte, bool) {
	spans := placeholderSpans(string(body))
	if len(spans) == 0 {
		return body, false
	}
	out := make([]byte, len(body))
	copy(out, body)
	for _, sp := range spans {
		for i := sp.start; i < sp.end && i < len(out); i++ {
			if out[i] != '\n' && out[i] != '\r' {
				out[i] = ' '
			}
		}
	}
	return out, true
}

// classifyBody applies the per-family corroboration contract to one body.
// It never writes to disk and never reads entry contents.
func classifyBody(fam backupFamily, body []byte) classification {
	switch fam {
	case famZip:
		return classifyZip(body)
	case famTar:
		return classifyTar(body)
	case famTarGz:
		return classifyTarGz(body)
	case famGz:
		return classifyGz(body)
	case famBz2:
		return classifyBz2(body)
	case fam7z:
		return classifyMagicOnly(body, "7z", sevenZMagic, true)
	case famRar:
		if bytes.HasPrefix(body, rar5Magic) {
			return classifyMagicOnly(body, "rar (RAR5)", rar5Magic, false)
		}
		return classifyMagicOnly(body, "rar (RAR4)", rar4Magic, false)
	case famSQL:
		return classifySQL(body)
	case famSQLGz:
		return classifySQLGz(body)
	default: // famSuffix
		return classifySuffix(body)
	}
}

// classifyZip: PK\x03\x04 (or PK\x05\x06 for an empty archive) magic plus a
// parseable central directory. CONFIRMED additionally needs the entry-listing
// second signal: >=2 entries OR >=1 backup-ish entry name. A parseable zip
// with a single non-backup-ish entry (e.g. only index.html), an empty zip,
// or a corrupt/truncated zip with magic present is a candidate; no magic
// (HTML served as .zip) is no finding.
func classifyZip(body []byte) classification {
	if !bytes.HasPrefix(body, zipMagic) && !bytes.HasPrefix(body, zipEmptyMagic) {
		return classification{levelNone, "zip", "zip magic absent at offset 0"}
	}
	r, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return classification{levelCandidate, "zip", fmt.Sprintf("zip archive: magic %s; central directory unparseable (corrupt or truncated)", magicHex(body, 4))}
	}
	names := make([]string, 0, len(r.File))
	for _, f := range r.File {
		names = append(names, f.Name)
	}
	ev := archiveEvidence("zip archive", magicHex(body, 4), names)
	switch {
	case len(names) == 0:
		return classification{levelCandidate, "zip", ev + "; empty archive"}
	case listingConfirms(names):
		return classification{levelConfirmed, "zip", ev}
	default:
		return classification{levelCandidate, "zip", ev + "; single non-backup-ish entry"}
	}
}

// classifyTar: ustar magic at offset 257 ("ustar\x00" or "ustar ") plus a
// tar reader yielding >=1 header. The same entry-listing second signal as
// zip decides CONFIRMED vs candidate. No ustar magic (HTML-as-.tar, v7 tar
// without the ustar field) is no finding in this contract.
func classifyTar(body []byte) classification {
	if !hasUstarMagic(body) {
		return classification{levelNone, "tar", "tar ustar magic absent at offset 257"}
	}
	names := tarEntryNames(bytes.NewReader(body))
	ev := archiveEvidence("tar archive", magicHexAt(body, 257, 6), names)
	switch {
	case len(names) == 0:
		return classification{levelCandidate, "tar", ev + "; ustar magic present but no readable tar header"}
	case listingConfirms(names):
		return classification{levelConfirmed, "tar", ev}
	default:
		return classification{levelCandidate, "tar", ev + "; single non-backup-ish entry"}
	}
}

// classifyTarGz (.tgz/.tar.gz): gzip magic 1f 8b, a gzip header that parses,
// and tar headers after decompression — all through bounded readers.
// CONFIRMED uses the same entry-listing second signal as zip/tar.
func classifyTarGz(body []byte) classification {
	if !bytes.HasPrefix(body, gzipMagic) {
		return classification{levelNone, "tar.gz (tgz)", "gzip magic absent at offset 0"}
	}
	gz, err := gzip.NewReader(io.LimitReader(bytes.NewReader(body), maxGzipInputBytes))
	if err != nil {
		return classification{levelCandidate, "tar.gz (tgz)", fmt.Sprintf("tar.gz archive: gzip magic %s; gzip header unparseable", magicHex(body, 2))}
	}
	defer func() { _ = gz.Close() }()
	names := tarEntryNames(io.LimitReader(gz, maxTarListDecompressedBytes))
	ev := archiveEvidence("tar.gz archive", magicHex(body, 2), names)
	switch {
	case len(names) == 0:
		return classification{levelCandidate, "tar.gz (tgz)", ev + "; gzip parses but no tar entries in bounded listing"}
	case listingConfirms(names):
		return classification{levelConfirmed, "tar.gz (tgz)", ev}
	default:
		return classification{levelCandidate, "tar.gz (tgz)", ev + "; single non-backup-ish entry"}
	}
}

// classifyGz is the single-file gzip family (.gz of a log/text file): gzip
// header parses and the decompressed prefix is non-empty (bounded). The
// second signal is >=2 distinct text pattern families in that prefix
// backed by >=2 distinct tokens (see matchTextPatterns — families sharing
// their only token do not corroborate each other). One family, one
// shared token, a placeholder-only text body (#144: placeholder pair
// tokens earn nothing, leaving at most the structural family), or a
// non-empty generic decompressed text, is a candidate.
func classifyGz(body []byte) classification {
	if !bytes.HasPrefix(body, gzipMagic) {
		return classification{levelNone, "gzip", "gzip magic absent at offset 0"}
	}
	prefix, ok := gunzipPrefix(body)
	if !ok {
		return classification{levelCandidate, "gzip", fmt.Sprintf("gzip file: magic %s; gzip header unparseable", magicHex(body, 2))}
	}
	ev := fmt.Sprintf("gzip file: magic %s; decompressed prefix %d byte(s) within cap; contents not printed", magicHex(body, 2), len(prefix))
	if len(prefix) == 0 {
		return classification{levelCandidate, "gzip", ev + "; decompressed prefix empty"}
	}
	m := matchTextPatterns(prefix)
	switch {
	case m.confirms():
		return classification{levelConfirmed, "gzip", ev + fmt.Sprintf("; text pattern families: %s (%d distinct token(s))", strings.Join(m.families, ", "), len(m.tokens))}
	case len(m.families) >= 1:
		note := ""
		if m.hasPlaceholder && m.preBlankHasFamily {
			note = "; placeholder-valued assignment token(s) excluded"
		}
		return classification{levelCandidate, "gzip", ev + fmt.Sprintf("; text pattern families: %s (%d distinct token(s), insufficient for confirmation)%s", strings.Join(m.families, ", "), len(m.tokens), note)}
	default:
		// Gzip proof yields at least a candidate either way; the
		// placeholder note (and any tier reasoning) is gated by the
		// B2 pre-blank guard, like suffix.
		note := "; no content pattern family in decompressed prefix"
		if m.hasPlaceholder && m.preBlankHasFamily {
			note = "; placeholder-valued assignment(s) present but earn no token"
		}
		return classification{levelCandidate, "gzip", ev + note}
	}
}

// classifySQLGz: gzip magic/header plus SQL patterns in the bounded
// decompressed prefix (>=2 distinct patterns confirm, 1 is a candidate).
func classifySQLGz(body []byte) classification {
	if !bytes.HasPrefix(body, gzipMagic) {
		return classification{levelNone, "sql.gz", "gzip magic absent at offset 0"}
	}
	prefix, ok := gunzipPrefix(body)
	if !ok {
		return classification{levelCandidate, "sql.gz", fmt.Sprintf("sql.gz dump: gzip magic %s; gzip header unparseable", magicHex(body, 2))}
	}
	hits := sqlPatternHits(prefix)
	ev := fmt.Sprintf("sql.gz dump: gzip magic %s; decompressed prefix %d byte(s) within cap; SQL patterns: %s (row contents not printed)", magicHex(body, 2), len(prefix), hitsEvidence(hits))
	switch {
	case len(hits) >= 2:
		return classification{levelConfirmed, "sql.gz", ev}
	case len(hits) == 1:
		return classification{levelCandidate, "sql.gz", ev}
	default:
		return classification{levelCandidate, "sql.gz", ev + "; no SQL pattern in decompressed prefix"}
	}
}

// classifyBz2 is a magic-only family (no bzip2 decompression in this stage):
// "BZh" + block-size digit '1'-'9'. CONFIRMED needs the size sanity floor;
// a short magic prefix is a candidate.
func classifyBz2(body []byte) classification {
	if len(body) < 4 || string(body[:3]) != "BZh" || body[3] < '1' || body[3] > '9' {
		return classification{levelNone, "bzip2", "bzip2 magic (BZh<digit>) absent at offset 0"}
	}
	ev := fmt.Sprintf("bzip2 archive: magic %s; %d byte(s); magic-only family (no decompression)", magicHex(body, 4), len(body))
	if len(body) >= magicOnlyMinBytes {
		return classification{levelConfirmed, "bzip2", ev}
	}
	return classification{levelCandidate, "bzip2", ev + "; below size sanity floor"}
}

// classifyMagicOnly covers 7z and rar, which have no stdlib parser. The
// second signal is size/status sanity on top of the exact magic (plus, for
// 7z, the signature-header version major byte 0x00 at offset 6 when the
// body is long enough to carry it). The soft-404/WAF/root vetoes in the
// scanner are the control leg: a 404 page cannot magic-match. Magic present
// but short (or a bad 7z version byte) is a candidate; no magic is none.
func classifyMagicOnly(body []byte, format string, magic []byte, is7z bool) classification {
	if !bytes.HasPrefix(body, magic) {
		return classification{levelNone, format, format + " magic absent at offset 0"}
	}
	ev := fmt.Sprintf("%s archive: magic %s; %d byte(s); magic-only family (no parser, contents not read)", format, magicHex(body, len(magic)), len(body))
	if len(body) < magicOnlyMinBytes {
		return classification{levelCandidate, format, ev + "; below size sanity floor"}
	}
	if is7z && len(body) > 6 && body[6] != 0x00 {
		return classification{levelCandidate, format, ev + "; 7z version major byte sanity check failed"}
	}
	return classification{levelConfirmed, format, ev}
}

// classifySQL: >=2 distinct SQL dump pattern families confirm; exactly 1 is
// a candidate; plain text/HTML with none is no finding. Evidence records
// pattern names and occurrence counts only — never row data.
func classifySQL(body []byte) classification {
	hits := sqlPatternHits(body)
	if len(hits) == 0 {
		return classification{levelNone, "sql", "no SQL dump pattern in body"}
	}
	ev := fmt.Sprintf("sql dump: SQL patterns: %s (row contents not printed)", hitsEvidence(hits))
	if len(hits) >= 2 {
		return classification{levelConfirmed, "sql", ev}
	}
	return classification{levelCandidate, "sql", ev}
}

// classifySuffix covers .bak/.old/.orig/~/ .swp/.save/.backup/.copy/.1/.tmp
// copies: confirmation needs >=2 distinct content pattern families of the
// underlying file type in the body backed by >=2 distinct tokens (e.g.
// <?php plus a config define, or env KEY=VALUE lines plus a credential-like
// key name on a different token). Families sharing their only token (e.g.
// PASSWORD=x counting as both credential-name and env-KV) do not
// corroborate each other and stay candidates. A .bak serving an HTML page
// or generic text (no family) is no finding and can never confirm.
// Placeholder-valued pairs earn no token (#144): a placeholder-only
// body with a remaining structural family (e.g. <?php) is a candidate
// via that family, and a placeholder-only env body with no remaining
// family is still a candidate via hasPlaceholder (the file shape is
// real; the credentials are not) — degrade CONFIRMED->candidate,
// never silence a genuine conversion. Fix round B2 guard: the
// hasPlaceholder-alone candidate additionally requires
// preBlankHasFamily (the unblanked body matched a family, i.e. was
// at least candidate pre-blank); a benign placeholder in a body that
// matched nothing pre-blank stays none.
func classifySuffix(body []byte) classification {
	m := matchTextPatterns(body)
	if len(m.families) == 0 {
		if m.hasPlaceholder && m.preBlankHasFamily {
			return classification{levelCandidate, "suffix-copy", "suffix-copy content patterns: placeholder-valued assignment(s) present but earn no token (values redacted, contents not printed); insufficient distinct families/tokens for confirmation"}
		}
		return classification{levelNone, "suffix-copy", "no source/config content pattern family in body"}
	}
	ev := fmt.Sprintf("suffix-copy content patterns: %s (%d distinct token(s); values redacted, contents not printed)", strings.Join(m.families, ", "), len(m.tokens))
	if m.confirms() {
		return classification{levelConfirmed, "suffix-copy", ev}
	}
	note := "; insufficient distinct families/tokens for confirmation"
	if m.hasPlaceholder && m.preBlankHasFamily {
		note += "; placeholder-valued assignment token(s) excluded"
	}
	return classification{levelCandidate, "suffix-copy", ev + note}
}

// sqlPatternHits returns the distinct SQL dump patterns present, each with
// its occurrence count. Names/counts only — matched row data is never kept.
type sqlHit struct {
	name  string
	count int
}

var sqlPatterns = []struct {
	name    string
	needles []string
}{
	{"mysql-dump-header", []string{"-- mysql dump", "-- mariadb dump", "mysqldump"}},
	{"create-table", []string{"create table"}},
	{"insert-into", []string{"insert into"}},
	{"create-database", []string{"create database"}},
	{"postgres-copy", []string{"copy ", "from stdin"}},
}

func sqlPatternHits(body []byte) []sqlHit {
	lower := strings.ToLower(string(body))
	var hits []sqlHit
	for _, p := range sqlPatterns {
		count := 0
		for _, n := range p.needles {
			// postgres-copy needs both halves of the COPY ... FROM stdin
			// shape; the other families need any one needle.
			if p.name == "postgres-copy" {
				continue
			}
			count += strings.Count(lower, n)
		}
		if p.name == "postgres-copy" {
			if strings.Contains(lower, "copy ") && strings.Contains(lower, "from stdin") {
				count = strings.Count(lower, "from stdin")
			}
		}
		if count > 0 {
			hits = append(hits, sqlHit{p.name, count})
		}
	}
	return hits
}

func hitsEvidence(hits []sqlHit) string {
	if len(hits) == 0 {
		return "none"
	}
	parts := make([]string, len(hits))
	for i, h := range hits {
		parts[i] = fmt.Sprintf("%s x%d", h.name, h.count)
	}
	return strings.Join(parts, ", ")
}

// --- Text pattern families with token-level independence -------------------
//
// Family independence (fix round): counting matched families alone lets one
// token corroborate itself — `db_password` matched both php-config-define
// and credential-name, and `PASSWORD=x` matched both credential-name and
// env-key-value, confirming single-token bodies at High/High. Two guards
// now apply to the suffix-copy and single-file-gz families:
//
//  1. php-config-define requires define()/assignment SYNTAX (a define(
//     constant capture, or a $config-ish-variable assignment), never a
//     bare db_password word anywhere — mirroring exposedconfig's
//     phpConfigRe scoping.
//  2. Confirmation needs >=2 families AND >=2 distinct normalized tokens
//     across all matched families: a token claimed by one family does not
//     count again for another. Tokens are normalized matched shapes —
//     key/constant/variable NAMES and marker phrases, never values — and
//     only their COUNT is recorded in evidence.
//
// Token extraction per family (all lowercased):
//   - php-open-tag: token = the matched open tag ("<?php" / "<?=").
//   - php-config-define: token = the define() constant name or the
//     assigned $variable name captured by the syntax regexes.
//   - credential-name: token = the full word containing a credential
//     needle (needle occurrence expanded to [a-z0-9_-] boundaries, so
//     `password` inside `db_password` yields token `db_password`, and
//     `api_key` inside `anpu_api_key` yields the whole word).
//   - env-key-value: token = the KEY name of each KEY=VALUE line.
//   - xml-configuration: token = "<configuration".
//   - sql-dump-pattern: token = the matched SQL phrase ("create table",
//     "insert into", dump headers) — distinct phrases by construction.
//   - source-code-marker: token = the matched marker phrase, longest
//     needle wins where one needle prefixes another (shebang forms).
//
// The SQL/SQL.gz families do not use this matcher: their patterns are
// already distinct keyword phrases counted as separate hits, with the
// postgres-copy pattern requiring both of its halves to form one hit.
//
// Placeholder-token exclusion (#144): before matching, whole
// placeholder-valued env/php pairs are blanked (see
// blankPlaceholderSpans), so a pair like DB_PASSWORD=changeme or
// define('DB_PASSWORD','your-password-here') contributes no token to
// any family — the >=2-family/>=2-token confirms() contract is
// retained unchanged, and placeholder-only bodies degrade
// CONFIRMED->candidate (suffix: via the remaining structural family
// such as <?php, or via hasPlaceholder when no family remains AND
// the pre-blank body matched a family (preBlankHasFamily guard, fix
// round B2: a benign placeholder the unblanked body never matched —
// e.g. $foo = 'example' with no config-like token — can neither
// blank nor manufacture a candidate); gz: gzip proof already
// yields at least a candidate), never confirmation for a genuine
// conversion. The SQL family is
// unchanged: its tokens are structural phrases, not credential
// values. Non-placeholder values (bench canaries included) are
// untouched.
type textPatternMatch struct {
	families []string
	tokens   map[string]struct{}
	// hasPlaceholder reports that at least one placeholder-valued
	// assignment was blanked before matching (#144): its tokens earn
	// nothing. It may preserve a candidate tier ONLY for a genuine
	// conversion (preBlankHasFamily, fix round B2) — never manufacture
	// one from a benign placeholder the pre-blank body never matched.
	hasPlaceholder bool
	// preBlankHasFamily reports that token matching on the ORIGINAL
	// (unblanked) body matched at least one pattern family, i.e. the
	// pre-blank suffix level was at least candidate. The suffix
	// hasPlaceholder-alone candidate requires this guard; without it
	// (pre-blank none) the result stays none.
	preBlankHasFamily bool
}

func (m textPatternMatch) confirms() bool {
	return len(m.families) >= 2 && len(m.tokens) >= 2
}

func (m *textPatternMatch) add(family string, tokens ...string) {
	if len(tokens) == 0 {
		return
	}
	m.families = append(m.families, family)
	for _, tok := range tokens {
		m.tokens[tok] = struct{}{}
	}
}

var (
	credentialNameNeedles = []string{"password", "passwd", "api_key", "api-key", "secret_key", "credential"}
	sqlDumpFamilyNeedles  = []string{"-- mysql dump", "-- mariadb dump", "create table", "insert into"}
	sourceMarkerNeedles   = []string{"#!/usr/bin/", "#!/usr/bin/env", "package main", "using system", "public class", "import os", "import sys", "from django", "def initialize"}
	// phpConfigVarSubstrings mark an assigned $variable as config-like for
	// the php-config-define syntax leg (a bare `$x = 1` does not count).
	phpConfigVarSubstrings = []string{"db", "config", "secret", "pass", "api", "key", "token", "credential", "user", "host", "name", "env", "conf"}
)

// matchTextPatterns applies the #144 placeholder-token exclusion and
// returns the post-blank match. When placeholder spans were blanked,
// it also computes the PRE-BLANK level (core matching on the original
// body, at most twice the bounded-body scan cost, only when spans
// exist) and records preBlankHasFamily: hasPlaceholder may preserve a
// candidate only when the pre-blank level was at least candidate —
// a benign placeholder in a body that matched nothing pre-blank stays
// none and manufactures no tier (fix round B2).
func matchTextPatterns(body []byte) textPatternMatch {
	blanked, hadPlaceholder := blankPlaceholderSpans(body)
	if !hadPlaceholder {
		m := matchTextPatternsCore(body)
		m.preBlankHasFamily = len(m.families) > 0
		return m
	}
	m := matchTextPatternsCore(blanked)
	m.hasPlaceholder = true
	pre := matchTextPatternsCore(body)
	m.preBlankHasFamily = len(pre.families) > 0
	return m
}

// matchTextPatternsCore is the token/family matcher over one body
// text (already placeholder-blanked when called via
// matchTextPatterns, or the original body for the pre-blank level).
// #144 value-aware extraction has already happened in the blanking
// step: tokens derived from placeholder pairs earn nothing in ANY
// family below (php-config-define name, credential-name word, env
// key). Non-placeholder pairs and structural text are untouched; the
// SQL-family needles are structural phrases, never credential
// values, and placeholder whole-values cannot contain them. The
// >=2-family/>=2-token confirms() contract is unchanged.
func matchTextPatternsCore(body []byte) textPatternMatch {
	m := textPatternMatch{tokens: map[string]struct{}{}}
	lower := strings.ToLower(string(body))

	// php-open-tag: token = matched open tag.
	var phpOpen []string
	for _, n := range []string{"<?php", "<?="} {
		if strings.Contains(lower, n) {
			phpOpen = append(phpOpen, n)
		}
	}
	m.add("php-open-tag", phpOpen...)

	// php-config-define: SYNTAX only — define('NAME', ...) constant
	// captures plus config-like $variable assignments. A bare credential
	// word (db_password with no define/assignment around it) never matches.
	var phpCfg []string
	for _, mm := range phpDefineRe.FindAllStringSubmatch(string(body), -1) {
		phpCfg = append(phpCfg, strings.ToLower(mm[1]))
	}
	for _, mm := range phpAssignRe.FindAllStringSubmatch(string(body), -1) {
		if isPhpConfigVar(mm[1]) {
			phpCfg = append(phpCfg, strings.ToLower(mm[1]))
		}
	}
	m.add("php-config-define", phpCfg...)

	// credential-name: token = full word around each needle occurrence.
	m.add("credential-name", needleWordTokens(lower, credentialNameNeedles)...)

	// xml-configuration: token = the tag.
	if strings.Contains(lower, "<configuration") {
		m.add("xml-configuration", "<configuration")
	}

	// sql-dump-pattern: token = matched phrase.
	var sqlToks []string
	for _, n := range sqlDumpFamilyNeedles {
		if strings.Contains(lower, n) {
			sqlToks = append(sqlToks, n)
		}
	}
	m.add("sql-dump-pattern", sqlToks...)

	// source-code-marker: token = matched marker, longest needle wins
	// where needles overlap (#!/usr/bin/ is a prefix of #!/usr/bin/env).
	m.add("source-code-marker", longestNeedlesOnly(lower, sourceMarkerNeedles)...)

	// env-key-value: token = KEY name (lowercased) of each KEY=VALUE line.
	var envToks []string
	for _, mm := range envKVRe.FindAllStringSubmatch(string(body), -1) {
		envToks = append(envToks, strings.ToLower(mm[1]))
	}
	m.add("env-key-value", envToks...)

	return m
}

// needleWordTokens returns the distinct normalized word tokens containing
// any needle: each needle occurrence in the lowercased body is expanded to
// surrounding [a-z0-9_-] boundaries, so `password` in `db_password` yields
// `db_password` (one token, claimed once across families).
func needleWordTokens(lower string, needles []string) []string {
	seen := map[string]struct{}{}
	var out []string
	isTok := func(c byte) bool {
		return c == '_' || c == '-' || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
	}
	for _, n := range needles {
		for from := 0; ; {
			i := strings.Index(lower[from:], n)
			if i < 0 {
				break
			}
			i += from
			lo, hi := i, i+len(n)
			for lo > 0 && isTok(lower[lo-1]) {
				lo--
			}
			for hi < len(lower) && isTok(lower[hi]) {
				hi++
			}
			tok := lower[lo:hi]
			if _, dup := seen[tok]; !dup {
				seen[tok] = struct{}{}
				out = append(out, tok)
			}
			from = i + len(n)
		}
	}
	return out
}

// longestNeedlesOnly returns the needles present in lower, dropping any
// needle that is a substring of a longer present needle (one occurrence
// must not mint two tokens).
func longestNeedlesOnly(lower string, needles []string) []string {
	var present []string
	for _, n := range needles {
		if strings.Contains(lower, n) {
			present = append(present, n)
		}
	}
	var out []string
	for _, n := range present {
		drop := false
		for _, o := range present {
			if len(o) > len(n) && strings.Contains(o, n) {
				drop = true
				break
			}
		}
		if !drop {
			out = append(out, n)
		}
	}
	return out
}

// hasUstarMagic checks the tar ustar field at offset 257:
// "ustar\x00" (POSIX ustar) or "ustar " (GNU tar).
func hasUstarMagic(body []byte) bool {
	if len(body) < 263 {
		return false
	}
	return string(body[257:263]) == "ustar\x00" || string(body[257:263]) == "ustar "
}

// tarEntryNames lists tar header names from an in-memory stream. It reads
// headers only; entry data is skipped by the tar reader in memory and never
// surfaced. Listing stops at the first read error (including a bounded
// reader hitting its cap), keeping whatever names were already collected.
func tarEntryNames(r io.Reader) []string {
	tr := tar.NewReader(r)
	var names []string
	for {
		hdr, err := tr.Next()
		if err != nil {
			break
		}
		names = append(names, hdr.Name)
	}
	return names
}

// listingConfirms is the archive second signal: >=2 entries, or >=1
// backup-ish entry name. A single index.html/README-only listing does not
// confirm (candidate); a single config.php entry does.
func listingConfirms(names []string) bool {
	if len(names) >= 2 {
		return true
	}
	for _, n := range names {
		if isBackupishEntry(n) {
			return true
		}
	}
	return false
}

// backupishEntryNeedles mark an archive entry whose NAME suggests backup /
// configuration / credential content. Names are evidence-safe (contents are
// never read).
var backupishEntryNeedles = []string{
	"config", "secret", "credential", ".env", ".sql", "dump",
	"backup", ".conf", ".ini", ".key", ".pem", "wp-config",
}

func isBackupishEntry(name string) bool {
	lower := strings.ToLower(name)
	for _, n := range backupishEntryNeedles {
		if strings.Contains(lower, n) {
			return true
		}
	}
	return false
}

// gunzipPrefix parses a gzip header and reads a bounded decompressed prefix.
// ok=false means the header did not parse.
func gunzipPrefix(body []byte) (prefix []byte, ok bool) {
	gz, err := gzip.NewReader(io.LimitReader(bytes.NewReader(body), maxGzipInputBytes))
	if err != nil {
		return nil, false
	}
	defer func() { _ = gz.Close() }()
	prefix, _ = io.ReadAll(io.LimitReader(gz, maxDecompressedTextBytes))
	return prefix, true
}

func magicHex(body []byte, n int) string {
	return magicHexAt(body, 0, n)
}

func magicHexAt(body []byte, off, n int) string {
	if off >= len(body) {
		return "(empty)"
	}
	end := off + n
	if end > len(body) {
		end = len(body)
	}
	return fmt.Sprintf("%x", body[off:end])
}

// archiveEvidence formats format + magic hex + entry count and up to
// maxEvidenceEntryNames sanitized entry names. Contents are never read.
func archiveEvidence(label string, magic string, names []string) string {
	shown := names
	suffix := ""
	if len(shown) > maxEvidenceEntryNames {
		shown = shown[:maxEvidenceEntryNames]
		suffix = ", ..."
	}
	clean := make([]string, len(shown))
	for i, n := range shown {
		clean[i] = evidenceEntryName(n)
	}
	return fmt.Sprintf("%s: magic %s; %d entr%s (%s%s); entry contents not read",
		label, magic, len(names), plural(len(names)), strings.Join(clean, ", "), suffix)
}

func evidenceEntryName(name string) string {
	name = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, name)
	if len(name) > maxEvidenceEntryNameLen {
		name = name[:maxEvidenceEntryNameLen] + "…"
	}
	return name
}

func plural(n int) string {
	if n == 1 {
		return "y"
	}
	return "ies"
}
