// Package backup implements backup file discovery for Phase 12E.
//
// # What it detects
//
// Web servers often retain editor swap files, backup copies, and archive
// snapshots of files that were originally intended to be private. Common
// causes:
//
//   - Text editors: vi/vim leave .swp files; nano leaves backups as file~
//   - Deployment tools: copying files with cp -p creates .bak/.orig/.old copies
//   - Compressed archives left in place after extraction
//
// When a source file (e.g. /config.php) is accidentally exposed alongside its
// backup (/config.php.bak), the backup typically serves the raw source code
// rather than executing it — the web server does not recognise the extension
// and serves it as text/plain. This reveals application logic, credentials,
// database connection strings, and API keys embedded in code.
//
// # Strategy
//
// For each discovered endpoint URL, plus a fixed root-level list:
//  1. Derive candidate backup paths by appending common backup suffixes
//     (.bak, .old, .orig, ~, .swp, .save, .backup, .copy, .1, .tmp) to the
//     first few file-like endpoints, and probe the root archive/SQL/suffix
//     paths in rootBackupPaths (zip/tar/tar.gz/gzip/bzip2/7z/rar/sql/
//     sql.gz/suffix-copy families — see classify.go).
//  2. Probe each candidate with GET.
//  3. Classify the body with the per-family corroboration contract in
//     classify.go: CONFIRMED (High/High, grade-driving) requires
//     format-specific content proof (archive magic bytes plus a parseable
//     listing for zip/tar/tar.gz, gzip+decompressed patterns for .gz/.sql.gz,
//     exact magic plus size sanity for 7z/rar/bzip2, >=2 SQL patterns, or
//     >=2 content pattern families on >=2 distinct tokens for suffix/gz
//     copies) plus a second distinct
//     signal where the class allows one. Weaker positive signals are
//     Medium/Medium candidates under the pre-sharpening title; no format
//     signal at all (e.g. an HTML page served at a .zip/.bak path) is no
//     finding. The soft-404 baseline, site-root shell template, and WAF
//     block vetoes apply before classification, exactly as before.
//  4. /config.php.bak and /web.config.bak are owned by the exposedconfig
//     engine (content-pattern confirmed there, 2026-12-10) and are
//     partitioned out of this scanner's probe generation so the same URL
//     is never double-confirmed by two engines.
//
// # Archive safety (hard rule)
//
// Archives are never extracted to disk: no temp files, no tar/zip writes.
// Confirmation reads entry names / bounded decompressed prefixes from the
// in-memory response body only (see classify.go caps). Entry contents are
// never opened or printed.
//
// # Concurrency and budget
//
// Probes run with bounded concurrency (8 goroutines). Every request —
// soft-404 control, site-root fetch, and each probe — is charged to the
// shared stage ledger via scanner.ChargeBudget. Worst case per scan is
// 1 control + 1 root fetch + len(rootBackupPaths) root probes +
// maxEndpointBases*len(backupSuffixes) endpoint probes = 72 requests,
// the declared stage cap (see backupStageBudget).
//
// # CWE / OWASP
//
// CWE-530: Exposure of Backup File to an Unauthorized Control Sphere
// OWASP A05:2021 — Security Misconfiguration
package backup

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Marwanmorsy999/anpu/internal/adaptive"
	"github.com/Marwanmorsy999/anpu/internal/fpmatch"
	anpuhttp "github.com/Marwanmorsy999/anpu/internal/http"
	"github.com/Marwanmorsy999/anpu/internal/scanner"
	"github.com/Marwanmorsy999/anpu/pkg/models"
)

// backupSuffixes are appended to each discovered endpoint path to produce
// candidate backup file paths (suffix-copy family).
var backupSuffixes = []string{
	".bak",
	".old",
	".orig",
	"~",
	".swp",
	".save",
	".backup",
	".copy",
	".1",
	".tmp",
}

// exposedConfigOwnedPaths are root paths owned (and content-confirmed) by
// the exposedconfig engine. This scanner partitions them out of its own
// probe generation so /config.php.bak and /web.config.bak are never
// double-reported. Non-root copies (e.g. /sub/config.php.bak, which
// exposedconfig does not probe) remain this scanner's suffix family.
var exposedConfigOwnedPaths = map[string]bool{
	"/config.php.bak": true,
	"/web.config.bak": true,
}

func isExposedConfigOwnedPath(path string) bool {
	return exposedConfigOwnedPaths[path]
}

// rootBackupPaths are probed unconditionally at the target root, grouped by
// family. They complement (not duplicate) the dirs scanner wordlist and the
// exposedconfig probe list (see the partition note above).
var rootBackupPaths = []struct {
	path   string
	note   string
	family backupFamily
}{
	{"/backup.zip", "compressed backup archive", famZip},
	{"/backup.tar", "uncompressed backup archive", famTar},
	{"/backup.tgz", "compressed backup archive", famTarGz},
	{"/site.tar.gz", "site archive", famTarGz},
	{"/backup.tar.bz2", "compressed backup archive", famBz2},
	{"/backup.7z", "compressed backup archive", fam7z},
	{"/backup.rar", "compressed backup archive", famRar},
	{"/backup.gz", "compressed backup file", famGz},
	{"/www.zip", "site archive", famZip},
	{"/htdocs.zip", "site archive", famZip},
	{"/web.zip", "site archive", famZip},
	{"/app.zip", "application archive", famZip},
	{"/database.sql", "database dump", famSQL},
	{"/db_backup.sql", "database dump", famSQL},
	{"/mysqldump.sql", "database dump", famSQL},
	{"/dump.sql", "database dump", famSQL},
	{"/schema.sql", "database schema", famSQL},
	{"/data.sql", "database dump", famSQL},
	{"/prod.sql", "production database dump", famSQL},
	{"/db.sql.gz", "compressed database dump", famSQLGz},
	{"/index.php.bak", "PHP source backup", famSuffix},
	{"/config.yml.bak", "configuration backup", famSuffix},
	{"/config.yaml.bak", "configuration backup", famSuffix},
	{"/application.properties.bak", "Spring Boot configuration backup", famSuffix},
	{"/appsettings.json.bak", "ASP.NET configuration backup", famSuffix},
	{"/.env.bak", "environment file backup", famSuffix},
	{"/.env.save", "environment file backup", famSuffix},
	{"/wp-config.php~", "WordPress configuration vim swap", famSuffix},
	{"/LocalSettings.php.bak", "MediaWiki configuration backup", famSuffix},
	{"/configuration.php.bak", "Joomla configuration backup", famSuffix},
}

// maxEndpointBases caps per-endpoint probe generation. maxProbes caps total
// probe requests (excluding the 2 baseline/root fetches): the root list is
// probed first so canonical archive/SQL names are never starved by
// endpoint-rich targets, then endpoint suffix probes fill the remainder.
// Findings are bounded by the probe list itself (no separate findings cap:
// exposure at many distinct paths is distinct signal, not volume noise).
const (
	maxEndpointBases = 4
	maxProbes        = 70 // len(rootBackupPaths)=30 + 4*10 endpoint suffixes = 70
)

// backupStageBudget is the declared stage cap: 1 soft-404 control + 1 site
// root fetch + len(rootBackupPaths) root probes + maxEndpointBases *
// len(backupSuffixes) endpoint probes. It must match the Stage.Budget for
// the Backup label in cmd/anpu/pipeline_stages.go (72 with the current
// lists: 2 + 30 + 40). The parity test asserts this arithmetic.
const backupStageBudget = 72

// Scanner implements scanner.Scanner for backup file discovery.
type Scanner struct {
	client *anpuhttp.Client
}

func New(client *anpuhttp.Client) *Scanner          { return &Scanner{client: client} }
func (s *Scanner) Name() string                     { return "backup-scanner" }
func (s *Scanner) Available(_ context.Context) bool { return true }

type probe struct {
	url    string
	note   string
	family backupFamily
}

type probeResult struct {
	url     string
	finding *models.Finding
}

func (s *Scanner) Run(ctx context.Context, sc *scanner.ScanContext) (result scanner.StageResult, err error) {
	var budgetExhausted atomic.Bool
	defer func() {
		if budgetExhausted.Load() {
			result.Warnings = append(result.Warnings, scanner.BudgetExhaustedWarning(sc))
		}
	}()
	if class, reason := adaptive.SurfaceClass(sc.Endpoints, sc.Technologies, sc.Auth.IsAuthenticated()); class == adaptive.ClassStaticMarketing {
		return scanner.StageResult{Skipped: "Backup-file search skipped: " + reason}, nil
	}

	// Every request the stage issues is charged to the shared ledger
	// exactly once, before it is issued (parity: httptest hits ==
	// Ledger.Count("Backup")).
	get := func(url string) *anpuhttp.Response {
		if err := scanner.ChargeBudget(sc); err != nil {
			budgetExhausted.Store(true)
			return nil
		}
		resp, err := s.client.Get(ctx, url)
		if err != nil || resp == nil {
			return nil
		}
		return resp
	}

	// --- Soft-404 baseline + app-shell root template ---
	// Fetch a fixed unlikely path to detect catch-all routers, plus the
	// site root so SPA shells served for missing files are suppressed
	// with the same template matching as dirs/active (fpmatch).
	baselineTmpl := fpmatch.Template{}
	if resp := get(baseURL(sc.Target.Raw) + "/anpu-backup-baseline-check-xyz123"); resp != nil && resp.StatusCode == 200 {
		baselineTmpl = fpmatch.NewTemplate(resp.Body)
	}
	var rootTmpl fpmatch.Template
	if resp := get(baseURL(sc.Target.Raw) + "/"); resp != nil {
		rootTmpl = fpmatch.NewTemplate(resp.Body)
	}

	// --- Build probe list (root families first, then endpoint suffixes) ---
	var probes []probe
	seen := map[string]bool{}

	base := baseURL(sc.Target.Raw)
	for _, rb := range rootBackupPaths {
		if len(probes) >= maxProbes {
			break
		}
		if isExposedConfigOwnedPath(rb.path) {
			continue // partitioned to exposedconfig (see package comment)
		}
		u := base + rb.path
		if seen[u] {
			continue
		}
		seen[u] = true
		probes = append(probes, probe{u, rb.note, rb.family})
	}

	// Per-endpoint backup suffix probes (first few file-like endpoints
	// only — unbounded generation is the ultra wall-time sink).
	endpointBases := 0
	for _, ep := range sc.Endpoints {
		if endpointBases >= maxEndpointBases || len(probes) >= maxProbes {
			break
		}
		// Only generate backup probes for page and asset endpoints with file-like paths.
		if ep.Category == models.EndpointAPI {
			continue
		}
		path := pathOf(ep.URL)
		if path == "" || path == "/" || !hasFileExtension(path) {
			continue
		}
		endpointBases++
		for _, suffix := range backupSuffixes {
			if len(probes) >= maxProbes {
				break
			}
			candidatePath := path + suffix
			if isExposedConfigOwnedPath(candidatePath) {
				continue // partitioned to exposedconfig
			}
			candidate := baseURL(ep.URL) + candidatePath
			if seen[candidate] {
				continue
			}
			seen[candidate] = true
			probes = append(probes, probe{candidate, "backup of " + path, famSuffix})
		}
	}

	// --- Concurrent probe dispatch ---
	sem := make(chan struct{}, 8)
	results := make(chan probeResult, len(probes))
	var wg sync.WaitGroup

	for _, p := range probes {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(p probe) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			f := s.probe(ctx, p, baselineTmpl, rootTmpl, sc.Target.Raw, get)
			results <- probeResult{url: p.url, finding: f}
		}(p)
	}

	go func() {
		wg.Wait()
		close(results)
	}()

	// Findings are collected in arrival order; the pipeline merges in
	// stage order per stage, and dedup/scoring are order-independent for
	// distinct URLs. Probe order above is deterministic; arrival order
	// is not, and no claim depends on it.
	var findings []models.Finding
	for pr := range results {
		if pr.finding != nil {
			findings = append(findings, *pr.finding)
		}
	}

	if len(probes) > 0 && sc.Verbose {
		result.Warnings = append(result.Warnings, fmt.Sprintf(
			"backup-scanner: probed %d candidate backup paths, found %d exposed files",
			len(probes), len(findings),
		))
	}

	result.Findings = findings
	return result, nil
}

// probe GETs a single candidate URL and classifies the body with the
// per-family corroboration contract (classify.go). Returns nil for
// non-findings (including non-200 responses, soft-404/app-shell templates,
// and WAF block pages — all vetoes run before classification).
func (s *Scanner) probe(_ context.Context, p probe, baseline, root fpmatch.Template, target string, get func(string) *anpuhttp.Response) *models.Finding {
	resp := get(p.url)
	if resp == nil {
		return nil
	}

	// Only 200/206 count as present.
	if resp.StatusCode != 200 && resp.StatusCode != 206 {
		return nil
	}

	// WAF/vendor block pages served as 200 are not backup files.
	if fpmatch.IsWAFBlockPage(resp.Body) {
		return nil
	}

	// Soft-404 / app-shell check with the shared template matcher
	// (exact normalized hash or ≥0.80 word similarity vs the catch-all
	// baseline, ≥0.85 vs the site root shell).
	if baseline.Has && fpmatch.MatchesTemplate(resp.Body, fpmatch.CatchAllDetect, baseline) {
		return nil
	}
	if root.Has && fpmatch.MatchesTemplate(resp.Body, fpmatch.ShellMatch, root) {
		return nil
	}

	cls := classifyBody(p.family, resp.Body)
	if cls.level == levelNone {
		return nil
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	detail := p.note + ": " + cls.evidence

	severity := models.SeverityMedium
	confidence := models.ConfidenceMedium
	titlePrefix := "Backup file exposed"
	if cls.level == levelConfirmed {
		// Grade-driving tier (High/High): format proof plus the second
		// signal is earned, so the pre-sharpening Content-Type downgrade
		// (application/* → Medium) no longer applies — magic/listing
		// proof outranks a header.
		severity = models.SeverityHigh
		confidence = models.ConfidenceHigh
		titlePrefix = "Backup file exposed confirmed"
	}

	levelWord := "candidate"
	if cls.level == levelConfirmed {
		levelWord = "confirmed"
	}

	return &models.Finding{
		ID:    fmt.Sprintf("backup-file-exposed-%d", time.Now().UnixNano()),
		Title: fmt.Sprintf("%s: %s (%s)", titlePrefix, p.url, detail),
		Description: fmt.Sprintf(
			"The backup file at %s returned HTTP %d with a %d-byte body classified as a %s %s backup artifact. "+
				"Backup files typically bypass application-level access controls and may reveal "+
				"source code, credentials, database connection strings, or configuration secrets. "+
				"Note: %s. Archive contents are never extracted or printed; only format proof (magic bytes, entry names, pattern names/counts) is recorded.",
			p.url, resp.StatusCode, len(resp.Body), cls.format, levelWord, detail,
		),
		Severity:        severity,
		Confidence:      confidence,
		Category:        models.CategoryVulnerability,
		CWE:             "CWE-530",
		OWASP:           "A05:2021 - Security Misconfiguration",
		Target:          target,
		URL:             p.url,
		Source:          models.SourceBackup,
		DetectionMethod: fmt.Sprintf("GET %s → HTTP %d, body %d bytes; %s", p.url, resp.StatusCode, len(resp.Body), cls.evidence),
		Evidence: models.Evidence{
			Observed:       fmt.Sprintf("HTTP %d at %s — %d bytes, Content-Type: %s; format %s; %s", resp.StatusCode, p.url, len(resp.Body), ct, cls.format, cls.evidence),
			Location:       p.url,
			RequestSummary: fmt.Sprintf("GET %s", p.url),
		},
		Impact: "Exposed backup files may contain hard-coded credentials, API keys, database passwords, " +
			"and application logic that enables further attacks. Source code disclosure significantly " +
			"reduces the effort required to find injection vulnerabilities and business logic flaws.",
		Remediation: "Remove backup files from web-accessible directories. Configure your web server to " +
			"return 403 for common backup extensions (*.bak, *.old, *~, *.swp). " +
			"Add these patterns to your .gitignore and deployment pipeline exclude list. " +
			"Use a secrets manager (AWS Secrets Manager, HashiCorp Vault) instead of embedding credentials in config files.",
		References: []string{
			"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information",
			"https://cwe.mitre.org/data/definitions/530.html",
		},
		FirstSeen: time.Now(),
	}
}

// pathOf returns the path component of a URL string.
func pathOf(rawURL string) string {
	for _, prefix := range []string{"https://", "http://"} {
		if strings.HasPrefix(strings.ToLower(rawURL), prefix) {
			rest := rawURL[len(prefix):]
			slash := strings.Index(rest, "/")
			if slash < 0 {
				return "/"
			}
			path := rest[slash:]
			// Strip query and fragment.
			if q := strings.IndexAny(path, "?#"); q >= 0 {
				path = path[:q]
			}
			return path
		}
	}
	return ""
}

// baseURL returns scheme://host from a URL string.
func baseURL(rawURL string) string {
	for _, prefix := range []string{"https://", "http://"} {
		lower := strings.ToLower(rawURL)
		if strings.HasPrefix(lower, prefix) {
			rest := rawURL[len(prefix):]
			slash := strings.Index(rest, "/")
			if slash < 0 {
				return rawURL
			}
			return prefix + rest[:slash]
		}
	}
	return rawURL
}

// hasFileExtension returns true when the path ends with a file extension
// (i.e. the last path segment contains a dot after the first character).
func hasFileExtension(path string) bool {
	// Get the last segment after the final slash.
	last := path
	if idx := strings.LastIndex(path, "/"); idx >= 0 {
		last = path[idx+1:]
	}
	// A dot after the first character indicates an extension.
	return len(last) > 1 && strings.Contains(last[1:], ".")
}
