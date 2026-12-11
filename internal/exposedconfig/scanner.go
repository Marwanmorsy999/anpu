// Package exposedconfig probes for exposed VCS metadata, environment
// files, and infra/config dumps (/.svn/entries, /.hg/requires,
// /.bzr/README, /.env*, /.DS_Store, /web.config, /docker-compose.yml,
// /.aws/credentials, /web.config.bak, /config.php.bak). At most 14
// requests (control + 12 probes + one lazy root fetch on the first
// marker match), GET-only, read-only. A 200 whose body carries the
// file class's content patterns — and differs from the soft-404
// control — is a finding.
//
// Confirmation contract (2026-12-10): a CONFIRMED finding
// (High/High — the grade-driving tier, consistent with the
// pre-existing .env tier in this package) requires the class's
// primary content pattern PLUS a second distinct pattern family in
// the same body (see classify.go for the per-class patterns and
// thresholds). Status/existence alone never confirms, and a single
// weak pattern is a Medium/Medium candidate (env candidates keep
// their pre-sharpening titles; the new config classes use
// "Possible exposed …" candidate titles). Legacy VCS/DS_Store
// markers keep their pre-existing single-marker tier (Medium/High).
//
// Redaction (hard rule): findings never contain matched secret
// values or body excerpts. Evidence names pattern types, presence,
// and counts — env evidence may list key NAMES (not secret) plus the
// pair count, never values.
package exposedconfig

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/Marwanmorsy999/anpu/internal/fpmatch"
	anpuhttp "github.com/Marwanmorsy999/anpu/internal/http"
	"github.com/Marwanmorsy999/anpu/internal/scanner"
	"github.com/Marwanmorsy999/anpu/pkg/models"
)

// Scanner implements scanner.Scanner.
type Scanner struct {
	client *anpuhttp.Client
}

// New builds a Scanner.
func New(client *anpuhttp.Client) *Scanner { return &Scanner{client: client} }

// Name implements scanner.Scanner.
func (s *Scanner) Name() string { return "exposedconfig" }

// Available implements scanner.Scanner.
func (s *Scanner) Available(_ context.Context) bool { return true }

type probeKind int

const (
	kindLegacy probeKind = iota
	kindEnv
	kindWebConfig
	kindCompose
	kindAWSCreds
	kindPHPBak
)

type probe struct {
	path           string
	kind           probeKind
	marker         *regexp.Regexp // legacy classes only
	legacyName     string         // legacy evidence pattern name
	titleConfirmed string
	titleCandidate string // pre-sharpening title preserved for candidates
}

// probes is the bounded, deterministic path list. Worst case per scan
// is flat (one target base): 1 control + len(probes) probes + 1 lazy
// root fetch = 14 requests, the declared stage cap.
var probes = []probe{
	{"/.svn/entries", kindLegacy, regexp.MustCompile(`(?m)^(dir|file)\s*$|svn:this_dir`), "svn entries", "Exposed Subversion metadata (/.svn/entries)", "Exposed Subversion metadata (/.svn/entries)"},
	{"/.hg/requires", kindLegacy, regexp.MustCompile(`(?m)^(revlogv1|generaldelta|store|fncache)`), "hg requires", "Exposed Mercurial metadata (/.hg/requires)", "Exposed Mercurial metadata (/.hg/requires)"},
	{"/.bzr/README", kindLegacy, regexp.MustCompile(`(?i)bazaar`), "bzr readme", "Exposed Bazaar metadata (/.bzr/README)", "Exposed Bazaar metadata (/.bzr/README)"},
	{"/.env", kindEnv, nil, "", "Exposed environment file confirmed (/.env)", "Exposed environment file (/.env)"},
	{"/.env.local", kindEnv, nil, "", "Exposed environment file confirmed (/.env.local)", "Exposed environment file (/.env.local)"},
	{"/.env.production", kindEnv, nil, "", "Exposed environment file confirmed (/.env.production)", "Exposed environment file (/.env.production)"},
	{"/.DS_Store", kindLegacy, regexp.MustCompile(`Bud1|DS_Store`), "ds_store", "Exposed macOS .DS_Store", "Exposed macOS .DS_Store"},
	{"/web.config", kindWebConfig, nil, "", "Exposed IIS configuration confirmed (/web.config)", "Possible exposed IIS configuration (/web.config)"},
	{"/docker-compose.yml", kindCompose, nil, "", "Exposed Docker Compose file confirmed (/docker-compose.yml)", "Possible exposed Docker Compose file (/docker-compose.yml)"},
	{"/.aws/credentials", kindAWSCreds, nil, "", "Exposed cloud credentials confirmed (/.aws/credentials)", "Possible exposed cloud credentials (/.aws/credentials)"},
	{"/web.config.bak", kindWebConfig, nil, "", "Exposed IIS configuration backup confirmed (/web.config.bak)", "Possible exposed IIS configuration backup (/web.config.bak)"},
	{"/config.php.bak", kindPHPBak, nil, "", "Exposed PHP configuration backup confirmed (/config.php.bak)", "Possible exposed PHP configuration backup (/config.php.bak)"},
}

// Run implements scanner.Scanner.
func (s *Scanner) Run(ctx context.Context, sc *scanner.ScanContext) (result scanner.StageResult, err error) {
	budgetExhausted := false
	defer func() {
		if budgetExhausted {
			result.Warnings = append(result.Warnings, scanner.BudgetExhaustedWarning(sc))
		}
	}()
	get := func(path string) *anpuhttp.Response {
		if err := scanner.ChargeBudget(sc); err != nil {
			budgetExhausted = true
			return nil
		}
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		resp, err := s.client.Get(cctx, strings.TrimSuffix(sc.Target.Raw, "/")+path)
		if err != nil || resp == nil {
			return nil
		}
		return resp
	}

	controlWords := map[string]struct{}{}
	if control := get("/anpu-exposedconfig-control-404"); control != nil {
		controlWords = wordSet(control.Body)
	}

	// Lazy app-shell root (Phase 2): fetched only on the first marker
	// match so the common no-finding path costs nothing extra. A probe
	// matching the site root template is the SPA shell, not the file.
	var rootWords map[string]struct{}
	rootFetched := false
	ensureRoot := func() {
		if rootFetched {
			return
		}
		rootFetched = true
		if root := get("/"); root != nil && len(root.Body) > 0 {
			rootWords = wordSet(root.Body)
		}
	}

	var findings []models.Finding
	for _, p := range probes {
		resp := get(p.path)
		if budgetExhausted {
			break
		}
		if resp == nil || resp.StatusCode != 200 || len(resp.Body) == 0 {
			continue
		}
		body := string(resp.Body)
		level, evidence := classify(p, body)
		if level == levelNone {
			continue
		}
		if overlap(wordSet(resp.Body), controlWords) > 0.85 {
			continue // baseline-subtract: same page as control
		}
		if fpmatch.IsWAFBlockPage(resp.Body) {
			continue // WAF block page served as 200, not the requested file
		}
		ensureRoot()
		if len(rootWords) > 0 && overlap(wordSet(resp.Body), rootWords) > 0.85 {
			continue // app-shell: same page as site root
		}
		sev, conf, title := models.SeverityMedium, models.ConfidenceMedium, p.titleCandidate
		if level == levelConfirmed {
			title = p.titleConfirmed
			conf = models.ConfidenceHigh
			if p.kind != kindLegacy {
				sev = models.SeverityHigh
			}
			// Legacy classes keep their pre-existing Medium/High tier;
			// sharpened classes confirm at High/High (grade-driving),
			// matching the pre-existing .env tier.
		}
		findings = append(findings, models.Finding{
			ID:              "exposedconfig-" + slug(p.path),
			Title:           title,
			Description:     description(p, level),
			Severity:        sev,
			Confidence:      conf,
			Category:        models.CategoryExposure,
			CWE:             "CWE-538",
			Target:          sc.Target.Raw,
			URL:             strings.TrimSuffix(sc.Target.Raw, "/") + p.path,
			Evidence:        models.Evidence{Observed: evidence, Location: p.path},
			Source:          models.SourceRecon,
			DetectionMethod: "content-pattern probe with 404 baseline (exposedconfig, ≤14 requests)",
			Remediation:     "Deny these paths at the edge; rotate any exposed secret.",
		})
	}
	return scanner.StageResult{Findings: findings}, nil
}

func description(p probe, level contentLevel) string {
	base := fmt.Sprintf("The path %s is publicly readable and its body matches %s content patterns. Deny these paths at the edge and rotate any exposed secret. Reproduce: curl -s TARGET%s.", p.path, kind(p), p.path)
	if level == levelCandidate && p.kind != kindLegacy {
		return base + " Only a single content pattern matched, so this is a candidate: verify the file contents manually before acting."
	}
	return base
}

func kind(p probe) string {
	switch p.kind {
	case kindEnv:
		return "environment-secret"
	case kindWebConfig, kindPHPBak:
		return "application-configuration"
	case kindCompose:
		return "infrastructure-configuration"
	case kindAWSCreds:
		return "cloud-credential"
	default:
		return "version-control"
	}
}

func slug(path string) string {
	s := strings.ToLower(strings.Trim(path, "/"))
	s = strings.ReplaceAll(s, ".", "")
	s = strings.ReplaceAll(s, "/", "-")
	return s
}

func wordSet(b []byte) map[string]struct{} {
	out := map[string]struct{}{}
	for _, w := range strings.Fields(strings.ToLower(string(b))) {
		if len(w) > 2 {
			out[w] = struct{}{}
		}
	}
	return out
}

func overlap(a, b map[string]struct{}) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	n := 0
	for w := range a {
		if _, ok := b[w]; ok {
			n++
		}
	}
	return float64(n) / float64(len(a))
}
