// Package redirectpack probes open redirects (Wave 1 item 38) with a
// corroboration matrix against redirect-ish parameters (next,
// redirect, url, return, continue, dest, target, r, u, callback):
// scheme-relative, absolute, backslash, encoded and triple-slash
// forms, plus own-host allowlist-userinfo heuristics, all aimed at a
// per-run unique "<nonce>.external.invalid" sentinel host the scanner
// controls. Location is classified browser-equivalently (see
// redirect_classify.go) and never followed — the destination is not
// visited, so the sentinel host is never resolved.
//
// Corroboration contract (mirroring the embedded-dalfox contract in
// internal/integrations/dalfox_xss.go):
//
//   - CONFIRMED (High/High, grade-driving): per parameter, a benign
//     internal baseline ("/") whose Location class is internal
//     (none/relative/same-host/subdomain), an encoded control that
//     does NOT redirect to the sentinel, and at least two DISTINCT
//     variant families redirecting to the sentinel host. Title:
//     "Open redirect confirmed in parameter …". Only a 3xx
//     response's Location counts toward a family hit or candidate
//     anchor — a 200 carrying a sentinel Location does not navigate
//     in a browser and is ignored. (Distinctness is by construction
//     family: a generic https://-prefix reflector can confirm via
//     absolute + allowlist-absolute — both are https://-prefixed
//     landings on the sentinel; that is the documented taxonomy.)
//   - CANDIDATE (Medium/Medium): any single-family sentinel redirect
//     or any other external redirect — the pre-corroboration finding
//     shape and title ("Open redirect via …") preserved, tier capped
//     at Medium/Medium so a single signal never drives the grade.
//   - Dangerous schemes (javascript:/data: surviving into Location)
//     keep their pre-existing High finding and precedence: they are
//     probed only when no external redirect was observed, matching
//     the old payload order (external forms were tried — and broke
//     the loop — before the danger forms). Like variant hits, only
//     a 3xx response's Location counts — browsers never navigate a
//     non-3xx Location, so the legacy any-status danger behavior is
//     retired.
//
// Budget: GET-only, one parameter per target URL (deterministically
// the highest-priority redirect-ish name, else the alphabetically
// first parameter — parameters beyond the first are not tested by
// this pack; the Active engine tests every parameter vector), at
// most redirectMaxTargets targets. Worst case per parameter is
// 1 baseline + 1 control + 12 variants + 3 danger probes = 17
// requests, so the stage declares 6 × 17 = 102. Target selection is
// deterministic: endpoints are ranked by redirect-ish parameter
// priority, then parameter name, then URL, and deduplicated by
// path+parameter; beyond the cap, later-ranked endpoints are not
// tested by this pack. Every issued request is charged to the ledger
// exactly once before it is issued; exhaustion warns and skips
// (findings already earned by a completed corroboration are kept).
package redirectpack

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	anpuhttp "github.com/Marwanmorsy999/anpu/internal/http"
	"github.com/Marwanmorsy999/anpu/internal/scanner"
	"github.com/Marwanmorsy999/anpu/pkg/models"
)

var redirectParams = []string{"next", "redirect", "url", "return", "continue", "dest", "target", "r", "u", "callback"}

// redirectMaxTargets bounds tested target URLs per scan (see the
// package comment for the ranking/cap bias).
const redirectMaxTargets = 6

// redirectRequestsPerParam is the worst-case request count for one
// parameter: baseline + control + 12 variants + 3 danger probes.
const redirectRequestsPerParam = 17

const redirectDetectionMethod = "open-redirect corroboration pack (redirectpack, ≤102 requests)"

var dangerPayloads = []struct {
	name    string
	payload string
}{
	{"javascript-scheme", "javascript:alert(1)"},
	{"data-scheme", "data:text/html,anpu"},
	{"crlf-guard", "%0d%0aX-Anpu:1"},
}

// Scanner implements scanner.Scanner.
type Scanner struct {
	client *anpuhttp.Client
}

// New builds a Scanner.
func New(client *anpuhttp.Client) *Scanner { return &Scanner{client: client} }

// Name implements scanner.Scanner.
func (s *Scanner) Name() string { return "redirectpack" }

// Available implements scanner.Scanner.
func (s *Scanner) Available(_ context.Context) bool { return true }

// externalLocation reports whether loc points off-site under the
// classifier in redirect_classify.go: external-sentinel or
// external-other. Same-host and same-registrable-domain targets
// (www., app., regional subdomains) are NOT external: a redirect that
// stays inside the site's own domain is not an open redirect
// (CWE-601 needs an attacker-controlled external destination).
// Retained for callers/tests of the pre-corroboration shape; the
// corroboration path classifies per probe instead.
func externalLocation(loc, targetHost string) bool {
	cls := classifyRedirectLocation(loc, targetHost, "")
	return cls == locSentinel || cls == locExternal
}

// Run implements scanner.Scanner.
func (s *Scanner) Run(ctx context.Context, sc *scanner.ScanContext) (result scanner.StageResult, err error) {
	budgetExhausted := false
	defer func() {
		if budgetExhausted {
			result.Warnings = append(result.Warnings, scanner.BudgetExhaustedWarning(sc))
		}
	}()
	targetHost := cleanRedirectHost(sc.Target.Host)
	sentinel := fmt.Sprintf("anpu-%d.external.invalid", time.Now().UnixNano())

	// noFollow issues one GET without following redirects, so the
	// Location header is inspected exactly and the destination is
	// never visited. Only in-scope same-host URLs are ever requested.
	// The charge happens before the request: a denied charge issues
	// nothing (ledger parity), an issued request is charged exactly
	// once even if the transport then fails.
	noFollow := func(u string) (status int, location string, attempted bool) {
		if cerr := scanner.ChargeBudget(sc); cerr != nil {
			budgetExhausted = true
			return 0, "", false
		}
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		resp, rerr := s.client.GetNoRedirect(cctx, u)
		if rerr != nil || resp == nil {
			return 0, "", true
		}
		return resp.StatusCode, resp.Header.Get("Location"), true
	}

	var findings []models.Finding
	for _, t := range pickTargets(sc) {
		if budgetExhausted {
			break
		}
		param := t.Param

		// Baseline: benign internal value; record its Location class.
		// The leg counts as attempted only when a response was
		// actually received (status > 0), mirroring dalfox's
		// resp != nil rule: a transport failure leaks class "none"
		// and must not pass the leg. Budget denial (attempted=false)
		// still stops the stage; a transport failure merely leaves
		// the leg unattempted, capping this parameter at candidate.
		bStatus, bLoc, bCharged := noFollow(withParam(t.URL, param, redirectBaselineValue))
		if !bCharged {
			break
		}
		bAttempted := bStatus > 0
		bClass := classifyRedirectLocation(bLoc, targetHost, sentinel)

		// Control: encoded/neutralized sentinel reference that must
		// NOT land on the sentinel host. Same received-response rule
		// as the baseline leg.
		controlValue := redirectControlValue(sentinel)
		cStatus, cLoc, cCharged := noFollow(withParam(t.URL, param, controlValue))
		if !cCharged {
			break
		}
		cAttempted := cStatus > 0
		cClass := classifyRedirectLocation(cLoc, targetHost, sentinel)

		familyHits := map[string]redirectHit{}
		var familyOrder []string
		var anchor *redirectHit // first sentinel/external-other hit (candidate anchor)
		for _, v := range redirectVariants(sentinel, targetHost) {
			status, loc, attempted := noFollow(withParam(t.URL, param, v.Payload))
			if !attempted {
				break
			}
			// Status gate: only a 3xx response's Location counts
			// toward a family hit or candidate anchor (browsers do
			// not navigate on a 200 + Location). This restores the
			// pre-corroboration pack's 300<=status<400 requirement.
			if status < 300 || status >= 400 {
				continue
			}
			cls := classifyRedirectLocation(loc, targetHost, sentinel)
			if cls == locSentinel {
				h := redirectHit{variant: v, status: status, loc: loc}
				if _, seen := familyHits[v.Family]; !seen {
					familyOrder = append(familyOrder, v.Family)
					familyHits[v.Family] = h
				}
				if anchor == nil {
					h2 := h
					anchor = &h2
				}
			} else if cls == locExternal && anchor == nil {
				h := redirectHit{variant: v, status: status, loc: loc}
				anchor = &h
			}
		}

		hits := make([]redirectHit, 0, len(familyOrder))
		for _, fam := range familyOrder {
			hits = append(hits, familyHits[fam])
		}
		if redirectCorroborated(bAttempted, bClass, len(familyHits), cAttempted, cClass) {
			findings = append(findings, confirmedRedirectFinding(sc, t, param, sentinel, bStatus, bClass, cStatus, cClass, controlValue, hits))
			continue
		}
		if anchor != nil {
			findings = append(findings, candidateRedirectFinding(sc, t, param, sentinel, bAttempted, bStatus, bClass, cAttempted, cStatus, cClass, controlValue, *anchor, len(familyHits)))
			continue
		}
		if budgetExhausted {
			break
		}
		// No external redirect observed: danger-scheme probes, as
		// before (script schemes must never survive into Location).
		for _, p := range dangerPayloads {
			status, loc, attempted := noFollow(withParam(t.URL, param, p.payload))
			if !attempted {
				break
			}
			if status == 0 {
				// Transport failure: skip this payload, keep trying
				// the next one (the pre-change pack's semantics;
				// each attempt was already charged).
				continue
			}
			// Status gate, same rationale as the variant loop:
			// browsers never navigate a non-3xx Location, so a
			// 200 + Location: javascript:… is not a redirect.
			if status < 300 || status >= 400 {
				continue
			}
			ll := strings.ToLower(loc)
			if strings.Contains(ll, "javascript:") || strings.Contains(ll, "data:text") {
				findings = append(findings, schemeRedirectFinding(sc, t, param, p.name, p.payload, status, loc))
				break
			}
		}
	}
	return scanner.StageResult{Findings: findings}, nil
}

type target struct {
	URL   string
	Param string
}

// redirectHit is one variant probe whose Location classified as the
// sentinel host (or, for the candidate anchor, external-other).
type redirectHit struct {
	variant redirectVariant
	status  int
	loc     string
}

// paramPriority ranks a parameter name: redirect-ish names by their
// position in redirectParams, everything else after them.
func paramPriority(name string) int {
	for i, p := range redirectParams {
		if strings.EqualFold(name, p) {
			return i
		}
	}
	return len(redirectParams)
}

// pickTargets returns up to redirectMaxTargets endpoints to test,
// ranked deterministically (parameter priority, then parameter name,
// then URL) and deduplicated by path+parameter. The fallback (no
// parameterized endpoint discovered) keeps the historical synthetic
// "?next=anputest" target on the scan root.
func pickTargets(sc *scanner.ScanContext) []target {
	targetHost := cleanRedirectHost(sc.Target.Host)
	seen := map[string]bool{}
	var cands []target
	for _, ep := range sc.Endpoints {
		u, err := url.Parse(ep.URL)
		if err != nil || u.RawQuery == "" {
			continue
		}
		if targetHost != "" && !strings.EqualFold(cleanRedirectHost(u.Hostname()), targetHost) {
			continue
		}
		param := redirectParam(ep.URL)
		if param == "" {
			continue
		}
		key := u.Path + "|" + strings.ToLower(param)
		if seen[key] {
			continue
		}
		seen[key] = true
		cands = append(cands, target{URL: ep.URL, Param: param})
	}
	sort.Slice(cands, func(i, j int) bool {
		pi, pj := paramPriority(cands[i].Param), paramPriority(cands[j].Param)
		if pi != pj {
			return pi < pj
		}
		if li, lj := strings.ToLower(cands[i].Param), strings.ToLower(cands[j].Param); li != lj {
			return li < lj
		}
		return cands[i].URL < cands[j].URL
	})
	if len(cands) > redirectMaxTargets {
		cands = cands[:redirectMaxTargets]
	}
	if len(cands) == 0 {
		cands = []target{{URL: sc.Target.Raw + "?next=anputest", Param: "next"}}
	}
	return cands
}

// redirectParam returns the highest-priority redirect-ish param, else
// the alphabetically first param (deterministic; the previous
// map-iteration fallback could pick different params run to run).
func redirectParam(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	q := u.Query()
	names := make([]string, 0, len(q))
	for k := range q {
		names = append(names, k)
	}
	sort.Slice(names, func(i, j int) bool {
		pi, pj := paramPriority(names[i]), paramPriority(names[j])
		if pi != pj {
			return pi < pj
		}
		return strings.ToLower(names[i]) < strings.ToLower(names[j])
	})
	if len(names) == 0 {
		return ""
	}
	return names[0]
}

func withParam(raw, name, value string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	q := u.Query()
	q.Set(name, value)
	u.RawQuery = q.Encode()
	return u.String()
}

func corroborationEvidence(sentinel string, bStatus int, bClass redirectLocationClass, cStatus int, cClass redirectLocationClass, controlValue string) string {
	return fmt.Sprintf("baseline %q -> %d Location class %s; control %q -> %d Location class %s; sentinel host %s",
		redirectBaselineValue, bStatus, bClass, controlValue, cStatus, cClass, sentinel)
}

// confirmedRedirectFinding builds the CONFIRMED finding: High/High
// (grade-driving), mirroring embeddedXSSCorroboratedFinding. Evidence
// names the baseline class, the clean control, and every distinct
// variant family counted.
func confirmedRedirectFinding(sc *scanner.ScanContext, t target, param, sentinel string, bStatus int, bClass redirectLocationClass, cStatus int, cClass redirectLocationClass, controlValue string, hits []redirectHit) models.Finding {
	families := make([]string, 0, len(hits))
	parts := make([]string, 0, len(hits))
	for _, h := range hits {
		families = append(families, h.variant.Family+":"+h.variant.Name)
		parts = append(parts, fmt.Sprintf("%s:%s payload %q -> %d Location: %s", h.variant.Family, h.variant.Name, h.variant.Payload, h.status, h.loc))
	}
	observed := fmt.Sprintf("%s; %d distinct variant families to sentinel (%s): %s",
		corroborationEvidence(sentinel, bStatus, bClass, cStatus, cClass, controlValue), len(hits), strings.Join(families, ", "), strings.Join(parts, "; "))
	return models.Finding{
		ID:    "redirectpack-open-confirmed",
		Title: fmt.Sprintf("Open redirect confirmed in parameter %q at %s", param, t.URL),
		Description: "The redirect parameter corroborated an open redirect: a benign baseline stayed internal, an encoded control did not reach the sentinel host, and at least two distinct variant families redirected to the scanner-controlled sentinel host. " +
			"The redirect destination was never visited — only status/Location were inspected (no redirect followed). Phishing and OAuth-token theft primitive: validate redirect targets against an allowlist.",
		Severity:        models.SeverityHigh,
		Confidence:      models.ConfidenceHigh,
		Category:        models.CategoryVulnerability,
		CWE:             "CWE-601",
		Target:          sc.Target.Raw,
		URL:             t.URL,
		Parameter:       param,
		Evidence:        models.Evidence{Observed: observed, Location: "redirect parameter"},
		Source:          models.SourceCustom,
		DetectionMethod: redirectDetectionMethod,
		Remediation:     "Allowlist redirect hosts; reject non-http(s) schemes and userinfo/backslash obfuscations.",
	}
}

// candidateRedirectFinding builds the CANDIDATE finding for weaker
// evidence (a single sentinel family, a failed/missing control, an
// off-site baseline, or a plain external redirect). Title and shape
// are the pre-corroboration pack's ("Open redirect via <variant>",
// Medium); the tier is capped at Medium/Medium so single-signal
// evidence never drives the grade on its own. Evidence records which
// corroboration legs held and which did not.
func candidateRedirectFinding(sc *scanner.ScanContext, t target, param, sentinel string, bAttempted bool, bStatus int, bClass redirectLocationClass, cAttempted bool, cStatus int, cClass redirectLocationClass, controlValue string, anchor redirectHit, distinctFamilies int) models.Finding {
	reason := fmt.Sprintf("%d distinct variant family(ies) to sentinel", distinctFamilies)
	if !cAttempted {
		reason += "; control not attempted (no response received)"
	} else if cClass == locSentinel {
		reason += "; control redirected to sentinel (control failed)"
	}
	if !bAttempted {
		reason += "; baseline not attempted (no response received)"
	}
	switch bClass {
	case locExternal, locSentinel, locInvalid, locOtherScheme:
		reason += "; baseline Location class " + string(bClass) + " is not internal"
	}
	observed := fmt.Sprintf("%s; anchor payload %q (%s) -> %d Location: %s; candidate: %s; corroboration incomplete",
		corroborationEvidence(sentinel, bStatus, bClass, cStatus, cClass, controlValue), anchor.variant.Payload, anchor.variant.Name, anchor.status, anchor.loc, reason)
	return models.Finding{
		ID:    "redirectpack-open",
		Title: "Open redirect via " + anchor.variant.Name,
		Description: "The redirect parameter issues a redirect to an external host (" + anchor.variant.Payload + "): phishing and OAuth-token theft primitive. " +
			"This is a candidate only — the corroboration contract (internal baseline + clean encoded control + two distinct variant families to the sentinel host) was not fully met. " +
			"The redirect destination was never visited — only status/Location were inspected (no redirect followed). Validate redirect targets against an allowlist.",
		Severity:        models.SeverityMedium,
		Confidence:      models.ConfidenceMedium,
		Category:        models.CategoryVulnerability,
		CWE:             "CWE-601",
		Target:          sc.Target.Raw,
		URL:             t.URL,
		Parameter:       param,
		Evidence:        models.Evidence{Observed: observed, Location: "redirect parameter"},
		Source:          models.SourceCustom,
		DetectionMethod: redirectDetectionMethod,
		Remediation:     "Allowlist redirect hosts; reject non-http(s) schemes.",
	}
}

func schemeRedirectFinding(sc *scanner.ScanContext, t target, param, name, payload string, status int, loc string) models.Finding {
	return models.Finding{
		ID: "redirectpack-scheme", Title: "Dangerous redirect scheme survived (" + name + ")",
		Description: "A redirect parameter emits a javascript:/data: URL: script execution on redirect is XSS. Allowlist http(s) hosts and reject other schemes. The redirect destination was never visited — only status/Location were inspected (no redirect followed).",
		Severity:    models.SeverityHigh, Confidence: models.ConfidenceHigh, Category: models.CategoryVulnerability, CWE: "CWE-601",
		Target: sc.Target.Raw, URL: t.URL, Parameter: param,
		Evidence: models.Evidence{Observed: fmt.Sprintf("payload %q -> %d Location: %s", payload, status, loc), Location: "redirect parameter"},
		Source:   models.SourceCustom, DetectionMethod: redirectDetectionMethod,
		Remediation: "Allowlist redirect hosts; reject non-http(s) schemes.",
	}
}
