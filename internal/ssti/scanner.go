// Package ssti is a confirmed-capable server-side template
// injection (SSTI) / expression-injection class over
// internal/evidence: a math-differential corroboration matrix
// (baseline marker + arithmetic probes + control expression) that
// can emit a grade-driving CONFIRMED finding, mirroring the
// redirectpack corroboration contract shape. It is distinct from
// sstiexpand (a fixed 7*7→49 multi-engine probe topping out at
// High/Medium) and from the active engine's ssti-math-probe rule:
// this package's CONFIRMED tier requires the full leg set below.
//
// Corroboration contract (per parameter):
//
//   - Baseline leg: the parameter is fetched with a unique random
//     marker (no template syntax; evidence.Token). The response must
//     reflect the marker RAW verbatim. No reflection ⇒ no finding at
//     all for that parameter (the channel does not echo input, so an
//     evaluation claim could not be attributed). BaselineOK also
//     requires the baseline response to contain none of the (random,
//     9–10 digit) probe products — the baseline-absence leg, folded
//     into BaselineOK in the shared Legs semantics.
//   - Probe legs: three distinct arithmetic probes per syntax family
//     — {{a*b}} ×3 and ${a*b} ×3 with per-run random 5-digit ×
//     5-digit operands and distinct products. A probe EVALUATES iff
//     its response contains the computed product AND does not contain
//     the raw expression verbatim. (Three per family, not a mixed
//     2+1: a real engine implements one syntax family, so a mixed
//     matrix could never reach three evaluated probes on a
//     single-family engine. Either family alone can confirm; a
//     both-families engine confirms with six. See
//     ssti_classify.go.)
//   - Control leg: one control expression with different operands
//     ({{a*b}} shape) is fetched; it is clean iff its response was
//     received and contains none of the probe products, proving the
//     probe products in probe responses came from evaluation of the
//     probe expressions rather than static page content.
//   - CONFIRMED (High/High, grade-driving; title "Server-side
//     template injection confirmed in parameter …"): sstiCorroborated
//     — BaselineOK AND ≥3 distinct evaluated probe products
//     (evidence.CountDistinct; stricter than the shared
//     Legs ≥2 threshold) AND a clean, attempted control.
//   - CANDIDATE (Medium/Medium; distinct candidate title): the
//     marker reflected and ≥1 probe evaluated, but corroboration is
//     incomplete for any reason (1–2 evaluated probes, a failed or
//     unattempted control, probe products present in the baseline).
//     Evaluation evidence is never silent.
//   - No evaluation at all ⇒ no finding.
//
// Threshold-equivalence: confirmation requires strictly more
// evidence than candidacy (3 evaluated + baseline + clean control
// vs ≥1 evaluated on a reflected baseline); every leg is necessary
// and relaxing any leg only demotes CONFIRMED → candidate. The
// wrapper and its unit matrix (ssti_classify.go,
// ssti_classify_test.go) pin this.
//
// Budget: GET-only via evidence.Fetcher (charge-once, sequential),
// one parameter per target URL (ranked deterministically, see
// pickTargets), at most sstiMaxTargets targets. Worst case per
// parameter is 1 baseline + 6 probes (3 per family) + 1 control = 8
// requests, so the stage declares 6 × 8 = 48. A parameter whose
// baseline marker does not reflect costs only the baseline (1).
// Exhaustion warns and skips; findings already earned (a completed
// corroboration, or evaluation evidence reaching candidate tier)
// are preserved, and a confirmation without the control leg is
// never emitted.
package ssti

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Marwanmorsy999/anpu/internal/evidence"
	anpuhttp "github.com/Marwanmorsy999/anpu/internal/http"
	"github.com/Marwanmorsy999/anpu/internal/scanner"
	"github.com/Marwanmorsy999/anpu/pkg/models"
)

// sstiMaxTargets bounds tested target URLs per scan, mirroring
// redirectpack's redirectMaxTargets discipline.
const sstiMaxTargets = 6

// sstiRequestsPerParam is the worst-case request count for one
// parameter whose marker reflects: baseline + 6 probes (3 per
// family) + control.
const sstiRequestsPerParam = 8

const sstiDetectionMethod = "SSTI math-differential corroboration (ssti, ≤48 requests)"

// sstiParamPriority ranks parameter names most likely to be rendered
// as template text, mirroring redirectpack's redirect-ish priority
// ranking; every other parameter ranks after them alphabetically.
var sstiParamPriority = []string{
	"template", "name", "q", "search", "input", "text",
	"query", "page", "title", "greeting", "message", "content",
}

// Scanner implements scanner.Scanner.
type Scanner struct {
	client *anpuhttp.Client
}

// New builds a Scanner.
func New(client *anpuhttp.Client) *Scanner { return &Scanner{client: client} }

// Name implements scanner.Scanner.
func (s *Scanner) Name() string { return "ssti" }

// Available implements scanner.Scanner.
func (s *Scanner) Available(_ context.Context) bool { return true }

// Run implements scanner.Scanner.
func (s *Scanner) Run(ctx context.Context, sc *scanner.ScanContext) (result scanner.StageResult, err error) {
	budgetExhausted := false
	defer func() {
		if budgetExhausted {
			result.Warnings = append(result.Warnings, scanner.BudgetExhaustedWarning(sc))
		}
	}()

	// All requests go through the shared evidence.Fetcher (10s
	// timeout): the charge happens before the request — a denied
	// charge issues nothing (ledger parity), an issued request is
	// charged exactly once even if the transport then fails.
	// Sequential use only, like the per-parameter matrix here.
	fetcher := evidence.NewFetcher(ctx, sc, s.client, 10*time.Second)
	get := func(u string) (body string, status int, received bool, charged bool) {
		resp, charged := fetcher.Get(u)
		if !charged {
			budgetExhausted = true
			return "", 0, false, false
		}
		if resp == nil {
			return "", 0, false, true
		}
		return string(resp.Body), resp.StatusCode, true, true
	}

	var findings []models.Finding
	for _, t := range pickTargets(sc) {
		if budgetExhausted {
			break
		}
		param := t.Param
		probes, control := buildMathProbes()
		products := make([]string, 0, len(probes))
		for _, p := range probes {
			products = append(products, p.Product)
		}
		marker := evidence.Token("anpu-ssti-")

		// Baseline leg: random marker, no template syntax. No raw
		// reflection (or no response) ⇒ no finding at all for this
		// parameter, and no probe/control spend.
		bBody, bStatus, bReceived, bCharged := get(evidence.SetParam(t.URL, param, marker))
		if !bCharged {
			break
		}
		markerReflected := bReceived && strings.Contains(bBody, marker)
		if !markerReflected {
			continue
		}
		baselineProduct := containsAnyProduct(bBody, products)
		baselineOK := bReceived && markerReflected && baselineProduct == ""

		// Probe legs: three per family, sent in generation order
		// (brace ×3, then dollar ×3). An exhausted budget stops the
		// matrix here; evaluation evidence already collected
		// degrades to candidate below (control unattempted).
		var evaluated []sstiProbe
		for _, p := range probes {
			body, _, received, charged := get(evidence.SetParam(t.URL, param, p.Expression))
			if !charged {
				break
			}
			if received && sstiProbeEvaluated(body, p) {
				evaluated = append(evaluated, p)
			}
		}
		evaluatedProducts := make([]string, 0, len(evaluated))
		for _, p := range evaluated {
			evaluatedProducts = append(evaluatedProducts, p.Product)
		}
		distinct := evidence.CountDistinct(evaluatedProducts)

		// Control leg: distinct-operand {{a*b}} expression; clean
		// iff received and free of every probe product.
		cBody, cStatus, cReceived, cCharged := get(evidence.SetParam(t.URL, param, control.Expression))
		controlAttempted := cCharged && cReceived
		controlProduct := ""
		if cReceived {
			controlProduct = containsAnyProduct(cBody, products)
		}
		controlClean := controlAttempted && controlProduct == ""

		legs := evidence.Legs{
			BaselineOK:       baselineOK,
			DistinctSignals:  distinct,
			ControlAttempted: controlAttempted,
			ControlClean:     controlClean,
		}
		switch {
		case sstiCorroborated(legs):
			findings = append(findings, confirmedSSTIFinding(sc, t.URL, param, marker, bStatus, evaluated, control, cStatus))
		case distinct >= 1:
			// Marker reflected (gated above) and at least one probe
			// evaluated — candidate tier, never silent. (A budget
			// denial during probes/control lands here too, not in
			// the no-finding branch.)
			findings = append(findings, candidateSSTIFinding(sc, t.URL, param, marker, bStatus, baselineProduct, evaluated, distinct, control, cStatus, controlAttempted, controlProduct))
		}
		if budgetExhausted {
			break
		}
	}
	return scanner.StageResult{Findings: findings}, nil
}

type sstiTarget struct {
	URL   string
	Param string
}

// paramPriority ranks a parameter name: template-rendered names by
// their position in sstiParamPriority, everything else after them.
func paramPriority(name string) int {
	for i, p := range sstiParamPriority {
		if strings.EqualFold(name, p) {
			return i
		}
	}
	return len(sstiParamPriority)
}

// pickTargets returns up to sstiMaxTargets endpoints to test,
// ranked deterministically (parameter priority, then parameter
// name, then URL) and deduplicated by path+parameter — the same
// discipline as redirectpack.pickTargets, with one parameter per
// target. The fallback (no parameterized endpoint discovered) keeps
// a synthetic "?q=anputest" target on the scan root, mirroring
// redirectpack's synthetic next parameter.
func pickTargets(sc *scanner.ScanContext) []sstiTarget {
	targetHost := cleanSSTIHost(sc.Target.Host)
	seen := map[string]bool{}
	var cands []sstiTarget
	for _, ep := range sc.Endpoints {
		u, err := url.Parse(ep.URL)
		if err != nil || u.RawQuery == "" {
			continue
		}
		if targetHost != "" && !strings.EqualFold(cleanSSTIHost(u.Hostname()), targetHost) {
			continue
		}
		param := sstiParam(ep.URL)
		if param == "" {
			continue
		}
		key := u.Path + "|" + strings.ToLower(param)
		if seen[key] {
			continue
		}
		seen[key] = true
		cands = append(cands, sstiTarget{URL: ep.URL, Param: param})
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
	if len(cands) > sstiMaxTargets {
		cands = cands[:sstiMaxTargets]
	}
	if len(cands) == 0 {
		cands = []sstiTarget{{URL: sc.Target.Raw + "?q=anputest", Param: "q"}}
	}
	return cands
}

// sstiParam returns the highest-priority template-rendered param,
// else the alphabetically first param (deterministic).
func sstiParam(raw string) string {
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

// cleanSSTIHost reduces a target host (which may carry a port or
// IPv6 brackets in some callers) to a bare lowercase hostname —
// the redirectpack cleanRedirectHost reduction, localised.
func cleanSSTIHost(h string) string {
	h = strings.TrimSpace(h)
	if h == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		return strings.ToLower(host)
	}
	return strings.ToLower(strings.Trim(h, "[]"))
}

// corroborationEvidence names the baseline status/marker, the
// distinct evaluated count, and the control — without any response
// body content beyond the attacker-chosen probe values themselves.
func corroborationEvidence(marker string, bStatus int, evaluated []sstiProbe, distinct int, control sstiProbe, cStatus int) string {
	parts := make([]string, 0, len(evaluated))
	for _, p := range evaluated {
		parts = append(parts, fmt.Sprintf("%s:%s->%s", p.Family, p.Expression, p.Product))
	}
	return fmt.Sprintf("baseline marker %q reflected raw (status %d) and free of probe products; %d distinct evaluated probe product(s) (%s); control %s->%s (status %d) free of probe products",
		marker, bStatus, distinct, strings.Join(parts, ", "), control.Expression, control.Product, cStatus)
}

// confirmedSSTIFinding builds the CONFIRMED finding: High/High
// (grade-driving), mirroring confirmedRedirectFinding. Evidence
// names the reflected baseline, every evaluated distinct probe,
// and the clean control.
func confirmedSSTIFinding(sc *scanner.ScanContext, urlStr, param, marker string, bStatus int, evaluated []sstiProbe, control sstiProbe, cStatus int) models.Finding {
	observed := corroborationEvidence(marker, bStatus, evaluated, evidence.CountDistinct(evaluatedProducts(evaluated)), control, cStatus)
	return models.Finding{
		ID:    "ssti-confirmed",
		Title: fmt.Sprintf("Server-side template injection confirmed in parameter %q at %s", param, urlStr),
		Description: "The parameter corroborated server-side template injection by math differential: a random baseline marker reflected raw, at least three distinct arithmetic probes rendered as their computed products (raw expressions absent), and a distinct-operand control expression's response contained none of the probe products. " +
			"Only benign integer multiplication was sent — no file, introspection, or code payloads. Render user input as data, never as template text, and sandbox the template engine.",
		Severity:        models.SeverityHigh,
		Confidence:      models.ConfidenceHigh,
		Category:        models.CategoryVulnerability,
		CWE:             "CWE-94",
		Target:          sc.Target.Raw,
		URL:             urlStr,
		Parameter:       param,
		Evidence:        models.Evidence{Observed: observed, Location: "query parameter"},
		Source:          models.SourceCustom,
		DetectionMethod: sstiDetectionMethod,
		Remediation:     "Never render user-controlled input as template syntax; encode output and disable expression evaluation on untrusted strings.",
	}
}

// candidateSSTIFinding builds the CANDIDATE finding for weaker
// evidence (1–2 evaluated probes, a failed/unattempted control, or
// probe products present in the baseline). Tier capped at
// Medium/Medium so partial evidence never drives the grade; evidence
// records which legs held and which did not.
func candidateSSTIFinding(sc *scanner.ScanContext, urlStr, param, marker string, bStatus int, baselineProduct string, evaluated []sstiProbe, distinct int, control sstiProbe, cStatus int, controlAttempted bool, controlProduct string) models.Finding {
	reasons := []string{fmt.Sprintf("%d distinct evaluated probe product(s)", distinct)}
	if distinct < 3 {
		reasons[0] += ", fewer than the 3 required to confirm"
	}
	if baselineProduct != "" {
		reasons = append(reasons, fmt.Sprintf("baseline response already contained probe product %s (baseline-absence leg failed)", baselineProduct))
	}
	if !controlAttempted {
		reasons = append(reasons, "control not attempted (no response received)")
	} else if controlProduct != "" {
		reasons = append(reasons, fmt.Sprintf("control response contained probe product %s (control failed)", controlProduct))
	}
	// corroborationEvidence's trailing clause asserts a clean
	// control; for candidates build the observed string directly so
	// the evidence never claims a leg that did not hold.
	parts := make([]string, 0, len(evaluated))
	for _, p := range evaluated {
		parts = append(parts, fmt.Sprintf("%s:%s->%s", p.Family, p.Expression, p.Product))
	}
	observed := fmt.Sprintf("baseline marker %q reflected raw (status %d); evaluated probe(s) (%s); control %s->%s (status %d); candidate: %s; corroboration incomplete",
		marker, bStatus, strings.Join(parts, ", "), control.Expression, control.Product, cStatus, strings.Join(reasons, "; "))
	return models.Finding{
		ID:    "ssti-candidate",
		Title: fmt.Sprintf("Server-side template injection candidate in parameter %q at %s", param, urlStr),
		Description: "The parameter showed partial server-side template evaluation (at least one benign arithmetic probe rendered as its computed product on a reflected baseline), but the full corroboration contract — clean baseline free of probe products, at least three distinct evaluated probes, and a clean attempted control — was not met. " +
			"Only benign integer multiplication was sent. Verify manually whether the parameter reaches a template engine.",
		Severity:        models.SeverityMedium,
		Confidence:      models.ConfidenceMedium,
		Category:        models.CategoryVulnerability,
		CWE:             "CWE-94",
		Target:          sc.Target.Raw,
		URL:             urlStr,
		Parameter:       param,
		Evidence:        models.Evidence{Observed: observed, Location: "query parameter"},
		Source:          models.SourceCustom,
		DetectionMethod: sstiDetectionMethod,
		Remediation:     "Never render user-controlled input as template syntax; encode output and disable expression evaluation on untrusted strings.",
	}
}

func evaluatedProducts(evaluated []sstiProbe) []string {
	out := make([]string, 0, len(evaluated))
	for _, p := range evaluated {
		out = append(out, p.Product)
	}
	return out
}
