// Package crlf is a confirmed-capable CRLF / HTTP header-injection
// class over internal/evidence: a one-request-trap corroboration
// matrix (baseline marker + two distinct CRLF header probes + a
// third-nonce control) that can emit a grade-driving CONFIRMED
// finding, mirroring the ssti/redirectpack corroboration contract
// shape. It is distinct from the active engine's crlf rule (a
// single fixed canary header, Medium/High, which also fires on
// body reflection) and from the crlfuzz wrapper (external binary;
// embedded fallback is the active engine): this package's CONFIRMED
// tier requires the full leg set below, and a body-only appearance
// never counts at any tier.
//
// Corroboration contract (per parameter):
//
//   - Baseline leg: the parameter is fetched with a unique benign
//     marker (evidence.Token). BaselineOK requires the marker
//     reflected raw in the body (the parameter reaches the response)
//     AND neither probe's injected header (exact name, exact nonce
//     value) present in the baseline response HEADERS. No marker
//     reflection ⇒ no finding at all for that parameter, and no
//     probe/control spend (1 request).
//   - Probe legs (×2 distinct): value = marker + "\r\n" +
//     "X-ANPU-<nonce>: <nonce>", nonce crypto-random per probe
//     (token-safe hex charset; see crlf_classify.go). No trailing
//     end-header line is sent: one injected header per probe is the
//     off-the-shelf one-request trap shape, the split is already
//     proven by the exact header appearing in the response, and a
//     second line would not add evidence while risking servers that
//     fold or reject it. A probe SPLITS iff the response HEADERS
//     (name matched case-insensitively, since servers canonicalize
//     e.g. X-Anpu-…) contain the exact injected header name with
//     the exact nonce value. Body-only appearance never counts as
//     a split.
//   - Control leg: the same CRLF shape with a third distinct nonce.
//     ControlClean iff the control was attempted/received AND its
//     response headers contain neither probe header — proving the
//     probe headers came from their own splits, not from baseline
//     page headers. The control's own nonce splitting or not is
//     immaterial; only probe-header absence matters.
//   - CONFIRMED (High/High, grade-driving; title "CRLF injection
//     confirmed in parameter …"): crlfCorroborated — BaselineOK AND
//     ≥2 distinct splits (both probes; the shared Legs threshold)
//     AND a clean, attempted control.
//   - CANDIDATE (Medium/Medium, distinct candidate title): ≥1 true
//     header split but corroboration incomplete for any reason
//     (exactly 1 split, a failed/unattempted control, or probe
//     headers present in the baseline). Split evidence is never
//     silent.
//   - Body-only reflection of the full header line (in body, not
//     headers), with no true split: NO finding — a deliberate
//     choice, pinned by the fabrication farm. Rationale: the
//     baseline leg already proves body reflection, so counting the
//     probe's echo in the body as candidate evidence would fire on
//     every safely-reflecting parameter (the probe value echoes
//     verbatim on any reflector), manufacturing candidate noise
//     from safe endpoints and diluting the candidate tier, which
//     is reserved for evidence of an actual header split. Escaped
//     reflection (CRLF shown as \r\n text / %0d) likewise yields no
//     finding. A body-only echo alongside ≥1 true split does not
//     suppress the candidate the split earns.
//   - No marker reflection ⇒ no finding.
//
// Threshold-equivalence: confirmation requires strictly more
// evidence than candidacy (2 splits + baseline + clean control vs
// ≥1 split on a reflected baseline); every leg is necessary and
// relaxing any leg only demotes CONFIRMED → candidate. The wrapper
// and its unit matrix (crlf_classify.go, crlf_classify_test.go) pin
// this.
//
// Budget: GET-only via evidence.Fetcher (charge-once, sequential),
// one parameter per target URL (ranked deterministically, see
// pickTargets), at most crlfMaxTargets targets. Worst case per
// parameter is 1 baseline + 2 probes + 1 control = 4 requests, so
// the stage declares 6 × 4 = 24. A parameter whose baseline marker
// does not reflect costs only the baseline (1). Exhaustion warns
// and skips; split evidence already collected degrades to the
// candidate tier, and a confirmation without the control leg is
// never emitted.
package crlf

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

// crlfMaxTargets bounds tested target URLs per scan, mirroring
// ssti's sstiMaxTargets discipline.
const crlfMaxTargets = 6

// crlfRequestsPerParam is the worst-case request count for one
// parameter whose marker reflects: baseline + 2 probes + control.
const crlfRequestsPerParam = 4

const crlfDetectionMethod = "CRLF header-injection corroboration (crlf, ≤24 requests)"

// crlfParamPriority ranks parameter names most likely to be reflected
// into a response (header or body), mirroring ssti's priority ranking
// with redirect-ish names added; every other parameter ranks after
// them by the deterministic fallbacks in pickTargets.
var crlfParamPriority = []string{
	"q", "search", "query", "name", "input", "text",
	"url", "next", "redirect", "return", "page", "title",
	"message", "content", "link", "path", "callback", "dest",
	"target", "continue",
}

// Scanner implements scanner.Scanner.
type Scanner struct {
	client *anpuhttp.Client
}

// New builds a Scanner.
func New(client *anpuhttp.Client) *Scanner { return &Scanner{client: client} }

// Name implements scanner.Scanner.
func (s *Scanner) Name() string { return "crlf" }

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
	get := func(u string) (resp *anpuhttp.Response, charged bool) {
		resp, charged = fetcher.Get(u)
		if !charged {
			budgetExhausted = true
			return nil, false
		}
		return resp, true
	}

	var findings []models.Finding
	for _, t := range pickTargets(sc) {
		if budgetExhausted {
			break
		}
		param := t.Param
		marker := evidence.Token("anpu-crlf-")
		probes, control := buildCRLFProbes(marker)

		// Baseline leg: random marker, no CRLF. No raw body
		// reflection (or no response) ⇒ no finding at all for
		// this parameter, and no probe/control spend.
		bResp, bCharged := get(evidence.SetParam(t.URL, param, marker))
		if !bCharged {
			break
		}
		bReceived := bResp != nil
		bBody := ""
		bStatus := 0
		if bReceived {
			bBody = string(bResp.Body)
			bStatus = bResp.StatusCode
		}
		markerReflected := bReceived && strings.Contains(bBody, marker)
		if !markerReflected {
			continue
		}
		baselineHeader := firstProbeHeaderIn(bResp.Header, probes)
		baselineOK := bReceived && markerReflected && baselineHeader == ""

		// Probe legs: two distinct CRLF header injections. A
		// probe splits only on an exact header match (see
		// crlfProbeSplit); body echo never counts. An exhausted
		// budget stops the matrix here; split evidence already
		// collected degrades to candidate below (control
		// unattempted).
		var split []crlfProbe
		for _, p := range probes {
			resp, charged := get(evidence.SetParam(t.URL, param, p.Value))
			if !charged {
				break
			}
			if resp != nil && crlfProbeSplit(resp.Header, p) {
				split = append(split, p)
			}
		}
		splitNames := make([]string, 0, len(split))
		for _, p := range split {
			splitNames = append(splitNames, p.HeaderName)
		}
		distinct := evidence.CountDistinct(splitNames)

		// Control leg: same CRLF shape, third distinct nonce.
		// Clean iff attempted/received and free of every probe
		// header; whether the control's own nonce splits is
		// immaterial.
		cResp, cCharged := get(evidence.SetParam(t.URL, param, control.Value))
		controlAttempted := cCharged && cResp != nil
		cStatus := 0
		controlHeader := ""
		if cResp != nil {
			cStatus = cResp.StatusCode
			controlHeader = firstProbeHeaderIn(cResp.Header, probes)
		}
		controlClean := controlAttempted && controlHeader == ""

		legs := evidence.Legs{
			BaselineOK:       baselineOK,
			DistinctSignals:  distinct,
			ControlAttempted: controlAttempted,
			ControlClean:     controlClean,
		}
		switch {
		case crlfCorroborated(legs):
			findings = append(findings, confirmedCRLFFinding(sc, t.URL, param, marker, bStatus, split, control, cStatus))
		case distinct >= 1:
			// Marker reflected (gated above) and at least one
			// true header split — candidate tier, never silent.
			// (A budget denial during probes/control lands here
			// too, not in the no-finding branch. Body-only echo
			// with distinct == 0 falls through to no finding by
			// the documented choice in the package comment.)
			findings = append(findings, candidateCRLFFinding(sc, t.URL, param, marker, bStatus, baselineHeader, split, distinct, control, cStatus, controlAttempted, controlHeader))
		}
		if budgetExhausted {
			break
		}
	}
	return scanner.StageResult{Findings: findings}, nil
}

type crlfTarget struct {
	URL   string
	Param string
}

// paramPriority ranks a parameter name: reflected names by their
// position in crlfParamPriority, everything else after them.
func paramPriority(name string) int {
	for i, p := range crlfParamPriority {
		if strings.EqualFold(name, p) {
			return i
		}
	}
	return len(crlfParamPriority)
}

// pickTargets returns up to crlfMaxTargets endpoints to test,
// ranked deterministically (parameter priority, then parameter
// name, then URL) and deduplicated by path+parameter — the same
// discipline as ssti.pickTargets, with one parameter per target.
// The fallback (no parameterized endpoint discovered) keeps a
// synthetic "?q=anputest" target on the scan root, mirroring
// ssti's synthetic q parameter.
func pickTargets(sc *scanner.ScanContext) []crlfTarget {
	targetHost := cleanCRLFHost(sc.Target.Host)
	seen := map[string]bool{}
	var cands []crlfTarget
	for _, ep := range sc.Endpoints {
		u, err := url.Parse(ep.URL)
		if err != nil || u.RawQuery == "" {
			continue
		}
		if targetHost != "" && !strings.EqualFold(cleanCRLFHost(u.Hostname()), targetHost) {
			continue
		}
		param := crlfParam(ep.URL)
		if param == "" {
			continue
		}
		key := u.Path + "|" + strings.ToLower(param)
		if seen[key] {
			continue
		}
		seen[key] = true
		cands = append(cands, crlfTarget{URL: ep.URL, Param: param})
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
	if len(cands) > crlfMaxTargets {
		cands = cands[:crlfMaxTargets]
	}
	if len(cands) == 0 {
		cands = []crlfTarget{{URL: sc.Target.Raw + "?q=anputest", Param: "q"}}
	}
	return cands
}

// crlfParam returns the highest-priority reflected param, else the
// alphabetically first param (deterministic).
func crlfParam(raw string) string {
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

// cleanCRLFHost reduces a target host (which may carry a port or
// IPv6 brackets in some callers) to a bare lowercase hostname —
// the ssti cleanSSTIHost reduction, localised.
func cleanCRLFHost(h string) string {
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
// distinct split count with each split header, and the control —
// without any response body content beyond the attacker-chosen
// probe values themselves.
func corroborationEvidence(marker string, bStatus int, split []crlfProbe, distinct int, control crlfProbe, cStatus int) string {
	parts := make([]string, 0, len(split))
	for _, p := range split {
		parts = append(parts, fmt.Sprintf("%s: %s", p.HeaderName, p.Nonce))
	}
	return fmt.Sprintf("baseline marker %q reflected raw (status %d) and free of probe headers; %d distinct split probe header(s) (%s); control %s: %s (status %d) free of probe headers",
		marker, bStatus, distinct, strings.Join(parts, ", "), control.HeaderName, control.Nonce, cStatus)
}

// confirmedCRLFFinding builds the CONFIRMED finding: High/High
// (grade-driving), mirroring confirmedSSTIFinding. Evidence names
// the reflected baseline, every distinct split probe header, and
// the clean control.
func confirmedCRLFFinding(sc *scanner.ScanContext, urlStr, param, marker string, bStatus int, split []crlfProbe, control crlfProbe, cStatus int) models.Finding {
	observed := corroborationEvidence(marker, bStatus, split, evidence.CountDistinct(splitHeaderNames(split)), control, cStatus)
	return models.Finding{
		ID:    "crlf-confirmed",
		Title: fmt.Sprintf("CRLF injection confirmed in parameter %q at %s", param, urlStr),
		Description: "The parameter corroborated CRLF/header injection: a random baseline marker reflected raw with neither probe header present, two distinct CRLF probes each split into their exact injected response header, and a distinct-nonce control response contained neither probe header. " +
			"Only benign X-ANPU- probe headers were sent — no Set-Cookie, Location, or other sensitive headers. Strip or reject CR and LF characters in user input before using it in response headers.",
		Severity:        models.SeverityHigh,
		Confidence:      models.ConfidenceHigh,
		Category:        models.CategoryVulnerability,
		CWE:             "CWE-113",
		Target:          sc.Target.Raw,
		URL:             urlStr,
		Parameter:       param,
		Evidence:        models.Evidence{Observed: observed, Location: "query parameter"},
		Source:          models.SourceCustom,
		DetectionMethod: crlfDetectionMethod,
		Remediation:     "Strip or reject CR and LF characters in user input before using it in response headers; never build response headers from unvalidated input.",
	}
}

// candidateCRLFFinding builds the CANDIDATE finding for weaker
// evidence (1 split, a failed/unattempted control, or probe headers
// present in the baseline). Tier capped at Medium/Medium so partial
// evidence never drives the grade; evidence records which legs held
// and which did not.
func candidateCRLFFinding(sc *scanner.ScanContext, urlStr, param, marker string, bStatus int, baselineHeader string, split []crlfProbe, distinct int, control crlfProbe, cStatus int, controlAttempted bool, controlHeader string) models.Finding {
	reasons := []string{fmt.Sprintf("%d distinct split probe header(s)", distinct)}
	if distinct < 2 {
		reasons[0] += ", fewer than the 2 required to confirm"
	}
	if baselineHeader != "" {
		reasons = append(reasons, fmt.Sprintf("baseline response already carried probe header %s (baseline-absence leg failed)", baselineHeader))
	}
	if !controlAttempted {
		reasons = append(reasons, "control not attempted (no response received)")
	} else if controlHeader != "" {
		reasons = append(reasons, fmt.Sprintf("control response carried probe header %s (control failed)", controlHeader))
	}
	parts := make([]string, 0, len(split))
	for _, p := range split {
		parts = append(parts, fmt.Sprintf("%s: %s", p.HeaderName, p.Nonce))
	}
	observed := fmt.Sprintf("baseline marker %q reflected raw (status %d); split probe header(s) (%s); control %s: %s (status %d); candidate: %s; corroboration incomplete",
		marker, bStatus, strings.Join(parts, ", "), control.HeaderName, control.Nonce, cStatus, strings.Join(reasons, "; "))
	return models.Finding{
		ID:    "crlf-candidate",
		Title: fmt.Sprintf("CRLF injection candidate in parameter %q at %s", param, urlStr),
		Description: "The parameter showed partial CRLF/header splitting (at least one benign X-ANPU- probe header appeared exactly in the response headers on a reflected baseline), but the full corroboration contract — clean baseline free of probe headers, two distinct split probes, and a clean attempted control — was not met. " +
			"Only benign X-ANPU- probe headers were sent. Verify manually whether the parameter reaches a response header.",
		Severity:        models.SeverityMedium,
		Confidence:      models.ConfidenceMedium,
		Category:        models.CategoryVulnerability,
		CWE:             "CWE-113",
		Target:          sc.Target.Raw,
		URL:             urlStr,
		Parameter:       param,
		Evidence:        models.Evidence{Observed: observed, Location: "query parameter"},
		Source:          models.SourceCustom,
		DetectionMethod: crlfDetectionMethod,
		Remediation:     "Strip or reject CR and LF characters in user input before using it in response headers; never build response headers from unvalidated input.",
	}
}

func splitHeaderNames(split []crlfProbe) []string {
	out := make([]string, 0, len(split))
	for _, p := range split {
		out = append(out, p.HeaderName)
	}
	return out
}
