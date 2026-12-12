// Package integrations — dalfox XSS confirmation integration.
//
// dalfox is a focused XSS scanner. ANPU feeds it the parameterized URLs
// already discovered (crawler, JS routes, historical seeds) using its
// documented fast combo (explicit -p params with --skip-mining and
// --skip-discovery) and normalizes verified findings into ANPU findings.
//
// Absence degrades to a warning; ANPU's built-in XSS rule still runs.
package integrations

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	anpuhttp "github.com/Marwanmorsy999/anpu/internal/http"
	"github.com/Marwanmorsy999/anpu/internal/scanner"
	"github.com/Marwanmorsy999/anpu/pkg/models"
)

// DalfoxScanner implements scanner.Scanner by shelling out to dalfox.
type DalfoxScanner struct {
	// BinaryPath overrides the resolved path to dalfox (testing).
	BinaryPath string
	// Timeout bounds each per-URL dalfox invocation.
	Timeout time.Duration
	// MaxTargets caps how many parameterized URLs are tested.
	// Zero means the profile default (standard 10, deep 25).
	MaxTargets int
	// Client, when set, is the shared guarded HTTP client for the
	// embedded fallback (the pipeline injects it so embedded requests
	// go through the same guards and budget ledger as every other
	// stage). Nil preserves the legacy standalone-client behaviour.
	Client *anpuhttp.Client
}

func NewDalfoxScanner() *DalfoxScanner {
	return &DalfoxScanner{Timeout: 90 * time.Second}
}

// NewDalfoxScannerWithClient builds a DalfoxScanner whose embedded
// fallback uses the pipeline's shared guarded client.
func NewDalfoxScannerWithClient(client *anpuhttp.Client) *DalfoxScanner {
	return &DalfoxScanner{Timeout: 90 * time.Second, Client: client}
}

func (d *DalfoxScanner) embeddedClient() *anpuhttp.Client {
	if d.Client != nil {
		return d.Client
	}
	return anpuhttp.NewClientWithLocalNetworkAllowed(scanner.AllowLocalNetwork)
}

func (d *DalfoxScanner) Name() string { return "dalfox" }

func (d *DalfoxScanner) resolvedPath() string {
	if d.BinaryPath != "" {
		return d.BinaryPath
	}
	if path, err := findExecutable("dalfox"); err == nil {
		return path
	}
	return "dalfox"
}

func (d *DalfoxScanner) Available(ctx context.Context) bool { return true }
func (d *DalfoxScanner) availableExternal(ctx context.Context) bool {
	return versionCheck(ctx, d.resolvedPath())
}

// dalfoxMaxTargets bounds per-profile cost: XSS payloads are the most
// request-heavy checks ANPU orchestrates. Ultra (and its deep alias,
// which scan-profile normalization maps to ultra before stages run —
// pkg/models Normalize) targets 25 URLs; advanced targets 10. The
// stage budget (180) still bounds total embedded requests on ultra.
func dalfoxMaxTargets(p models.Profile, override int) int {
	if override > 0 {
		return override
	}
	if p == models.ProfileDeep || p == models.ProfileUltra {
		return 25
	}
	return 10
}

// paramURLs collects discovered URLs carrying query strings.
func paramURLs(endpoints []models.Endpoint, cap int) []string {
	var out []string
	seen := map[string]bool{}
	for _, ep := range endpoints {
		if len(out) >= cap {
			break
		}
		if !strings.Contains(ep.URL, "?") || seen[ep.URL] {
			continue
		}
		if u, err := url.Parse(ep.URL); err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			continue
		}
		seen[ep.URL] = true
		out = append(out, ep.URL)
	}
	return out
}

// queryParamNames extracts query parameter names from a URL.
func queryParamNames(raw string) []string {
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil
	}
	var out []string
	for name := range q {
		name = strings.TrimSpace(name)
		if name != "" {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// Run tests parameterized URLs with dalfox and normalizes verified XSS.
// If external binary is present it is used; otherwise an embedded
// lightweight XSS reflection check runs (built-in fallback).
func (d *DalfoxScanner) Run(ctx context.Context, sc *scanner.ScanContext) (scanner.StageResult, error) {
	if d.availableExternal(ctx) {
		targets := paramURLs(sc.Endpoints, dalfoxMaxTargets(sc.Config.Profile, d.MaxTargets))
		if len(targets) > 0 {
			var findings []models.Finding
			var warnings []string
			for _, target := range targets {
				if len(findings) >= 50 {
					warnings = append(warnings, "dalfox finding cap reached (50); remaining targets skipped")
					break
				}
				args := []string{"scan", target, "-f", "json", "-S", "--no-color", "--skip-mining", "--skip-discovery"}
				for _, p := range queryParamNames(target) {
					args = append(args, "-p", p)
				}
				stdout, stderr, err := runCapture(ctx, d.Timeout, d.resolvedPath(), args...)
				if err != nil && len(bytes.TrimSpace(stdout)) == 0 {
					msg := ""
					if stderr != "" {
						msg = ": " + stderr
					}
					warnings = append(warnings, fmt.Sprintf("dalfox scan of %s failed%s", target, msg))
					continue
				}
				for _, f := range parseDalfoxOutput(stdout, sc.Target.Raw) {
					if len(findings) >= 50 {
						break
					}
					findings = append(findings, f)
				}
			}
			if len(findings) > 0 || len(warnings) > 0 {
				return scanner.StageResult{Findings: findings, Warnings: warnings}, nil
			}
		}
	}
	// Embedded fallback: use built-in active XSS reflection logic (lightweight)
	return d.runEmbedded(ctx, sc)
}

// dalfoxEmbeddedRunner issues embedded-fallback requests through the
// guarded client, charging each one to the stage ledger exactly once
// before it is issued (httptest hits == Ledger.Count invariant). On
// budget exhaustion it stops issuing requests (warn-and-skip) and the
// caller reports the completed findings.
type dalfoxEmbeddedRunner struct {
	ctx             context.Context
	sc              *scanner.ScanContext
	client          *anpuhttp.Client
	budgetExhausted bool
	panicWarnings   []string
}

// safeCall runs one per-parameter unit (baseline + corroboration)
// with panic recovery scoped to that unit: a panic loses only that
// parameter's finding, is recorded as a warning, and never discards
// findings already earned for earlier parameters.
func (r *dalfoxEmbeddedRunner) safeCall(fn func() *models.Finding) (f *models.Finding) {
	defer func() {
		if rec := recover(); rec != nil {
			r.panicWarnings = append(r.panicWarnings, fmt.Sprintf("dalfox embedded: parameter skipped after panic: %v", rec))
			f = nil
		}
	}()
	return fn()
}

func (r *dalfoxEmbeddedRunner) get(rawURL string) *anpuhttp.Response {
	if r.budgetExhausted {
		return nil
	}
	if err := scanner.ChargeBudget(r.sc); err != nil {
		r.budgetExhausted = true
		return nil
	}
	cctx, cancel := context.WithTimeout(r.ctx, 8*time.Second)
	defer cancel()
	resp, err := r.client.Get(cctx, rawURL)
	if err != nil || resp == nil {
		return nil
	}
	return resp
}

// withParamValue returns rawURL with one query parameter set to value
// (transport URL-encoding applied by url.Values.Encode).
func withParamValue(rawURL, param, value string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	q := u.Query()
	q.Set(param, value)
	u.RawQuery = q.Encode()
	return u.String()
}

// corroborate runs the probe+control matrix for one parameter whose
// baseline outcome is already known (parameterized path: baseline
// request just made; mined path: the spray response is the baseline).
// makeURL builds the request URL for a given parameter value.
// findingURL/mined/param shape the emitted finding titles exactly as
// the pre-corroboration candidate findings did.
//
// Returns nil when no probe reflected. A single reflected payload (or
// a failed/missing control, or a candidate-only context) yields a
// CANDIDATE; only the full baseline + control + distinct-payload
// contract in a confirmable context yields CONFIRMED (see dalfox_xss.go).
func (r *dalfoxEmbeddedRunner) corroborate(makeURL func(value string) string, baselineReflected bool, baselineContext, baselineMarker, targetRaw, findingURL, param string, mined bool) *models.Finding {
	if r.budgetExhausted {
		return nil
	}
	tokenFor := func(role string) string {
		return dalfoxToken("anpuX" + role[:1])
	}
	if !baselineReflected || !dalfoxConfirmableContext(baselineContext) {
		// Candidate-only fallback (pre-corroboration behaviour): one
		// generic markup payload. No context to corroborate against,
		// so this can never confirm.
		probe := dalfoxProbe{
			Role: "primary", Name: "svg-onload",
			Payload: "<svg/onload=alert(1)>" + tokenFor("primary"),
		}
		probe.detect = strings.ToLower(probe.Payload)
		resp := r.get(makeURL(probe.Payload))
		if resp == nil {
			return nil
		}
		if strings.Contains(strings.ToLower(string(resp.Body)), probe.detect) {
			f := embeddedXSSFinding(targetRaw, findingURL, paramIf(mined, param), probe.Payload)
			return &f
		}
		return nil
	}

	probes, ok := dalfoxProbesForContext(baselineContext, tokenFor)
	if !ok || len(probes) == 0 {
		return nil
	}
	var reflected []dalfoxProbe
	for _, p := range probes {
		if r.budgetExhausted {
			break
		}
		resp := r.get(makeURL(p.Payload))
		if resp == nil {
			continue
		}
		if p.reflectedInContext(strings.ToLower(string(resp.Body))) {
			reflected = append(reflected, p)
		}
	}
	if len(reflected) == 0 {
		return nil
	}

	// Control: encoded/neutralized primary variant. Clean = the
	// response contains none of the reflected probe payloads raw.
	controlAttempted := false
	controlClean := false
	controlDesc := "encoded control unavailable"
	primary := probes[0]
	controlValue := dalfoxControlValue(baselineContext, primary, tokenFor)
	if resp := r.get(makeURL(controlValue)); resp != nil && !r.budgetExhausted {
		controlAttempted = true
		bodyLower := strings.ToLower(string(resp.Body))
		controlClean = true
		for _, p := range reflected {
			if dalfoxControlReflectedRaw(bodyLower, baselineContext, p) {
				controlClean = false
				break
			}
		}
		if dalfoxIsJSEventStringContext(baselineContext) {
			controlDesc = "JS-escaped control did not reflect any probe payload as an unescaped JS-string breakout"
		} else if dalfoxControlIsInert(baselineContext, primary) {
			controlDesc = "inert control did not reflect any probe payload executably"
		} else {
			controlDesc = "encoded control did not reflect any probe payload raw"
		}
	}

	if dalfoxCorroborated(baselineReflected, baselineContext, len(reflected), controlAttempted, controlClean) {
		f := embeddedXSSCorroboratedFinding(targetRaw, findingURL, paramIf(mined, param), baselineMarker, baselineContext, reflected, controlDesc, mined)
		return &f
	}
	// Candidate: at least one payload reflected, contract incomplete.
	f := embeddedXSSCandidateFinding(targetRaw, findingURL, paramIf(mined, param), reflected[0].Payload, baselineContext, len(reflected), controlAttempted, controlClean)
	return &f
}

func paramIf(mined bool, param string) string {
	if mined {
		return param
	}
	return ""
}

// testOneParam runs the baseline request for one parameterized
// target/parameter and then the corroboration matrix. It is always
// invoked via runner.safeCall so a panic loses only this parameter.
func (r *dalfoxEmbeddedRunner) testOneParam(sc *scanner.ScanContext, target, param string) *models.Finding {
	// Baseline (a): benign unique marker; record whether it reflects
	// verbatim and in which classified context.
	marker := dalfoxToken("anpuBase")
	resp := r.get(withParamValue(target, param, marker))
	baselineReflected := false
	baselineContext := dalfoxCtxUnknown
	if resp != nil {
		bodyLower := strings.ToLower(string(resp.Body))
		if strings.Contains(bodyLower, strings.ToLower(marker)) {
			baselineReflected = true
			baselineContext = classifyDalfoxReflectionContext(bodyLower, strings.ToLower(marker))
		}
	}
	makeURL := func(value string) string { return withParamValue(target, param, value) }
	return r.corroborate(makeURL, baselineReflected, baselineContext, marker, sc.Target.Raw, target, param, false)
}

func (d *DalfoxScanner) runEmbedded(ctx context.Context, sc *scanner.ScanContext) (result scanner.StageResult, err error) {
	runner := &dalfoxEmbeddedRunner{ctx: ctx, sc: sc, client: d.embeddedClient()}
	var findings []models.Finding
	var warnings []string
	// Last-resort stage recovery (per-parameter recovery is the norm
	// via safeCall): preserve every finding earned so far and the
	// budget-exhaustion warning; never propagate a panic.
	defer func() {
		if rec := recover(); rec != nil {
			warnings = append(warnings, fmt.Sprintf("dalfox embedded fallback stopped after panic: %v (completed findings preserved)", rec))
		}
		warnings = append(warnings, runner.panicWarnings...)
		if runner.budgetExhausted {
			warnings = append(warnings, scanner.BudgetExhaustedWarning(sc))
		}
		result = scanner.StageResult{Findings: findings, Warnings: warnings}
		err = nil
	}()
	targets := paramURLs(sc.Endpoints, dalfoxMaxTargets(sc.Config.Profile, d.MaxTargets))
	for _, target := range targets {
		if len(findings) >= 10 || runner.budgetExhausted {
			break
		}
		params := queryParamNames(target)
		if len(params) > dalfoxMaxParamsPerTarget {
			params = params[:dalfoxMaxParamsPerTarget]
		}
		for _, param := range params {
			if len(findings) >= 10 || runner.budgetExhausted {
				break
			}
			target, param := target, param
			if f := runner.safeCall(func() *models.Finding {
				return runner.testOneParam(sc, target, param)
			}); f != nil {
				findings = append(findings, *f)
			}
		}
	}
	// Param mining: pages without query strings still take input. Spray
	// common parameter names with distinct canaries in ONE request per
	// page (that spray response is the baseline for corroboration),
	// then run the probe+control matrix per reflected canary.
	if len(targets) == 0 {
		findings = append(findings, d.mineParams(runner, sc, 10-len(findings))...)
	}
	return scanner.StageResult{Findings: findings, Warnings: warnings}, nil
}

// miningParams are the parameter names most often reflected by real
// apps (search, redirects, callbacks, pagination, locale).
var miningParams = []string{
	"q", "s", "search", "query", "keyword", "id", "lang",
	"redirect", "url", "next", "return", "dest", "callback",
	"page", "sort", "name",
}

// mineParams sprays canary params on discovered pages and corroborates
// reflections with the probe+control matrix (the spray response is the
// baseline: canary reflection + context). Budget: 1 spray request per
// page plus at most 5 further requests per corroborated param.
func (d *DalfoxScanner) mineParams(runner *dalfoxEmbeddedRunner, sc *scanner.ScanContext, budget int) []models.Finding {
	if budget <= 0 {
		return nil
	}
	var pages []string
	seen := map[string]bool{}
	for _, ep := range sc.Endpoints {
		if len(pages) >= 6 {
			break
		}
		if ep.Category != models.EndpointPage && ep.Category != models.EndpointUnknown {
			continue
		}
		u, err := url.Parse(ep.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			continue
		}
		u.RawQuery = ""
		u.Fragment = ""
		clean := u.String()
		if seen[clean] {
			continue
		}
		seen[clean] = true
		pages = append(pages, clean)
	}
	var findings []models.Finding
	for _, page := range pages {
		if len(findings) >= budget || runner.budgetExhausted {
			break
		}
		// Distinct canary per param so one request attributes all hits.
		canaryFor := map[string]string{}
		q := url.Values{}
		for _, p := range miningParams {
			c := fmt.Sprintf("anpu%s%d", p, time.Now().UnixNano()%100000)
			canaryFor[p] = c
			q.Set(p, c)
		}
		sprayURL := withParamValues(page, q)
		resp := runner.get(sprayURL)
		if resp == nil {
			continue
		}
		bodyLower := strings.ToLower(string(resp.Body))
		attempts := 0
		for _, p := range miningParams {
			if len(findings) >= budget || runner.budgetExhausted {
				break
			}
			if !strings.Contains(bodyLower, strings.ToLower(canaryFor[p])) {
				continue
			}
			if attempts >= dalfoxMaxMinedParamsPerPage {
				break
			}
			attempts++
			baselineContext := classifyDalfoxReflectionContext(bodyLower, strings.ToLower(canaryFor[p]))
			makeURL := func(value string) string { return withParamValue(page, p, value) }
			findingURL := withParamValue(page, p, "<svg/onload=alert(1)>")
			p := p
			if f := runner.safeCall(func() *models.Finding {
				return runner.corroborate(makeURL, true, baselineContext, canaryFor[p], sc.Target.Raw, findingURL, p, true)
			}); f != nil {
				findings = append(findings, *f)
			}
		}
	}
	return findings
}

// withParamValues returns rawURL with its query replaced by q.
func withParamValues(rawURL string, q url.Values) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// embeddedXSSFinding builds the standard finding for the embedded
// reflection checks (existing params and mined params share it).
func embeddedXSSFinding(target, url, param, payload string) models.Finding {
	title := fmt.Sprintf("Reflected XSS candidate at %s (embedded dalfox)", url)
	if param != "" {
		title = fmt.Sprintf("Reflected XSS candidate in mined parameter %q at %s (embedded dalfox)", param, url)
	}
	return models.Finding{
		ID:              fmt.Sprintf("dalfox-embed-xss-%d", time.Now().UnixNano()),
		Title:           title,
		Description:     "Embedded dalfox fallback detected JavaScript payload reflection. Requires manual verification for exploitability (context-sensitive).",
		Severity:        models.SeverityMedium,
		Confidence:      models.ConfidenceMedium,
		Category:        models.CategoryVulnerability,
		CWE:             "CWE-79",
		Target:          target,
		URL:             url,
		Parameter:       param,
		Evidence:        models.Evidence{Observed: payload + " reflected", Location: "dalfox-embedded reflection"},
		Source:          models.SourceDalfox,
		DetectionMethod: "embedded dalfox reflection check",
	}
}

// embeddedXSSCandidateFinding builds a CANDIDATE finding for the
// corroboration path when the contract is incomplete (single distinct
// payload, failed/missing control, or candidate-only context). Title
// and tier are identical to the pre-corroboration candidate; only the
// evidence text records what was and was not proven.
func embeddedXSSCandidateFinding(target, url, param, payload, baselineContext string, distinctSignals int, controlAttempted, controlClean bool) models.Finding {
	f := embeddedXSSFinding(target, url, param, payload)
	control := "control not attempted"
	if controlAttempted && !controlClean {
		control = "encoded control reflected a probe payload raw"
	} else if controlAttempted {
		control = "control clean"
	}
	f.Evidence.Observed = fmt.Sprintf("%s reflected (candidate: %d distinct payload(s) in %s context; %s; distinct-payload corroboration incomplete)",
		payload, distinctSignals, baselineContext, control)
	return f
}

// dalfoxSeverity maps dalfox PoC types to ANPU severities:
// v = verified vulnerable, r = reflected, a = AST-level.
func dalfoxSeverity(pocType string) (models.Severity, models.Confidence) {
	switch strings.ToLower(strings.TrimSpace(pocType)) {
	case "v", "vulnerable", "verified":
		return models.SeverityHigh, models.ConfidenceHigh
	case "r", "reflected":
		return models.SeverityMedium, models.ConfidenceMedium
	case "a", "ast":
		return models.SeverityLow, models.ConfidenceMedium
	default:
		return models.SeverityMedium, models.ConfidenceMedium
	}
}

// firstString returns the first non-empty value for any of keys.
func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		for mk, mv := range m {
			if strings.EqualFold(mk, k) {
				if s, ok := mv.(string); ok && strings.TrimSpace(s) != "" {
					return strings.TrimSpace(s)
				}
			}
		}
	}
	return ""
}

// parseDalfoxOutput converts dalfox -f json output (schema-tolerant)
// into ANPU findings. Informational (i-type) results are skipped.
func parseDalfoxOutput(data []byte, target string) []models.Finding {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil
	}
	// Accept both a JSON array and newline-delimited JSON objects.
	var items []map[string]any
	if err := json.Unmarshal(trimmed, &items); err != nil {
		items = nil
		sc := bufio.NewScanner(bytes.NewReader(trimmed))
		sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
		for sc.Scan() {
			var m map[string]any
			if err := json.Unmarshal([]byte(strings.TrimSpace(sc.Text())), &m); err == nil {
				items = append(items, m)
			}
		}
	}

	var out []models.Finding
	for _, m := range items {
		pocType := firstString(m, "type", "poc-type", "poctype", "result-type")
		if strings.EqualFold(pocType, "i") || strings.EqualFold(pocType, "info") || strings.EqualFold(pocType, "informational") {
			continue
		}
		fURL := firstString(m, "url", "target", "data-url")
		if fURL == "" {
			fURL = target
		}
		param := firstString(m, "param", "parameter", "data-param")
		poc := firstString(m, "poc", "message", "data", "payload", "evidence")
		if len(poc) > 400 {
			poc = poc[:400] + "..."
		}
		sev, conf := dalfoxSeverity(pocType)
		title := "Cross-site scripting verified by dalfox"
		if param != "" {
			title = fmt.Sprintf("Cross-site scripting in parameter %q (dalfox verified)", param)
		}
		out = append(out, models.Finding{
			ID:              fmt.Sprintf("dalfox-xss-%d", time.Now().UnixNano()),
			Title:           title,
			Description:     "Dalfox confirmed executable JavaScript reflection at this URL. Findings marked verified executed a benign probe payload (e.g. alert(1)-class) in the response context.",
			Severity:        sev,
			Confidence:      conf,
			Category:        models.CategoryVulnerability,
			CWE:             "CWE-79",
			Target:          target,
			URL:             fURL,
			Parameter:       param,
			Evidence:        models.Evidence{Observed: poc, Location: "dalfox PoC output"},
			Source:          models.SourceDalfox,
			DetectionMethod: "dalfox XSS scan with explicit params, mining skipped",
			Impact:          "An attacker can execute JavaScript in victims' browsers: session theft, defacement, or phishing on the trusted origin.",
			Remediation:     "Encode output for its context, validate input, and deploy a nonce-based Content-Security-Policy without 'unsafe-inline'.",
			References:      []string{"https://owasp.org/www-community/attacks/xss/"},
			FirstSeen:       time.Now(),
		})
	}
	return out
}
