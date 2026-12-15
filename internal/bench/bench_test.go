package bench

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Marwanmorsy999/anpu/pkg/models"
)

// The shipped ground truth must always parse: this keeps the contract
// file and the harness in sync. Skipped when the fixture branch (P2-2)
// has not merged yet; mandatory once both are on main.
func TestLoadShippedGroundTruth(t *testing.T) {
	p := filepath.Join("..", "..", "tests", "bench", "ground-truth.yml")
	if _, err := os.Stat(p); os.IsNotExist(err) {
		t.Skip("ground truth fixture not present (P2-2 unmerged)")
	}
	gt, err := LoadGroundTruth(p)
	if err != nil {
		t.Fatal(err)
	}
	// 11 pre-existing signals + 8 exposed-config/secrets families
	// (env-local/-production, web-config, compose, cloud-creds, git,
	// config-bak, php-config-bak, 2026-12-10) + 6 backup/exposure
	// families (backup-tar/-tgz/-7z/-rar/-sql/-suffix, 2026-12-10) = 25
	// + 2 promoted Dalfox XSS contexts (#146 families, PR-E
	// 2026-12-14: reflected-xss-event-handler,
	// reflected-xss-double-escape) = 27
	// + 2 SSTI math-differential families (PR-F 2026-12-14:
	// ssti-brace, ssti-dollar) = 29
	// + 1 CRLF header-injection family (2026-12-15:
	// crlf-injection) = 30.
	if len(gt.Signals) != 30 {
		t.Fatalf("expected 30 signals, got %d", len(gt.Signals))
	}
	ids := map[string]bool{}
	for _, s := range gt.Signals {
		ids[s.ID] = true
	}
	for _, want := range []string{"weak-headers", "exposed-env", "backup-zip", "backup-tar", "backup-tgz", "backup-7z", "backup-rar", "backup-sql", "backup-suffix", "reflected-xss", "reflected-xss-attr", "reflected-xss-js", "reflected-xss-url", "reflected-xss-event-handler", "reflected-xss-double-escape", "open-redirect", "open-redirect-backslash", "open-redirect-encoding", "open-redirect-allowlist", "exposed-env-local", "exposed-env-production", "exposed-web-config", "exposed-compose", "exposed-cloud-creds", "exposed-git", "exposed-config-bak", "exposed-php-config-bak", "ssti-brace", "ssti-dollar", "crlf-injection"} {
		if !ids[want] {
			t.Fatalf("missing signal %q", want)
		}
	}
}

func writeTemp(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "gt.yml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadGroundTruthRejects(t *testing.T) {
	bad := map[string]string{
		"version":  "version: 2\nsignals:\n  - id: a\n    match: {title_contains: x}\n",
		"empty":    "version: 1\nsignals: []\n",
		"dup":      "version: 1\nsignals:\n  - id: a\n    match: {title_contains: x}\n  - id: a\n    match: {title_contains: y}\n",
		"no-id":    "version: 1\nsignals:\n  - match: {title_contains: x}\n",
		"no-match": "version: 1\nsignals:\n  - id: a\n",
		"bad-exp":  "version: 1\nsignals:\n  - id: a\n    match: {title_contains: x}\n    profiles: {safe: sometimes}\n",
		"bad-yaml": "version: [1\n",
		"missing":  "",
	}
	for name, content := range bad {
		p := writeTemp(t, content)
		if name == "missing" {
			p = filepath.Join(t.TempDir(), "nope.yml")
		}
		if _, err := LoadGroundTruth(p); err == nil {
			t.Fatalf("%s must be rejected", name)
		}
	}
}

func TestMatches(t *testing.T) {
	f := models.Finding{Title: "Exposed environment file (/.env)", Category: models.Category("information-exposure"), URL: "http://x/.env"}
	sig := Signal{ID: "s", Match: MatchRule{TitleContains: "exposed ENVIRONMENT", Category: "information-exposure"}, Path: "/.env"}
	if !matches(f, sig) {
		t.Fatal("case-insensitive title + category + signal path must match")
	}
	sig.Match.Category = "tls"
	if matches(f, sig) {
		t.Fatal("wrong category must not match")
	}
	sig.Match.Category = ""
	sig.Path = "/other"
	if matches(f, sig) {
		t.Fatal("wrong path must not match")
	}
	sig.Path = ""
	sig.Match.Path = "/.env"
	if !matches(f, sig) {
		t.Fatal("match-level path must work when signal path is empty")
	}
}

func TestEvaluateVerdicts(t *testing.T) {
	gt := &GroundTruth{Version: 1, Signals: []Signal{
		{ID: "a", Match: MatchRule{TitleContains: "alpha"}, Profiles: map[string]string{"safe": ExpectHit}},
		{ID: "b", Match: MatchRule{TitleContains: "beta"}, Profiles: map[string]string{"safe": ExpectMiss}},
		{ID: "c", Match: MatchRule{TitleContains: "gamma"}, Profiles: map[string]string{"safe": ExpectHit}},
		{ID: "d", Match: MatchRule{TitleContains: "delta"}, Profiles: map[string]string{"safe": ExpectMiss}},
	}}
	rep := &models.ScanSummary{Findings: []models.Finding{
		{ID: "1", Title: "Alpha hit", Category: "tls", Confidence: models.ConfidenceHigh, URL: "http://x/"},
		{ID: "2", Title: "Delta surprise", Category: "tls", Confidence: models.ConfidenceLow, URL: "http://x/"},
		{ID: "3", Title: "Unrelated noise", Category: "tls", Confidence: models.ConfidenceMedium, URL: "http://x/"},
	}}
	res := Evaluate(rep, gt, "safe")
	if res.Total != 3 || res.Confirmed != 1 || res.Unconfirmed != 2 {
		t.Fatalf("counts wrong: %+v", res)
	}
	byID := map[string]SignalOutcome{}
	for _, o := range res.Signals {
		byID[o.SignalID] = o
	}
	if byID["a"].Verdict != VerdictOK || byID["a"].Outcome != OutcomeHIT {
		t.Fatalf("a must be ok/HIT: %+v", byID["a"])
	}
	if byID["b"].Verdict != VerdictOK || byID["b"].Outcome != OutcomeMISS {
		t.Fatalf("b must be ok/MISS: %+v", byID["b"])
	}
	if byID["c"].Verdict != VerdictMISS {
		t.Fatalf("c must be MISS: %+v", byID["c"])
	}
	if byID["d"].Verdict != VerdictSurpriseHit {
		t.Fatalf("d must be surprise-hit: %+v", byID["d"])
	}
	// Unknown profile defaults to expected hit.
	res2 := Evaluate(rep, gt, "ultra")
	for _, o := range res2.Signals {
		if o.Expected != ExpectHit {
			t.Fatalf("unknown profile must default to hit: %+v", o)
		}
	}
	if len(res.Unmatched) != 1 || res.Unmatched[0].ID != "3" {
		t.Fatalf("unmatched must be [3]: %+v", res.Unmatched)
	}
	// Gate defaults true.
	for _, o := range res.Signals {
		if !o.Gated {
			t.Fatalf("gate must default true: %+v", o)
		}
	}
}

func TestRenderMarkdownDeterministic(t *testing.T) {
	mk := func() []ProfileResult {
		return []ProfileResult{{
			Profile: "safe", Total: 2, Confirmed: 1, Unconfirmed: 1,
			ByCategory: map[string]int{"tls": 2},
			Signals: []SignalOutcome{
				{SignalID: "a", Description: "first", Expected: ExpectHit, Outcome: OutcomeHIT, Verdict: VerdictOK, Gated: true},
				{SignalID: "b", Description: "flaky", Expected: ExpectHit, Outcome: OutcomeMISS, Verdict: VerdictMISS, Gated: false},
			},
		}}
	}
	prov := Provenance{GeneratedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Version: "1.2.3", FixtureSHA256: "abcdef0123456789"}
	a, b := RenderMarkdown(mk(), "http://x", []string{"safe"}, 1, prov), RenderMarkdown(mk(), "http://x", []string{"safe"}, 1, prov)
	if a != b {
		t.Fatal("markdown must be deterministic")
	}
	for _, want := range []string{"| Signal | safe |", "✓ HIT", "✗ MISS", "†", "unmatched", "anpu bench"} {
		if !strings.Contains(a, want) {
			t.Fatalf("markdown missing %q:\n%s", want, a)
		}
	}
}

func TestRenderMarkdownProvenanceLine(t *testing.T) {
	results := []ProfileResult{{
		Profile: "safe", Total: 1, Confirmed: 1,
		Signals: []SignalOutcome{
			{SignalID: "a", Description: "first", Expected: ExpectHit, Outcome: OutcomeHIT, Verdict: VerdictOK, Gated: true},
		},
	}}
	prov := Provenance{
		GeneratedAt:   time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Version:       "1.2.3",
		FixtureSHA256: "abcdef0123456789abcdef",
	}
	got := RenderMarkdown(results, "http://x", []string{"safe"}, 1, prov)
	want := fmt.Sprintf("_Provenance: generated 2026-01-02T03:04:05Z; anpu 1.2.3; host %s/%s %d CPU(s); fixture sha256:abcdef012345; runs=1._",
		runtime.GOOS, runtime.GOARCH, runtime.NumCPU())
	if !strings.HasSuffix(got, want+"\n") {
		t.Fatalf("provenance line mismatch:\nwant suffix %q\ngot:\n%s", want, got)
	}
	// Empty fixture digest renders as unknown rather than a truncated hash.
	prov.FixtureSHA256 = ""
	got = RenderMarkdown(results, "http://x", []string{"safe"}, 1, prov)
	if !strings.Contains(got, "fixture sha256:unknown;") {
		t.Fatalf("empty fixture digest must render unknown:\n%s", got)
	}
	// A Version containing newlines is flattened by the renderer itself:
	// the provenance line must not split, and the output line count must
	// match the clean-input rendering.
	clean := RenderMarkdown(results, "http://x", []string{"safe"}, 1, prov)
	dirtyProv := Provenance{
		GeneratedAt:   time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Version:       "1.2.3\ninjected\r\nline",
		FixtureSHA256: "abcdef0123456789abcdef\n",
	}
	dirty := RenderMarkdown(results, "http://x", []string{"safe"}, 1, dirtyProv)
	wantDirty := fmt.Sprintf("_Provenance: generated 2026-01-02T03:04:05Z; anpu 1.2.3injectedline; host %s/%s %d CPU(s); fixture sha256:abcdef012345; runs=1._",
		runtime.GOOS, runtime.GOARCH, runtime.NumCPU())
	if !strings.HasSuffix(dirty, wantDirty+"\n") {
		t.Fatalf("newline-bearing version must be flattened:\nwant suffix %q\ngot:\n%s", wantDirty, dirty)
	}
	if strings.Count(dirty, "\n") != strings.Count(clean, "\n") {
		t.Fatalf("provenance line split across lines: dirty has %d lines, clean has %d\ndirty:\n%s",
			strings.Count(dirty, "\n")+1, strings.Count(clean, "\n")+1, dirty)
	}
	// A Version that is only whitespace/newlines sanitizes to empty and
	// renders as unknown.
	dirtyProv.Version = " \n\r\n "
	if got := RenderMarkdown(results, "http://x", []string{"safe"}, 1, dirtyProv); !strings.Contains(got, "; anpu unknown;") {
		t.Fatalf("whitespace-only version must render unknown:\n%s", got)
	}
	// Zero-value Provenance renders unknowns, not 0001-01-01 or blanks.
	gotZero := RenderMarkdown(results, "http://x", []string{"safe"}, 1, Provenance{})
	wantZero := fmt.Sprintf("_Provenance: generated unknown; anpu unknown; host %s/%s %d CPU(s); fixture sha256:unknown; runs=1._",
		runtime.GOOS, runtime.GOARCH, runtime.NumCPU())
	if !strings.HasSuffix(gotZero, wantZero+"\n") {
		t.Fatalf("zero provenance mismatch:\nwant suffix %q\ngot:\n%s", wantZero, gotZero)
	}
}

func TestCheckIgnoresProvenanceButNotVerdicts(t *testing.T) {
	mk := func(outcome, verdict string) []ProfileResult {
		return []ProfileResult{{
			Profile: "safe", Total: 1, Confirmed: 1,
			Signals: []SignalOutcome{
				{SignalID: "a", Description: "first", Expected: ExpectHit, Outcome: outcome, Verdict: verdict, Gated: true},
			},
		}}
	}
	prov1 := Provenance{GeneratedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Version: "1.2.3", FixtureSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
	prov2 := Provenance{GeneratedAt: time.Date(2027, 6, 7, 8, 9, 10, 0, time.UTC), Version: "9.9.9", FixtureSHA256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
	base := RenderMarkdown(mk(OutcomeHIT, VerdictOK), "http://x", []string{"safe"}, 1, prov1)
	p := filepath.Join(t.TempDir(), "doc.md")
	doc := MarkerStart + "\n" + strings.TrimSpace(base) + "\n" + MarkerEnd + "\n"
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	// Only the provenance line differs: must still pass.
	alt := RenderMarkdown(mk(OutcomeHIT, VerdictOK), "http://x", []string{"safe"}, 1, prov2)
	if err := CheckSection(p, alt); err != nil {
		t.Fatalf("provenance-only drift must pass: %v", err)
	}
	// A gated signal verdict flips (provenance also differs): must fail.
	flipped := RenderMarkdown(mk(OutcomeMISS, VerdictMISS), "http://x", []string{"safe"}, 1, prov2)
	if err := CheckSection(p, flipped); err == nil {
		t.Fatal("gating verdict drift must fail even when provenance differs")
	}
}

func TestCheckAndRefreshSection(t *testing.T) {
	p := filepath.Join(t.TempDir(), "doc.md")
	doc := "# Title\n\n" + MarkerStart + "\nold table\n" + MarkerEnd + "\n\nProse.\n"
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckSection(p, "old table"); err != nil {
		t.Fatalf("matching section must pass: %v", err)
	}
	if err := CheckSection(p, "new table"); err == nil {
		t.Fatal("drifted section must fail")
	}
	if err := RefreshSection(p, "new table"); err != nil {
		t.Fatal(err)
	}
	if err := CheckSection(p, "new table"); err != nil {
		t.Fatalf("refreshed section must pass: %v", err)
	}
	raw, _ := os.ReadFile(p)
	if !strings.Contains(string(raw), "Prose.") || !strings.Contains(string(raw), MarkerStart) {
		t.Fatalf("refresh must preserve prose and markers:\n%s", raw)
	}
	noMarkers := filepath.Join(t.TempDir(), "plain.md")
	_ = os.WriteFile(noMarkers, []byte("no markers here\n"), 0o600)
	if err := CheckSection(noMarkers, "x"); err == nil {
		t.Fatal("missing markers must error")
	}
	if err := CheckSection(filepath.Join(t.TempDir(), "missing.md"), "x"); err == nil {
		t.Fatal("missing file must error")
	}
}

func TestCheckIgnoresFindingCounts(t *testing.T) {
	p := filepath.Join(t.TempDir(), "doc.md")
	inner := "| Signal | safe |\n| --- | --- |\n| `a` | ✓ HIT |\n" +
		"Findings (safe): 12 total (9 confirmed / 3 unconfirmed), 11 unmatched."
	base := MarkerStart + "\n" + inner + "\n" + MarkerEnd + "\n"
	if err := os.WriteFile(p, []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	// Same verdicts, different counts: must still pass.
	drifted := "| Signal | safe |\n| --- | --- |\n| `a` | ✓ HIT |\n" +
		"Findings (safe): 8 total (5 confirmed / 3 unconfirmed), 7 unmatched."
	if err := CheckSection(p, drifted); err != nil {
		t.Fatalf("count-only drift must pass: %v", err)
	}
	// Changed verdict: must fail.
	changed := strings.Replace(drifted, "✓ HIT", "✗ MISS", 1)
	if err := CheckSection(p, changed); err == nil {
		t.Fatal("verdict drift must fail")
	}
}

func TestCheckSkipsNonGatingRows(t *testing.T) {
	p := filepath.Join(t.TempDir(), "doc.md")
	inner := "| Signal | safe |\n| --- | --- |\n| `a` | ✓ HIT |\n| `b` † | ✗ MISS |\n" +
		"Findings (safe): 1 total.\n† non-gating footnote.\n"
	base := MarkerStart + "\n" + inner + "\n" + MarkerEnd + "\n"
	if err := os.WriteFile(p, []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	// Non-gating row flips HIT<->MISS: must still pass.
	flipped := strings.Replace(inner, "✗ MISS", "✓ HIT", 1)
	if err := CheckSection(p, flipped); err != nil {
		t.Fatalf("non-gating drift must pass: %v", err)
	}
	// Gating row flips: must fail.
	flippedGate := strings.Replace(inner, "| `a` | ✓ HIT |", "| `a` | ✗ MISS |", 1)
	if err := CheckSection(p, flippedGate); err == nil {
		t.Fatal("gating verdict drift must fail")
	}
}

func TestRenderJSON(t *testing.T) {
	out, err := RenderJSON(Report{Target: "http://x", Runs: 1, Records: []RunRecord{{
		Profile: "safe", DurationSeconds: 1.5, Result: ProfileResult{Profile: "safe"},
	}}})
	if err != nil || !strings.Contains(out, `"duration_seconds": 1.5`) {
		t.Fatalf("bad json: %q %v", out, err)
	}
}
