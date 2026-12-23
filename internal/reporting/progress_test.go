package reporting

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

// Static terminal output must use the amber partial indicator for
// incomplete stages, not the green successful-completion check.
func TestStaticStageLineIncompleteUsesPartialIndicator(t *testing.T) {
	line := StaticStageLine(LiveStage{
		Label:       "Active",
		Incomplete:  true,
		NewFindings: 2,
		Warnings:    1,
	}, BannerOptions{Plain: true})
	if !strings.Contains(line, "[~]") || !strings.Contains(line, "Active") {
		t.Fatalf("incomplete line = %q, want [~] Active", line)
	}
	if strings.Contains(line, "✓") || strings.Contains(line, "[ok]") || strings.Contains(line, "[!!]") {
		t.Fatalf("incomplete line must not use success/error mark: %q", line)
	}
	if !strings.Contains(line, "+2") || !strings.Contains(line, "1 warning(s)") {
		t.Fatalf("incomplete line must preserve finding/warning counts: %q", line)
	}
}

// Existing successful, skipped and error output stays unchanged.
func TestStaticStageLineExistingStatesUnchanged(t *testing.T) {
	opts := BannerOptions{Plain: true}
	success := StaticStageLine(LiveStage{Label: "Headers", Done: true}, opts)
	if !strings.HasPrefix(success, "[ok] Headers") || strings.Contains(success, "[~]") {
		t.Fatalf("clean success line changed: %q", success)
	}
	withFindings := StaticStageLine(LiveStage{Label: "Headers", Done: true, NewFindings: 2}, opts)
	if !strings.HasPrefix(withFindings, "[!!] Headers") || !strings.Contains(withFindings, "+2") || strings.Contains(withFindings, "[~]") {
		t.Fatalf("success-with-findings line changed: %q", withFindings)
	}
	failed := StaticStageLine(LiveStage{Label: "Headers", Err: errors.New("boom")}, opts)
	if !strings.HasPrefix(failed, "[!!] Headers") || !strings.Contains(failed, "boom") || strings.Contains(failed, "[~]") {
		t.Fatalf("error line changed: %q", failed)
	}
	skipped := StaticStageLine(LiveStage{Label: "Headers", Skipped: true, Reason: "optional"}, opts)
	if !strings.HasPrefix(skipped, "[--] Headers") || !strings.Contains(skipped, "optional") || strings.Contains(skipped, "[~]") {
		t.Fatalf("skipped line changed: %q", skipped)
	}
	// StageLineWithOptions keeps its existing clean/done contract.
	if got := StageLineWithOptions("Headers", true, false, nil, false, 0, 0, opts, ""); got != success {
		t.Fatalf("StageLineWithOptions success = %q, want %q", got, success)
	}
}

// Animated reporting must communicate the same partial state and not
// print the green success indicator.
func TestAnimatedStageDoneIncompleteUsesPartialIndicator(t *testing.T) {
	var buf bytes.Buffer
	l := &Live{out: &buf, plain: true, enabled: true, stop: make(chan struct{})}
	l.started = time.Now()
	l.StageDone(LiveStage{Label: "Active", Incomplete: true, NewFindings: 2, Warnings: 1})
	got := buf.String()
	if !strings.Contains(got, "[~]") || !strings.Contains(got, "Active") {
		t.Fatalf("animated incomplete output = %q, want [~] Active", got)
	}
	if strings.Contains(got, "✓") || strings.Contains(got, "[ok]") || strings.Contains(got, "[!!]") {
		t.Fatalf("animated incomplete output must not use success/error mark: %q", got)
	}
	if !strings.Contains(got, "+2") || !strings.Contains(got, "1 warning(s)") {
		t.Fatalf("animated incomplete output must preserve counts: %q", got)
	}
	if strings.Contains(got, "+2 finding(s)") {
		t.Fatalf("incomplete stage must not post the success finding tree: %q", got)
	}
}

// Animated success, skip and error lines stay unchanged.
func TestAnimatedStageDoneExistingStatesUnchanged(t *testing.T) {
	var buf bytes.Buffer
	l := &Live{out: &buf, plain: true, enabled: true, stop: make(chan struct{})}
	l.started = time.Now()
	l.StageDone(LiveStage{Label: "Headers", Done: true})
	l.StageDone(LiveStage{Label: "Skip", Skipped: true, Reason: "optional"})
	l.StageDone(LiveStage{Label: "Failed", Err: errors.New("boom")})
	got := buf.String()
	for _, want := range []string{"[ok] Headers", "[--] Skip", "optional", "[!!] Failed", "boom"} {
		if !strings.Contains(got, want) {
			t.Fatalf("animated output missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "[~]") {
		t.Fatalf("clean/skip/error animation must not show partial marker:\n%s", got)
	}
}
