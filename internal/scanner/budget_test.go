package scanner

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Marwanmorsy999/anpu/pkg/models"
)

type stubScanner struct {
	sleep time.Duration
}

func (s stubScanner) Name() string                     { return "stub" }
func (s stubScanner) Available(_ context.Context) bool { return true }
func (s stubScanner) Run(ctx context.Context, sc *ScanContext) (StageResult, error) {
	if s.sleep > 0 {
		select {
		case <-ctx.Done():
			return StageResult{}, ctx.Err()
		case <-time.After(s.sleep):
		}
	}
	return StageResult{}, nil
}

func budgetTarget() *ValidatedTarget {
	return &ValidatedTarget{Raw: "https://example.com", Host: "example.com"}
}

func budgetCfg(budget time.Duration) models.ScanConfig {
	return models.ScanConfig{Target: "https://example.com", Profile: models.ProfileSafe, Budget: budget, SkipPreCheck: true}
}

func budgetPipeline() *Pipeline {
	mk := func(label string, phase Phase, sleep time.Duration) Stage {
		return Stage{Label: label, Enabled: true, Scanner: stubScanner{sleep: sleep}, Phase: phase}
	}
	return &Pipeline{Stages: []Stage{
		mk("A1", PhaseFoundation, 0),
		mk("A2", PhaseFoundation, 60*time.Millisecond),
		mk("B1", PhaseDiscovery, 0),
		mk("C1", PhaseTargeted, 0),
	}}
}

func runBudgetPipe(t *testing.T, budget time.Duration) (*models.ScanSummary, []StageProgress) {
	t.Helper()
	var prog []StageProgress
	summary, err := budgetPipeline().Run(
		context.Background(), budgetTarget(), budgetCfg(budget),
		func(fs []models.Finding) []models.Finding { return fs },
		func(fs []models.Finding) []models.Finding { return fs },
		func(fs []models.Finding) float64 { return 0 },
		nil,
		func(p StageProgress) { prog = append(prog, p) },
	)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return summary, prog
}

// No budget: everything runs.
func TestBudgetUncappedRunsAll(t *testing.T) {
	summary, prog := runBudgetPipe(t, 0)
	if len(prog) != 4 {
		t.Fatalf("all 4 stages must report, got %d", len(prog))
	}
	for _, w := range summary.Warnings {
		if strings.HasPrefix(w, "budget:") {
			t.Fatalf("no budget warning expected: %q", w)
		}
	}
}

// partialOnCancelScanner mimics ctx-honoring stages (active,
// Fetcher adopters): on cancellation it returns the partial result
// gathered so far instead of an error.
type partialOnCancelScanner struct{}

func (partialOnCancelScanner) Name() string                     { return "partial" }
func (partialOnCancelScanner) Available(_ context.Context) bool { return true }
func (partialOnCancelScanner) Run(ctx context.Context, sc *ScanContext) (StageResult, error) {
	<-ctx.Done()
	return StageResult{
		Findings: []models.Finding{{ID: "partial-1", Title: "partial finding"}},
		Warnings: []string{"partial stage warning"},
	}, nil
}

// Hard deadline: a stage still running when --budget expires is
// cancelled in flight (not left to overshoot until the next
// between-stages check), the queue then stops, and the coverage
// warning surfaces. The hanging stub sleeps 60s; the budget is
// 200ms, so the whole Run must return near the deadline.
func TestBudgetHardDeadlineInterruptsHangingStage(t *testing.T) {
	pipe := &Pipeline{Stages: []Stage{
		{Label: "Hang", Enabled: true, Scanner: stubScanner{sleep: 60 * time.Second}, Phase: PhaseFoundation},
		{Label: "After", Enabled: true, Scanner: stubScanner{}, Phase: PhaseDiscovery},
	}}
	var prog []StageProgress
	start := time.Now()
	summary, err := pipe.Run(context.Background(), budgetTarget(), budgetCfg(200*time.Millisecond),
		func(fs []models.Finding) []models.Finding { return fs },
		func(fs []models.Finding) []models.Finding { return fs },
		func(fs []models.Finding) float64 { return 0 },
		nil,
		func(p StageProgress) { prog = append(prog, p) })
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("hanging stage overshot the hard deadline: Run took %s with a 200ms budget", elapsed)
	}
	if len(prog) != 2 || prog[0].Err == nil {
		t.Fatalf("hanging stage must report its deadline error, got %+v", prog)
	}
	if !prog[1].Skipped || !strings.HasPrefix(prog[1].Reason, "over scan budget") {
		t.Fatalf("stage after deadline must skip over-budget, got %+v", prog[1])
	}
	found := false
	for _, w := range summary.Warnings {
		if strings.HasPrefix(w, "budget:") && strings.Contains(w, "coverage") {
			found = true
		}
	}
	if !found {
		t.Fatalf("budget coverage warning missing: %v", summary.Warnings)
	}
}

// Partial-result semantics: a ctx-honoring stage cancelled by the
// budget deadline keeps the findings gathered so far (merged, not
// dropped), gets an explicit truncation warning, and later stages
// skip over-budget.
func TestBudgetDeadlineKeepsPartialResults(t *testing.T) {
	pipe := &Pipeline{Stages: []Stage{
		{Label: "Partial", Enabled: true, Scanner: partialOnCancelScanner{}, Phase: PhaseFoundation},
		{Label: "After", Enabled: true, Scanner: stubScanner{}, Phase: PhaseDiscovery},
	}}
	var prog []StageProgress
	start := time.Now()
	summary, err := pipe.Run(context.Background(), budgetTarget(), budgetCfg(150*time.Millisecond),
		func(fs []models.Finding) []models.Finding { return fs },
		func(fs []models.Finding) []models.Finding { return fs },
		func(fs []models.Finding) float64 { return 0 },
		nil,
		func(p StageProgress) { prog = append(prog, p) })
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("Run took %s, want bounded by the 150ms budget deadline", d)
	}
	if len(summary.Findings) != 1 || summary.Findings[0].ID != "partial-1" {
		t.Fatalf("partial findings must be kept, got %+v", summary.Findings)
	}
	found := false
	for _, w := range summary.Warnings {
		if strings.Contains(w, "deadline reached during stage") && strings.Contains(w, "Partial") {
			found = true
		}
	}
	if !found {
		t.Fatalf("budget truncation warning missing: %v", summary.Warnings)
	}
	if len(prog) != 2 || !prog[1].Skipped {
		t.Fatalf("later stage must skip after deadline, got %+v", prog)
	}
}

// A budget blown mid-queue stops between stages with per-phase coverage.
// A1+A2 (foundation) run inside 30ms; the 60ms A2 sleep blows the rest.
func TestBudgetStopsQueueWithCoverage(t *testing.T) {
	summary, prog := runBudgetPipe(t, 30*time.Millisecond)
	if len(prog) != 4 {
		t.Fatalf("all 4 stages must report (done or skipped), got %d", len(prog))
	}
	done, skipped := 0, 0
	for _, p := range prog {
		if p.Done {
			done++
		}
		if p.Skipped {
			skipped++
			if !strings.HasPrefix(p.Reason, "over scan budget") {
				t.Fatalf("skip reason must name the budget, got %q", p.Reason)
			}
		}
	}
	if done == 0 || skipped == 0 {
		t.Fatalf("need both done and budget-skipped stages, done=%d skipped=%d", done, skipped)
	}
	found := false
	for _, w := range summary.Warnings {
		if !strings.HasPrefix(w, "budget:") {
			continue
		}
		found = true
		for _, want := range []string{"foundation", "discovery", "coverage"} {
			if !strings.Contains(w, want) {
				t.Fatalf("coverage must mention %q: %q", want, w)
			}
		}
	}
	if !found {
		t.Fatal("budget coverage warning missing")
	}
}
