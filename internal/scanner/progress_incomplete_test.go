package scanner

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	anpuhttp "github.com/Marwanmorsy999/anpu/internal/http"
	"github.com/Marwanmorsy999/anpu/pkg/models"
)

// fourEndpointSeed emits four endpoints so two ghost shards fail.
type fourEndpointSeed struct{}

func (fourEndpointSeed) Name() string                     { return "seed4" }
func (fourEndpointSeed) Available(_ context.Context) bool { return true }
func (fourEndpointSeed) Run(_ context.Context, _ *ScanContext) (StageResult, error) {
	return StageResult{Endpoints: []models.Endpoint{
		{URL: "https://example.com/a"},
		{URL: "https://example.com/b"},
		{URL: "https://example.com/c"},
		{URL: "https://example.com/d"},
	}}, nil
}

func runGhostPipeProgress(t *testing.T, resume, checkpoint string, rec *recordingShardScanner) (*models.ScanSummary, []StageProgress) {
	t.Helper()
	p := &Pipeline{
		CheckpointFile: checkpoint,
		ResumeFile:     resume,
		Stages: []Stage{
			{Label: "Discovery", Enabled: true, Scanner: endpointSeed{}, Phase: PhaseDiscovery},
			{Label: "Active", Enabled: true, Scanner: rec, Phase: PhaseActive},
		},
	}
	var prog []StageProgress
	summary, err := p.Run(context.Background(), budgetTarget(), budgetCfg(0),
		func(fs []models.Finding) []models.Finding { return fs },
		func(fs []models.Finding) []models.Finding { return fs },
		func(fs []models.Finding) float64 { return 0 },
		nil,
		func(pr StageProgress) { prog = append(prog, pr) })
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return summary, prog
}

func progressFor(t *testing.T, prog []StageProgress, label string) StageProgress {
	t.Helper()
	var found []StageProgress
	for _, ev := range prog {
		if ev.StageName == label {
			found = append(found, ev)
		}
	}
	if len(found) != 1 {
		t.Fatalf("progress events for %q = %+v, want exactly 1", label, found)
	}
	return found[0]
}

// Initial ghost run with one failed shard reports partial status, not
// clean completion, while preserving partial counts and checkpoint data.
func TestGhostShardProgressPartialThenCleanAfterRetry(t *testing.T) {
	prevGhost, prevWorkers := anpuhttp.GhostEnabled, anpuhttp.GhostWorkers
	anpuhttp.GhostEnabled = true
	anpuhttp.GhostWorkers = 2
	defer func() {
		anpuhttp.GhostEnabled = prevGhost
		anpuhttp.GhostWorkers = prevWorkers
	}()

	cp := filepath.Join(t.TempDir(), "cp.json")
	rec := &recordingShardScanner{}
	rec.failBad.Store(true)

	_, prog1 := runGhostPipeProgress(t, "", cp, rec)
	active1 := progressFor(t, prog1, "Active")
	if active1.Done || !active1.Incomplete || active1.Err != nil {
		t.Fatalf("initial partial Active progress = %+v, want Done=false Incomplete=true Err=nil", active1)
	}
	if active1.NewFindingsCount != 2 || active1.WarningsCount != 1 {
		t.Fatalf("initial partial counts = findings:%d warnings:%d, want 2/1", active1.NewFindingsCount, active1.WarningsCount)
	}
	// Regression guard: partial result is still saved and selectively retried.
	loaded, err := loadCheckpoint(cp)
	if err != nil {
		t.Fatalf("loadCheckpoint: %v", err)
	}
	activeCP := loaded.Stages["Active"]
	if !activeCP.Incomplete || len(activeCP.PendingShards) != 1 || len(activeCP.Findings) != 2 {
		t.Fatalf("checkpoint lost partial state: %+v", activeCP)
	}
	if len(activeCP.PendingShards[0]) != 1 || !strings.Contains(activeCP.PendingShards[0][0], "/bad") {
		t.Fatalf("checkpoint pending = %v, want only /bad", activeCP.PendingShards)
	}

	rec.failBad.Store(false)
	callsBefore := len(rec.saw())
	_, prog2 := runGhostPipeProgress(t, cp, cp, rec)
	active2 := progressFor(t, prog2, "Active")
	if !active2.Done || active2.Incomplete || active2.Err != nil {
		t.Fatalf("successful retry progress = %+v, want Done=true Incomplete=false Err=nil", active2)
	}
	if active2.NewFindingsCount != 3 || active2.WarningsCount != 0 {
		t.Fatalf("clean retry counts = findings:%d warnings:%d, want 3/0", active2.NewFindingsCount, active2.WarningsCount)
	}
	calls := rec.saw()[callsBefore:]
	if len(calls) != 1 || len(calls[0]) != 1 || !strings.Contains(calls[0][0], "/bad") {
		t.Fatalf("resume must retry only the failed shard, got %v", calls)
	}
	loaded2, err := loadCheckpoint(cp)
	if err != nil {
		t.Fatalf("loadCheckpoint after retry: %v", err)
	}
	if loaded2.Stages["Active"].Incomplete || len(loaded2.Stages["Active"].PendingShards) != 0 {
		t.Fatalf("successful retry must clear incomplete state: %+v", loaded2.Stages["Active"])
	}
}

// Multiple failed shards report one partial stage and retain every
// pending endpoint group.
func TestGhostShardMultipleFailuresProgressKeepsPendingGroups(t *testing.T) {
	prevGhost, prevWorkers := anpuhttp.GhostEnabled, anpuhttp.GhostWorkers
	anpuhttp.GhostEnabled = true
	anpuhttp.GhostWorkers = 2
	defer func() {
		anpuhttp.GhostEnabled = prevGhost
		anpuhttp.GhostWorkers = prevWorkers
	}()

	cp := filepath.Join(t.TempDir(), "cp.json")
	p := &Pipeline{
		CheckpointFile: cp,
		Stages: []Stage{
			{Label: "Discovery", Enabled: true, Scanner: fourEndpointSeed{}, Phase: PhaseDiscovery},
			{Label: "Active", Enabled: true, Scanner: allFailShardScanner{}, Phase: PhaseActive},
		},
	}
	var prog []StageProgress
	if _, err := p.Run(context.Background(), budgetTarget(), budgetCfg(0),
		func(fs []models.Finding) []models.Finding { return fs },
		func(fs []models.Finding) []models.Finding { return fs },
		func(fs []models.Finding) float64 { return 0 },
		nil,
		func(pr StageProgress) { prog = append(prog, pr) }); err != nil {
		t.Fatalf("Run: %v", err)
	}
	active := progressFor(t, prog, "Active")
	if active.Done || !active.Incomplete || active.Err != nil {
		t.Fatalf("multiple-failure progress = %+v, want partial", active)
	}
	if active.WarningsCount == 0 {
		t.Fatal("multiple-failure progress must preserve warning count")
	}
	loaded, err := loadCheckpoint(cp)
	if err != nil {
		t.Fatalf("loadCheckpoint: %v", err)
	}
	cpActive := loaded.Stages["Active"]
	if !cpActive.Incomplete || len(cpActive.PendingShards) != 2 {
		t.Fatalf("want 2 pending shard groups, got %+v", cpActive.PendingShards)
	}
	urls := map[string]int{}
	for _, g := range cpActive.PendingShards {
		for _, u := range g {
			urls[u]++
		}
	}
	for _, u := range []string{"/a", "/b", "/c", "/d"} {
		found := 0
		for got, n := range urls {
			if strings.Contains(got, u) {
				found += n
			}
		}
		if found != 1 {
			t.Fatalf("pending endpoint %s count = %d, all=%v", u, found, urls)
		}
	}
}

// A resume whose retry keeps failing stays partial and retries only
// the pending shard.
func TestGhostShardProgressRemainsPartialWhenRetryFails(t *testing.T) {
	prevGhost, prevWorkers := anpuhttp.GhostEnabled, anpuhttp.GhostWorkers
	anpuhttp.GhostEnabled = true
	anpuhttp.GhostWorkers = 2
	defer func() {
		anpuhttp.GhostEnabled = prevGhost
		anpuhttp.GhostWorkers = prevWorkers
	}()

	cp := filepath.Join(t.TempDir(), "cp.json")
	rec := &recordingShardScanner{}
	rec.failBad.Store(true)
	runGhostPipeProgress(t, "", cp, rec)
	callsBefore := len(rec.saw())
	_, prog := runGhostPipeProgress(t, cp, cp, rec)
	active := progressFor(t, prog, "Active")
	if active.Done || !active.Incomplete || active.Err != nil {
		t.Fatalf("failed-retry progress = %+v, want partial", active)
	}
	if active.WarningsCount == 0 {
		t.Fatal("failed-retry progress must preserve warning count")
	}
	calls := rec.saw()[callsBefore:]
	if len(calls) != 1 || len(calls[0]) != 1 || !strings.Contains(calls[0][0], "/bad") {
		t.Fatalf("resume must retry only the failed shard, got %v", calls)
	}
	loaded, err := loadCheckpoint(cp)
	if err != nil {
		t.Fatalf("loadCheckpoint: %v", err)
	}
	if !loaded.Stages["Active"].Incomplete || len(loaded.Stages["Active"].PendingShards) != 1 {
		t.Fatalf("failed retry must stay incomplete in checkpoint: %+v", loaded.Stages["Active"])
	}
}

// incompleteResultScanner returns an explicit incomplete result without
// an error, for sequential/concurrent progress propagation tests.
type incompleteResultScanner struct {
	res StageResult
}

func (s incompleteResultScanner) Name() string                     { return "incomplete" }
func (s incompleteResultScanner) Available(_ context.Context) bool { return true }
func (s incompleteResultScanner) Run(_ context.Context, _ *ScanContext) (StageResult, error) {
	return s.res, nil
}

func runProgressPipeline(t *testing.T, p *Pipeline) ([]StageProgress, *models.ScanSummary) {
	t.Helper()
	var prog []StageProgress
	summary, err := p.Run(context.Background(), budgetTarget(), budgetCfg(0),
		func(fs []models.Finding) []models.Finding { return fs },
		func(fs []models.Finding) []models.Finding { return fs },
		func(fs []models.Finding) float64 { return 0 },
		nil,
		func(pr StageProgress) { prog = append(prog, pr) })
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return prog, summary
}

func incompleteTestResult() StageResult {
	return StageResult{
		Findings: []models.Finding{
			{ID: "partial-1", Title: "partial one"},
			{ID: "partial-2", Title: "partial two"},
		},
		Warnings:      []string{"partial warning one", "partial warning two"},
		Incomplete:    true,
		PendingShards: [][]string{{"https://example.com/pending"}},
	}
}

// Sequential execution propagates Incomplete, keeps Done false, and
// preserves partial finding/warning counts.
func TestSequentialProgressPropagatesIncomplete(t *testing.T) {
	p := &Pipeline{Stages: []Stage{
		{Label: "Good", Enabled: true, Scanner: noopStub{}, Phase: PhaseFoundation},
		{Label: "Partial", Enabled: true, Scanner: incompleteResultScanner{res: incompleteTestResult()}, Phase: PhaseFoundation},
	}}
	prog, summary := runProgressPipeline(t, p)
	good := progressFor(t, prog, "Good")
	if !good.Done || good.Incomplete || good.Err != nil {
		t.Fatalf("clean sequential stage progress = %+v", good)
	}
	partial := progressFor(t, prog, "Partial")
	if partial.Done || !partial.Incomplete || partial.Err != nil {
		t.Fatalf("partial sequential stage progress = %+v", partial)
	}
	if partial.NewFindingsCount != 2 || partial.WarningsCount != 2 {
		t.Fatalf("partial sequential counts = findings:%d warnings:%d, want 2/2", partial.NewFindingsCount, partial.WarningsCount)
	}
	if len(findingIDs(summary.Findings)) != 2 {
		t.Fatalf("partial findings lost: %+v", summary.Findings)
	}
	if !strings.Contains(strings.Join(summary.Warnings, "\n"), "partial warning one") {
		t.Fatalf("partial warnings lost: %v", summary.Warnings)
	}
}

// Concurrent execution propagates Incomplete and partial counts on the
// concurrent group path too.
func TestConcurrentProgressPropagatesIncomplete(t *testing.T) {
	p := &Pipeline{MaxParallel: 2, Stages: []Stage{
		{Label: "CGood", Enabled: true, Concurrent: true, Scanner: noopStub{}, Phase: PhaseFoundation},
		{Label: "CPartial", Enabled: true, Concurrent: true, Scanner: incompleteResultScanner{res: incompleteTestResult()}, Phase: PhaseFoundation},
	}}
	prog, summary := runProgressPipeline(t, p)
	good := progressFor(t, prog, "CGood")
	if !good.Done || good.Incomplete || good.Err != nil {
		t.Fatalf("clean concurrent stage progress = %+v", good)
	}
	partial := progressFor(t, prog, "CPartial")
	if partial.Done || !partial.Incomplete || partial.Err != nil {
		t.Fatalf("partial concurrent stage progress = %+v", partial)
	}
	if partial.NewFindingsCount != 2 || partial.WarningsCount != 2 {
		t.Fatalf("partial concurrent counts = findings:%d warnings:%d, want 2/2", partial.NewFindingsCount, partial.WarningsCount)
	}
	if len(findingIDs(summary.Findings)) != 2 {
		t.Fatalf("partial concurrent findings lost: %+v", summary.Findings)
	}
	if !strings.Contains(strings.Join(summary.Warnings, "\n"), "partial warning one") {
		t.Fatalf("partial concurrent warnings lost: %v", summary.Warnings)
	}
}
