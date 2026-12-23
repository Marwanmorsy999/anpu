package scanner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	anpuhttp "github.com/Marwanmorsy999/anpu/internal/http"
	"github.com/Marwanmorsy999/anpu/pkg/models"
)

// Phase 6: checkpoints are versioned so resume can never silently mix
// incompatible stage results across label renames or format changes.
func TestCheckpointRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cp.json")
	completed := map[string]StageResult{
		"Headers": {Warnings: []string{"w"}},
	}
	saveCheckpoint(path, "https://example.com", "safe", completed)
	cp, err := loadCheckpoint(path)
	if err != nil {
		t.Fatalf("loadCheckpoint: %v", err)
	}
	if cp.Version != CheckpointVersion || cp.Target != "https://example.com" || cp.Profile != "safe" {
		t.Fatalf("roundtrip wrong: %+v", cp)
	}
	if len(cp.Stages) != 1 || len(cp.Stages["Headers"].Warnings) != 1 {
		t.Fatalf("stages lost: %+v", cp.Stages)
	}
}

func TestCheckpointLegacyRejected(t *testing.T) {
	// Pre-version files (no version field) must restart fresh with a
	// warning, never merge silently.
	path := filepath.Join(t.TempDir(), "legacy.json")
	legacy := `{"target":"https://example.com","profile":"safe","stages":{"Headers":{}}}`
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCheckpoint(path); err == nil {
		t.Fatal("legacy unversioned checkpoint must be rejected")
	}
}

func TestCheckpointWrongVersionRejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "future.json")
	future := `{"version":999,"target":"https://example.com","profile":"safe","stages":{}}`
	if err := os.WriteFile(path, []byte(future), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCheckpoint(path); err == nil {
		t.Fatal("future-version checkpoint must be rejected")
	}
}

func TestCheckpointMissingFile(t *testing.T) {
	if _, err := loadCheckpoint(filepath.Join(t.TempDir(), "nope.json")); err == nil {
		t.Fatal("missing file must error")
	}
}

// errWithWarningsScanner returns accumulated warnings alongside its
// error — the pipeline must surface both on the warning channel
// instead of dropping the stage's warnings with its (discarded)
// results.
type errWithWarningsScanner struct{}

func (errWithWarningsScanner) Name() string                     { return "errwarn" }
func (errWithWarningsScanner) Available(_ context.Context) bool { return true }
func (errWithWarningsScanner) Run(_ context.Context, _ *ScanContext) (StageResult, error) {
	return StageResult{Warnings: []string{"partial warning from stage"}},
		errors.New("stage boom")
}

func TestStageErrorKeepsStageWarnings(t *testing.T) {
	pipe := &Pipeline{Stages: []Stage{
		{Label: "ErrStage", Enabled: true, Scanner: errWithWarningsScanner{}, Phase: PhaseFoundation},
	}}
	summary, err := pipe.Run(context.Background(), budgetTarget(), budgetCfg(0),
		func(fs []models.Finding) []models.Finding { return fs },
		func(fs []models.Finding) []models.Finding { return fs },
		func(fs []models.Finding) float64 { return 0 },
		nil, nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	joined := strings.Join(summary.Warnings, "\n")
	if !strings.Contains(joined, "partial warning from stage") {
		t.Fatalf("stage warnings lost on error path: %v", summary.Warnings)
	}
	if !strings.Contains(joined, "ErrStage: stage boom") {
		t.Fatalf("stage error missing from warnings: %v", summary.Warnings)
	}
}

// shardScanner fails (with a partial finding) on shards touching a
// "bad" endpoint and succeeds elsewhere — the ghost-shard plumbing
// must keep the good shard's findings and surface the failure as a
// warning, not fail the whole stage and drop everything.
type shardScanner struct{}

func (shardScanner) Name() string                     { return "shard" }
func (shardScanner) Available(_ context.Context) bool { return true }
func (shardScanner) Run(_ context.Context, sc *ScanContext) (StageResult, error) {
	for _, ep := range sc.Endpoints {
		if strings.Contains(ep.URL, "bad") {
			return StageResult{Findings: []models.Finding{{ID: "bad-finding", Title: "bad shard partial"}}},
				errors.New("shard boom")
		}
	}
	return StageResult{Findings: []models.Finding{{ID: "good-finding", Title: "good shard"}}}, nil
}

func TestGhostShardedKeepsPartialResults(t *testing.T) {
	prev := anpuhttp.GhostWorkers
	anpuhttp.GhostWorkers = 2
	defer func() { anpuhttp.GhostWorkers = prev }()

	p := &Pipeline{}
	sc := &ScanContext{
		Target: budgetTarget(),
		Endpoints: []models.Endpoint{
			{URL: "https://example.com/good"},
			{URL: "https://example.com/bad"},
		},
	}
	stage := Stage{Label: "Active", Scanner: shardScanner{}}
	res, err := p.runGhostSharded(context.Background(), stage, sc)
	if err != nil {
		t.Fatalf("one bad shard must not fail the stage: %v", err)
	}
	ids := map[string]bool{}
	for _, f := range res.Findings {
		ids[f.ID] = true
	}
	if !ids["good-finding"] || !ids["bad-finding"] {
		t.Fatalf("all shards' findings must merge, got %v", res.Findings)
	}
	joined := strings.Join(res.Warnings, "\n")
	if !strings.Contains(joined, "shard failed") || !strings.Contains(joined, "shard boom") {
		t.Fatalf("shard failure must ride the warning surface: %v", res.Warnings)
	}
	// Partial success must not read as complete: the failed shard is
	// recorded so checkpoint/resume retries exactly that shard.
	if !res.Incomplete {
		t.Fatal("stage with a failed shard must be marked incomplete")
	}
	if len(res.PendingShards) != 1 || len(res.PendingShards[0]) != 1 ||
		!strings.Contains(res.PendingShards[0][0], "/bad") {
		t.Fatalf("pending shards = %v, want the failed shard's endpoint", res.PendingShards)
	}
}

// noopStub is a minimal stage scanner for pipeline contract tests.
type noopStub struct{}

func (noopStub) Name() string                     { return "noop" }
func (noopStub) Available(_ context.Context) bool { return true }
func (noopStub) Run(_ context.Context, _ *ScanContext) (StageResult, error) {
	return StageResult{}, nil
}

// endpointSeed emits the endpoints the Active stage will ghost-shard.
type endpointSeed struct{}

func (endpointSeed) Name() string                     { return "seed" }
func (endpointSeed) Available(_ context.Context) bool { return true }
func (endpointSeed) Run(_ context.Context, _ *ScanContext) (StageResult, error) {
	return StageResult{Endpoints: []models.Endpoint{
		{URL: "https://example.com/good"},
		{URL: "https://example.com/bad"},
	}}, nil
}

// recordingShardScanner records which endpoints each invocation saw.
// While failBad is true, a shard touching /bad fails with a partial
// finding; otherwise it succeeds.
type recordingShardScanner struct {
	failBad atomic.Bool
	mu      sync.Mutex
	seen    [][]string
}

func (s *recordingShardScanner) Name() string                     { return "rec" }
func (s *recordingShardScanner) Available(_ context.Context) bool { return true }
func (s *recordingShardScanner) Run(_ context.Context, sc *ScanContext) (StageResult, error) {
	urls := make([]string, 0, len(sc.Endpoints))
	bad := false
	for _, ep := range sc.Endpoints {
		urls = append(urls, ep.URL)
		if strings.Contains(ep.URL, "/bad") {
			bad = true
		}
	}
	s.mu.Lock()
	s.seen = append(s.seen, urls)
	s.mu.Unlock()
	if bad && s.failBad.Load() {
		return StageResult{Findings: []models.Finding{{ID: "bad-partial", Title: "partial before failure"}}},
			errors.New("shard boom")
	}
	if bad {
		return StageResult{Findings: []models.Finding{{ID: "bad-fixed", Title: "retried shard"}}}, nil
	}
	return StageResult{Findings: []models.Finding{{ID: "good-finding", Title: "good shard"}}}, nil
}

func (s *recordingShardScanner) saw() [][]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([][]string, len(s.seen))
	copy(out, s.seen)
	return out
}

func runGhostResumePipe(t *testing.T, resume, checkpoint string, rec *recordingShardScanner) *models.ScanSummary {
	t.Helper()
	p := &Pipeline{
		CheckpointFile: checkpoint,
		ResumeFile:     resume,
		Stages: []Stage{
			{Label: "Discovery", Enabled: true, Scanner: endpointSeed{}, Phase: PhaseDiscovery},
			{Label: "Active", Enabled: true, Scanner: rec, Phase: PhaseActive},
		},
	}
	summary, err := p.Run(context.Background(), budgetTarget(), budgetCfg(0),
		func(fs []models.Finding) []models.Finding { return fs },
		func(fs []models.Finding) []models.Finding { return fs },
		func(fs []models.Finding) float64 { return 0 },
		nil, nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return summary
}

func findingIDs(fs []models.Finding) map[string]bool {
	ids := map[string]bool{}
	for _, f := range fs {
		ids[f.ID] = true
	}
	return ids
}

// Partial success, checkpoint and resume: a failed ghost shard does
// not fail the stage or drop the successful shard's findings; the
// checkpoint marks the stage incomplete with the failed shard's
// endpoints, and --resume retries ONLY that shard while keeping the
// partial results already earned.
func TestGhostShardPartialSuccessCheckpointResumeRetriesFailedShard(t *testing.T) {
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

	sum1 := runGhostResumePipe(t, "", cp, rec)
	ids1 := findingIDs(sum1.Findings)
	if !ids1["good-finding"] || !ids1["bad-partial"] {
		t.Fatalf("run 1 must keep both shards' partial findings, got %v", ids1)
	}
	if !strings.Contains(strings.Join(sum1.Warnings, "\n"), "shard failed") {
		t.Fatalf("run 1 must warn about the failed shard: %v", sum1.Warnings)
	}
	loaded, err := loadCheckpoint(cp)
	if err != nil {
		t.Fatalf("loadCheckpoint: %v", err)
	}
	active := loaded.Stages["Active"]
	if !active.Incomplete {
		t.Fatalf("checkpointed Active must be marked incomplete, got %+v", active)
	}
	if len(active.PendingShards) != 1 || len(active.PendingShards[0]) != 1 ||
		!strings.Contains(active.PendingShards[0][0], "/bad") {
		t.Fatalf("checkpoint pending shards = %v, want only /bad", active.PendingShards)
	}
	if len(active.Findings) != 2 {
		t.Fatalf("checkpoint must keep partial findings, got %v", active.Findings)
	}

	// Resume with the failed shard now succeeding.
	rec.failBad.Store(false)
	callsBefore := len(rec.saw())
	sum2 := runGhostResumePipe(t, cp, cp, rec)
	ids2 := findingIDs(sum2.Findings)
	for _, want := range []string{"good-finding", "bad-partial", "bad-fixed"} {
		if !ids2[want] {
			t.Fatalf("resumed run missing %q, got %v", want, ids2)
		}
	}
	calls := rec.saw()[callsBefore:]
	if len(calls) != 1 || len(calls[0]) != 1 || !strings.Contains(calls[0][0], "/bad") {
		t.Fatalf("resume must retry only the failed shard, got calls %v", calls)
	}
	if len(sum2.Warnings) != 0 && strings.Contains(strings.Join(sum2.Warnings, "\n"), "shard failed") {
		t.Fatalf("successful retry must not leave a shard-failed warning: %v", sum2.Warnings)
	}
	loaded2, err := loadCheckpoint(cp)
	if err != nil {
		t.Fatalf("loadCheckpoint after resume: %v", err)
	}
	if loaded2.Stages["Active"].Incomplete || len(loaded2.Stages["Active"].PendingShards) != 0 {
		t.Fatalf("completed stage must checkpoint as complete, got %+v", loaded2.Stages["Active"])
	}
}

// Multiple failed shards all stay pending (deterministic order), and
// retry resolves groups whose URLs are no longer in the scan context
// via the minimal-endpoint fallback.
func TestGhostShardMultipleFailuresAndMinimalRetryEndpoints(t *testing.T) {
	prevGhost, prevWorkers := anpuhttp.GhostEnabled, anpuhttp.GhostWorkers
	anpuhttp.GhostEnabled = true
	anpuhttp.GhostWorkers = 2
	defer func() {
		anpuhttp.GhostEnabled = prevGhost
		anpuhttp.GhostWorkers = prevWorkers
	}()

	allFail := &allFailShardScanner{}
	sc := &ScanContext{
		Target: budgetTarget(),
		Endpoints: []models.Endpoint{
			{URL: "https://example.com/a"},
			{URL: "https://example.com/b"},
			{URL: "https://example.com/c"},
			{URL: "https://example.com/d"},
		},
	}
	p := &Pipeline{}
	stage := Stage{Label: "Active", Scanner: allFail}
	res, err := p.runGhostSharded(context.Background(), stage, sc)
	if err != nil {
		t.Fatalf("runGhostSharded: %v", err)
	}
	if !res.Incomplete || len(res.PendingShards) != 2 {
		t.Fatalf("want 2 pending shards, got %+v", res.PendingShards)
	}
	// Retry with a context that no longer carries the endpoints: the
	// pending URLs map to minimal endpoints and still run.
	retried := p.retryIncompleteShards(context.Background(), stage, &ScanContext{Target: budgetTarget()}, StageResult{
		Incomplete:    true,
		PendingShards: [][]string{{"https://example.com/gone"}},
		Warnings:      []string{"Active shard failed: old"},
	})
	if !retried.Incomplete || len(retried.PendingShards) != 1 {
		t.Fatalf("retry of still-failing minimal endpoint must stay pending: %+v", retried)
	}
	if len(retried.Warnings) == 0 || strings.Contains(strings.Join(retried.Warnings, "\n"), "Active shard failed: old") {
		t.Fatalf("stale shard warning must be replaced by the fresh failure: %v", retried.Warnings)
	}
}

type allFailShardScanner struct{}

func (allFailShardScanner) Name() string                     { return "allfail" }
func (allFailShardScanner) Available(_ context.Context) bool { return true }
func (allFailShardScanner) Run(_ context.Context, sc *ScanContext) (StageResult, error) {
	if len(sc.Endpoints) == 0 {
		return StageResult{}, nil
	}
	return StageResult{}, errors.New("all shards boom")
}

// A shard that keeps failing stays pending across resumes: the stage
// is still incomplete in the checkpoint, never falsely complete.
func TestGhostShardResumeKeepsIncompleteWhenRetryFails(t *testing.T) {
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
	runGhostResumePipe(t, "", cp, rec)
	runGhostResumePipe(t, cp, cp, rec)

	loaded, err := loadCheckpoint(cp)
	if err != nil {
		t.Fatalf("loadCheckpoint: %v", err)
	}
	active := loaded.Stages["Active"]
	if !active.Incomplete || len(active.PendingShards) != 1 {
		t.Fatalf("repeatedly failing shard must stay pending: %+v", active)
	}
}

// errPartialScanner returns a finding and a warning alongside an error:
// the pipeline keeps the partial finding, surfaces the warnings, does
// not checkpoint the stage as complete, and --resume re-runs it.
type errPartialScanner struct {
	calls atomic.Int32
}

func (s *errPartialScanner) Name() string                     { return "errpartial" }
func (s *errPartialScanner) Available(_ context.Context) bool { return true }
func (s *errPartialScanner) Run(_ context.Context, _ *ScanContext) (StageResult, error) {
	n := s.calls.Add(1)
	return StageResult{
		Findings: []models.Finding{{ID: "partial-finding", Title: "partial"}},
		Warnings: []string{"partial warning"},
	}, errors.New("stage boom " + string(rune('0'+n)))
}

func TestStageErrorPreservesPartialResultsAndResumes(t *testing.T) {
	cp := filepath.Join(t.TempDir(), "cp.json")
	sc := &errPartialScanner{}
	newPipe := func(resume string) *Pipeline {
		return &Pipeline{
			CheckpointFile: cp,
			ResumeFile:     resume,
			Stages: []Stage{
				{Label: "Seed", Enabled: true, Scanner: noopStub{}, Phase: PhaseFoundation},
				{Label: "Partial", Enabled: true, Scanner: sc, Phase: PhaseFoundation},
			},
		}
	}
	run := func(p *Pipeline) (*models.ScanSummary, []StageProgress) {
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

	summary, prog := run(newPipe(""))
	if !findingIDs(summary.Findings)["partial-finding"] {
		t.Fatalf("partial finding from failed stage was dropped: %v", summary.Findings)
	}
	joined := strings.Join(summary.Warnings, "\n")
	for _, want := range []string{"partial warning", "Partial: stage boom", "partial results kept"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("warnings missing %q: %v", want, summary.Warnings)
		}
	}
	errEvent := false
	for _, ev := range prog {
		if ev.StageName == "Partial" && ev.Err != nil {
			errEvent = true
		}
	}
	if !errEvent {
		t.Fatalf("progress event must carry the stage error: %+v", prog)
	}
	loaded, err := loadCheckpoint(cp)
	if err != nil {
		t.Fatalf("loadCheckpoint: %v", err)
	}
	if _, ok := loaded.Stages["Partial"]; ok {
		t.Fatalf("failed stage must not be checkpointed as complete: %+v", loaded.Stages)
	}

	// Resume must re-run the failed stage (not skip it as completed).
	run(newPipe(cp))
	if got := sc.calls.Load(); got != 2 {
		t.Fatalf("resume must re-run the failed stage, calls = %d", got)
	}
}

// Concurrent group error path follows the same contract: partial
// findings kept, warnings surfaced, stage not marked complete.
type concurrentPartialScanner struct{ fail bool }

func (s concurrentPartialScanner) Name() string                     { return "cpartial" }
func (s concurrentPartialScanner) Available(_ context.Context) bool { return true }
func (s concurrentPartialScanner) Run(_ context.Context, _ *ScanContext) (StageResult, error) {
	res := StageResult{Findings: []models.Finding{{ID: "concurrent-partial", Title: "partial"}}}
	if s.fail {
		return res, errors.New("concurrent boom")
	}
	return StageResult{}, nil
}

func TestConcurrentStageErrorPreservesPartialResults(t *testing.T) {
	p := &Pipeline{MaxParallel: 2, Stages: []Stage{
		{Label: "C1", Enabled: true, Concurrent: true, Scanner: concurrentPartialScanner{fail: true}, Phase: PhaseFoundation},
		{Label: "C2", Enabled: true, Concurrent: true, Scanner: concurrentPartialScanner{}, Phase: PhaseFoundation},
	}}
	summary, err := p.Run(context.Background(), budgetTarget(), budgetCfg(0),
		func(fs []models.Finding) []models.Finding { return fs },
		func(fs []models.Finding) []models.Finding { return fs },
		func(fs []models.Finding) float64 { return 0 },
		nil, nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !findingIDs(summary.Findings)["concurrent-partial"] {
		t.Fatalf("partial finding from failed concurrent stage was dropped: %v", summary.Findings)
	}
	joined := strings.Join(summary.Warnings, "\n")
	if !strings.Contains(joined, "C1: concurrent boom") || !strings.Contains(joined, "partial results kept") {
		t.Fatalf("concurrent error warnings missing: %v", summary.Warnings)
	}
}

// Sanity: a clean pipeline still checkpoints every completed stage.
func TestCleanStageStillCheckpointsComplete(t *testing.T) {
	cp := filepath.Join(t.TempDir(), "cp.json")
	p := &Pipeline{CheckpointFile: cp, Stages: []Stage{
		{Label: "Noop", Enabled: true, Scanner: noopStub{}, Phase: PhaseFoundation},
	}}
	if _, err := p.Run(context.Background(), budgetTarget(), budgetCfg(0),
		func(fs []models.Finding) []models.Finding { return fs },
		func(fs []models.Finding) []models.Finding { return fs },
		func(fs []models.Finding) float64 { return 0 },
		nil, nil); err != nil {
		t.Fatalf("Run: %v", err)
	}
	loaded, err := loadCheckpoint(cp)
	if err != nil {
		t.Fatalf("loadCheckpoint: %v", err)
	}
	if _, ok := loaded.Stages["Noop"]; !ok {
		t.Fatalf("clean stage must be checkpointed: %+v", loaded.Stages)
	}
}
