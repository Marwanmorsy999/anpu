package scanner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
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
}
