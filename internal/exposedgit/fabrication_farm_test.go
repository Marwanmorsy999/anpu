package exposedgit

import (
	"strings"
	"testing"

	"github.com/Marwanmorsy999/anpu/pkg/models"
)

// assertFarmNoConfirmed is the shared fabrication-farm invariant:
// no finding at the CONFIRMED tier (High/High) and no title
// claiming "confirmed" (the exposedgit confirmed title carries no
// such word, so the tier check is the load-bearing leg here).
func assertFarmNoConfirmed(t *testing.T, findings []models.Finding) {
	t.Helper()
	for _, f := range findings {
		if f.Severity == models.SeverityHigh && f.Confidence == models.ConfidenceHigh {
			t.Errorf("fabricated CONFIRMED-tier finding (High/High): %+v", f)
		}
		if strings.Contains(strings.ToLower(f.Title), "confirmed") {
			t.Errorf("fabricated confirmed-title finding: %+v", f)
		}
	}
}

// Trap: a /.git/config lookalike whose text mentions [core],
// [remote "origin"] and a url= assignment inline in prose — none of
// them line-anchored the way a real git config requires (gitCoreRe
// needs a whole [core] line, gitRemoteRe a line starting
// [remote "..."], gitURLRe a line starting url=). HEAD is a genuine
// ref line, so the single-marker candidate fires, but the config
// corroboration must not. Expected tier: exactly one Medium/Medium
// candidate. (The plainer [core]-only config case already exists as
// TestGitCandidateTiers/"head plus core only"; this variant extends
// it to prose-embedded lookalike patterns.)
func TestGitFarmCoreOnlyProseConfigStaysCandidate(t *testing.T) {
	config := "Example configuration text: a git config has a [core] section, " +
		"a [remote \"origin\"] section, and usually a url = https://example.invalid/x.git line.\n"
	findings, _, _ := runGitBodies(t, map[string]string{
		"/.git/HEAD":   "ref: refs/heads/main\n",
		"/.git/config": config,
	})
	assertFarmNoConfirmed(t, findings)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one candidate finding, got %+v", findings)
	}
	f := findings[0]
	if f.Title != "Possible exposed .git metadata (single marker)" ||
		f.Severity != models.SeverityMedium || f.Confidence != models.ConfidenceMedium {
		t.Fatalf("prose-lookalike config must stay a Medium/Medium candidate, got %+v", f)
	}
}
