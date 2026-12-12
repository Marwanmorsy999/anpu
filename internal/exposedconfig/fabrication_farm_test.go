package exposedconfig

import (
	"strings"
	"testing"

	"github.com/Marwanmorsy999/anpu/pkg/models"
)

// assertFarmNoConfirmed is the shared fabrication-farm invariant:
// no finding at the CONFIRMED tier (High severity AND High
// confidence) and no title claiming "confirmed".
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

func assertFarmNoFindings(t *testing.T, findings []models.Finding) {
	t.Helper()
	assertFarmNoConfirmed(t, findings)
	if len(findings) != 0 {
		t.Fatalf("expected no findings, got %+v", findings)
	}
}

func assertFarmExactlyOneCandidate(t *testing.T, findings []models.Finding) models.Finding {
	t.Helper()
	assertFarmNoConfirmed(t, findings)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one candidate finding, got %+v", findings)
	}
	f := findings[0]
	if f.Severity != models.SeverityMedium || f.Confidence != models.ConfidenceMedium {
		t.Fatalf("candidate must be Medium/Medium, got %s/%s (%+v)", f.Severity, f.Confidence, f)
	}
	return f
}

// Trap 1: an HTML documentation page served at /.env mentions
// DATABASE_URL and API_KEY in prose but carries no KEY=VALUE secret
// lines (no line starts a KEY= assignment). envLineRe therefore
// matches nothing. Expected tier: no finding.
func TestExposedConfigFarmEnvHTMLProseNoFinding(t *testing.T) {
	body := "<html><head><title>Configuration guide</title></head><body>" +
		"<h1>Setting up your environment</h1>" +
		"<p>Your app reads DATABASE_URL and API_KEY from its environment. " +
		"Ask your platform team which values to use in each deployment. " +
		"Never commit credential values to version control.</p>" +
		"</body></html>"
	findings, _, _ := runBodies(t, map[string]string{"/.env": body})
	assertFarmNoFindings(t, findings)
}

// Trap 2: KEY= lines whose values are all obvious placeholders or
// variable references (changeme, example, test,
// your-api-key-here, XXXX, ${VAR} refs). Placeholder values earn
// neither credential leg (no shaped value, and sensitive key names
// paired with placeholder values do not count), so even with
// sensitive-looking key names present the body cannot confirm.
// Expected tier: exactly one Medium/Medium candidate — the file
// shape is real, the credentials are not. (Before the placeholder
// guard this body confirmed at High/High: the farm-finding fix.)
func TestExposedConfigFarmEnvPlaceholdersStayCandidate(t *testing.T) {
	body := "APP_NAME=example\n" +
		"APP_ENV=test\n" +
		"API_KEY=your-api-key-here\n" +
		"MY_SECRET=changeme\n" +
		"SOME_TOKEN=XXXX\n" +
		"DATABASE_URL=${DATABASE_URL}\n" +
		"SESSION_KEY=${VAR}\n"
	findings, _, _ := runBodies(t, map[string]string{"/.env": body})
	f := assertFarmExactlyOneCandidate(t, findings)
	if f.Title != "Exposed environment file (/.env)" {
		t.Fatalf("placeholder env must stay a pre-sharpening candidate, got title %q", f.Title)
	}
}

// Unit-level pins for the placeholder guard behind trap 2:
// placeholders earn no credential leg, but pairs still count, so a
// real sensitive pair beside a placeholder filler still confirms.
func TestClassifyEnvPlaceholdersEarnNoCredentialLeg(t *testing.T) {
	p := probe{kind: kindEnv}
	cases := []struct {
		name string
		body string
		want contentLevel
	}{
		{"placeholder sensitive names only", "API_KEY=your-api-key-here\nMY_SECRET=changeme\n", levelCandidate},
		{"var ref values only", "API_KEY=${VAR}\nTOKEN=$OTHER_VAR\n", levelCandidate},
		{"xxxx run only", "API_KEY=XXXX\nTOKEN=XXXX\n", levelCandidate},
		{"real sensitive pair plus placeholder filler", "APP_NAME=example\nMY_SECRET_TOKEN=plainvalue123\n", levelConfirmed},
		{"shaped value containing test word still confirms", "APP_NAME=x\nSTRIPE_KEY=sk_test_FAKEKEY000000000\n", levelConfirmed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ev := classify(p, tc.body)
			if got != tc.want {
				t.Fatalf("level=%v want %v (evidence %q)", got, tc.want, ev)
			}
		})
	}
}

// Trap 3: a benign real env file (APP_NAME, NODE_ENV, PORT only):
// >=2 distinct pairs but no credential-shaped value and no
// credential-like key name. Expected tier: exactly one
// Medium/Medium candidate (pairs present, credential pattern
// absent) — never confirmed. This also pins the candidate tier
// above the unit-level classify expectations in content_test.go.
func TestExposedConfigFarmBenignEnvStaysCandidate(t *testing.T) {
	body := "APP_NAME=picnic-planner\nNODE_ENV=production\nPORT=8080\n"
	findings, _, _ := runBodies(t, map[string]string{"/.env": body})
	f := assertFarmExactlyOneCandidate(t, findings)
	if f.Title != "Exposed environment file (/.env)" {
		t.Fatalf("benign env must stay a candidate, got title %q", f.Title)
	}
	if !strings.Contains(f.Evidence.Observed, "credential pattern absent") {
		t.Fatalf("evidence must record the absent credential pattern, got %q", f.Evidence.Observed)
	}
}
