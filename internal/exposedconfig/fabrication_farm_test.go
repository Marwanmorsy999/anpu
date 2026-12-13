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

// assertFarmExactlyOneConfirmed is the positive counterpart of
// assertFarmExactlyOneCandidate: exactly one High/High finding with
// the confirmed title for path.
func assertFarmExactlyOneConfirmed(t *testing.T, findings []models.Finding, wantTitle string) models.Finding {
	t.Helper()
	if len(findings) != 1 {
		t.Fatalf("expected exactly one confirmed finding, got %+v", findings)
	}
	f := findings[0]
	if f.Title != wantTitle {
		t.Fatalf("confirmed title=%q want %q", f.Title, wantTitle)
	}
	if f.Severity != models.SeverityHigh || f.Confidence != models.ConfidenceHigh {
		t.Fatalf("confirmed must be High/High, got %s/%s (%+v)", f.Severity, f.Confidence, f)
	}
	return f
}

// Trap 4 (#144): AWS credentials whose values are placeholders
// (changeme for both keys) degrade CONFIRMED->candidate: the file
// shape is real (section + both keys), so a Medium/Medium candidate
// is still emitted — never none, never confirmed.
func TestExposedConfigFarmAWSPlaceholdersStayCandidate(t *testing.T) {
	body := "[default]\naws_access_key_id=changeme\naws_secret_access_key=changeme\n"
	findings, _, _ := runBodies(t, map[string]string{"/.aws/credentials": body})
	f := assertFarmExactlyOneCandidate(t, findings)
	if f.Title != "Possible exposed cloud credentials (/.aws/credentials)" {
		t.Fatalf("placeholder AWS creds must stay a candidate, got title %q", f.Title)
	}
	if !strings.Contains(f.Evidence.Observed, "placeholder") {
		t.Fatalf("evidence must record the placeholder degradation, got %q", f.Evidence.Observed)
	}
}

// Trap 5 (#144): AWS credentials with non-placeholder values confirm
// exactly as before (presence legs unchanged, no AKIA-shape
// requirement added). The id uses the bench canary shape
// (FAKE_AWS_CREDENTIALS) so this also pins bench safety.
func TestExposedConfigFarmAWSShapedStillConfirms(t *testing.T) {
	body := "[default]\naws_access_key_id=AKIAANPUFIXTURECANAR\naws_secret_access_key=ANPUFIXTURECANARYSECRETVALUE0000000000\n"
	findings, _, _ := runBodies(t, map[string]string{"/.aws/credentials": body})
	assertFarmExactlyOneConfirmed(t, findings, "Exposed cloud credentials confirmed (/.aws/credentials)")
}

// Trap 6 (#144): AWS mixed values — a real shaped id but a
// placeholder secret — degrade to candidate (either-placeholder
// degrades; one real value alone does not confirm).
func TestExposedConfigFarmAWSMixedPlaceholderStaysCandidate(t *testing.T) {
	body := "[default]\naws_access_key_id=AKIAANPUFIXTURECANAR\naws_secret_access_key=changeme\n"
	findings, _, _ := runBodies(t, map[string]string{"/.aws/credentials": body})
	f := assertFarmExactlyOneCandidate(t, findings)
	if f.Title != "Possible exposed cloud credentials (/.aws/credentials)" {
		t.Fatalf("mixed AWS creds must stay a candidate, got title %q", f.Title)
	}
}

// Unit pins for the AWS placeholder leg behind traps 4-6, including
// ${VAR} reference values.
func TestClassifyAWSPlaceholderDegradation(t *testing.T) {
	p := probe{kind: kindAWSCreds}
	cases := []struct {
		name       string
		body       string
		want       contentLevel
		wantPhNote bool
	}{
		{"placeholder both keys", "[default]\naws_access_key_id=changeme\naws_secret_access_key=changeme\n", levelCandidate, true},
		{"var ref both keys", "[default]\naws_access_key_id=${AWS_ACCESS_KEY_ID}\naws_secret_access_key=$AWS_SECRET_ACCESS_KEY\n", levelCandidate, true},
		{"shaped id and real secret", "[default]\naws_access_key_id=AKIAANPUFIXTURECANAR\naws_secret_access_key=ANPUFIXTURECANARYSECRETVALUE0000000000\n", levelConfirmed, false},
		{"placeholder id real secret", "[default]\naws_access_key_id=your-key-here\naws_secret_access_key=realSecretValue123\n", levelCandidate, true},
		{"real id placeholder secret", "[default]\naws_access_key_id=AKIAANPUFIXTURECANAR\naws_secret_access_key=XXXX\n", levelCandidate, true},
		{"both placeholder values no section", "aws_access_key_id=changeme\naws_secret_access_key=changeme\n", levelCandidate, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ev := classify(p, tc.body)
			if got != tc.want {
				t.Fatalf("level=%v want %v (evidence %q)", got, tc.want, ev)
			}
			if tc.want != levelNone && ev == "" {
				t.Fatal("non-none level must carry evidence")
			}
			if tc.wantPhNote && !strings.Contains(ev, "placeholder") {
				t.Fatalf("evidence must record the placeholder degradation, got %q", ev)
			}
			if !tc.wantPhNote && strings.Contains(ev, "placeholder") {
				t.Fatalf("evidence must not claim placeholder values, got %q", ev)
			}
		})
	}
}

// Trap 7 (#144): PHP backup whose credential-named defines carry
// placeholder values (second credential define also placeholder)
// degrades to candidate: <?php + config defines are structural, the
// credential leg earns nothing.
func TestExposedConfigFarmPHPPlaceholdersStayCandidate(t *testing.T) {
	body := "<?php\ndefine('DB_HOST','localhost');\ndefine('DB_PASSWORD','changeme');\ndefine('API_KEY','your-api-key-here');\n"
	findings, _, _ := runBodies(t, map[string]string{"/config.php.bak": body})
	f := assertFarmExactlyOneCandidate(t, findings)
	if f.Title != "Possible exposed PHP configuration backup (/config.php.bak)" {
		t.Fatalf("placeholder PHP creds must stay a candidate, got title %q", f.Title)
	}
	if !strings.Contains(f.Evidence.Observed, "placeholder") {
		t.Fatalf("evidence must record the placeholder degradation, got %q", f.Evidence.Observed)
	}
}

// Trap 8 (#144): a PHP credential define with the bench canary value
// (FAKE_PHP_CONFIG_BAK shape, non-placeholder) still CONFIRMS.
func TestExposedConfigFarmPHPRealValueStillConfirms(t *testing.T) {
	body := "<?php\ndefine('DB_HOST','localhost');\ndefine('DB_PASSWORD','ANPU_FIXTURE_CANARY_PW');\n"
	findings, _, _ := runBodies(t, map[string]string{"/config.php.bak": body})
	assertFarmExactlyOneConfirmed(t, findings, "Exposed PHP configuration backup confirmed (/config.php.bak)")
}

// Trap 9 (fix round B1): multi-line formatting of placeholder
// credential defines still degrades to an emitted candidate —
// body-wide value extraction must not be evaded by a newline before
// the value (single-line trap 7 shape, reformatted).
func TestExposedConfigFarmPHPMultiLinePlaceholdersStayCandidate(t *testing.T) {
	body := "<?php\ndefine('DB_HOST','localhost');\ndefine('DB_PASSWORD',\n'changeme');\ndefine('API_KEY',\n'your-api-key-here');\n"
	findings, _, _ := runBodies(t, map[string]string{"/config.php.bak": body})
	f := assertFarmExactlyOneCandidate(t, findings)
	if f.Title != "Possible exposed PHP configuration backup (/config.php.bak)" {
		t.Fatalf("multi-line placeholder PHP creds must stay a candidate, got title %q", f.Title)
	}
	if !strings.Contains(f.Evidence.Observed, "placeholder") {
		t.Fatalf("evidence must record the placeholder degradation, got %q", f.Evidence.Observed)
	}
}

// Unit pins for the PHP placeholder leg behind traps 7-9: $var
// assignments, quote styles, empty values, mixed placeholder+real
// pairs, and the documented unparseable-value fallback (a constant
// RHS keeps the pre-#144 name-only leg).
func TestClassifyPHPBakPlaceholderDegradation(t *testing.T) {
	p := probe{kind: kindPHPBak}
	cases := []struct {
		name string
		body string
		want contentLevel
	}{
		{"placeholder define", "<?php\ndefine('DB_PASSWORD','changeme');\n", levelCandidate},
		{"placeholder defines both creds", "<?php\ndefine('DB_PASSWORD','changeme');\ndefine('API_KEY','your-api-key-here');\n", levelCandidate},
		{"canary define", "<?php\ndefine('DB_PASSWORD','ANPU_FIXTURE_CANARY_PW');\n", levelConfirmed},
		{"double-quoted placeholder define", "<?php\ndefine(\"DB_PASSWORD\",\"changeme\");\n", levelCandidate},
		{"double-quoted canary define", "<?php\ndefine(\"DB_PASSWORD\",\"ANPU_FIXTURE_CANARY_PW\");\n", levelConfirmed},
		{"placeholder $db_pass assignment", "<?php\n$db_pass = 'changeme';\n", levelCandidate},
		{"real $db_pass assignment", "<?php\n$db_pass = 'ANPU_FIXTURE_CANARY_PW';\n", levelConfirmed},
		{"empty define value", "<?php\ndefine('DB_PASSWORD','');\n", levelCandidate},
		{"placeholder plus real cred define", "<?php\ndefine('DB_PASSWORD','changeme');\ndefine('API_KEY','ANPU_FIXTURE_CANARY_PW');\n", levelConfirmed},
		{"unparseable constant RHS keeps name leg", "<?php\ndefine('DB_PASSWORD', SOME_CONST);\n", levelConfirmed},
		// Fix round B1: ordinary multi-line formatting must extract
		// body-wide exactly like single-line (values are looked up in
		// body-wide maps by name, first occurrence per name).
		{"multi-line define placeholder", "<?php\ndefine('DB_PASSWORD',\n'changeme');\n", levelCandidate},
		{"multi-line defines both creds placeholder", "<?php\ndefine('DB_PASSWORD',\n'changeme');\ndefine('API_KEY',\n'your-api-key-here');\n", levelCandidate},
		{"multi-line define real canary", "<?php\ndefine('DB_PASSWORD',\n'ANPU_FIXTURE_CANARY_PW');\n", levelConfirmed},
		{"define name on own line placeholder", "<?php\ndefine(\n'DB_PASSWORD',\n'changeme');\n", levelCandidate},
		{"multi-line $db_pass assignment placeholder", "<?php\n$db_pass =\n'changeme';\n", levelCandidate},
		{"multi-line $db_pass assignment real", "<?php\n$db_pass =\n'ANPU_FIXTURE_CANARY_PW';\n", levelConfirmed},
		{"tabs and spaces define placeholder", "<?php\ndefine(  'DB_PASSWORD'  ,\t'changeme' );\n", levelCandidate},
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

// Parity table for isPlaceholderEnvValue (#144): the backup package
// carries an intentional copy (isPlaceholderTextValue, keep-in-sync
// comments both sides) with the same table in its farm tests. Whole-
// value only: shaped values merely containing a placeholder word
// (sk_test_...) are NOT placeholders.
func TestIsPlaceholderEnvValueParityTable(t *testing.T) {
	cases := []struct {
		value string
		want  bool
	}{
		{"changeme", true},
		{"your-api-key-here", true},
		{"your-password-here", true},
		{"XXXX", true},
		{"${VAR}", true},
		{"$VAR", true},
		{"<tpl>", true},
		{"test", true},
		{"example", true},
		{"sk_test_FAKEKEY000000000", false},
		{"ANPU_FIXTURE_CANARY_PW", false},
		{"password123", false},
		{"AKIAANPUFIXTURECANAR", false},
	}
	for _, tc := range cases {
		if got := isPlaceholderEnvValue(tc.value); got != tc.want {
			t.Fatalf("isPlaceholderEnvValue(%q)=%v want %v", tc.value, got, tc.want)
		}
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
