package backup

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Marwanmorsy999/anpu/pkg/models"
)

// assertFarmNoConfirmed is the shared fabrication-farm invariant:
// no finding at the CONFIRMED tier (High/High) and no title claiming
// "confirmed".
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

func assertFarmExactlyOneCandidateAt(t *testing.T, findings []models.Finding, urlSuffix string) models.Finding {
	t.Helper()
	assertFarmNoConfirmed(t, findings)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one candidate finding, got %+v", findings)
	}
	f := findings[0]
	if !strings.HasSuffix(f.URL, urlSuffix) {
		t.Fatalf("candidate must be for %q, got %+v", urlSuffix, f)
	}
	if f.Severity != models.SeverityMedium || f.Confidence != models.ConfidenceMedium {
		t.Fatalf("candidate must be Medium/Medium, got %s/%s (%+v)", f.Severity, f.Confidence, f)
	}
	return f
}

// runFarmBackup serves body at exactly the given paths (200), a
// distinct homepage at /, and 404 elsewhere, then runs the scanner.
// Expected-tier assertions are made by the callers.
func runFarmBackup(t *testing.T, bodies map[string][]byte) []models.Finding {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if body, ok := bodies[r.URL.Path]; ok {
			_, _ = w.Write(body)
			return
		}
		if r.URL.Path == "/" {
			_, _ = w.Write([]byte("<html><head><title>Home</title></head><body>welcome to the picnic committee homepage</body></html>"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("not found"))
	}))
	defer srv.Close()
	res, err := New(backupClient()).Run(context.Background(), backupContext(srv.URL))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	assertFarmNoConfirmed(t, res.Findings)
	return res.Findings
}

// Trap 6 (#144): suffix php body whose only tokens beyond <?php come
// from placeholder-valued credential defines. The define/credential
// tokens earn nothing, leaving only the php-open structural token:
// exactly one Medium/Medium candidate at /index.php.bak, never
// confirmed (degrade, never silence).
func TestBackupFarmSuffixPHPPlaceholdersStayCandidate(t *testing.T) {
	body := []byte("<?php\ndefine('DB_PASSWORD','your-password-here');\ndefine('API_KEY','changeme');\n")
	findings := runFarmBackup(t, map[string][]byte{"/index.php.bak": body})
	assertFarmExactlyOneCandidateAt(t, findings, "/index.php.bak")
	got := classifyBody(famSuffix, body)
	if got.level != levelCandidate {
		t.Fatalf("php placeholder-only suffix: level=%v want candidate (evidence: %s)", got.level, got.evidence)
	}
}

// Trap 7 (#144): suffix env body whose >=2 tokens come ONLY from
// placeholder-valued credential pairs. Both env and credential-name
// tokens are blanked, so no family remains; the placeholder pairs
// themselves keep the tier at exactly one Medium/Medium candidate
// at /.env.bak (documented exact tier: candidate, not none — the
// file shape is real, the credentials are not).
func TestBackupFarmSuffixEnvPlaceholdersStayCandidate(t *testing.T) {
	body := []byte("DB_PASSWORD=changeme\nAPI_KEY=your-api-key-here\n")
	findings := runFarmBackup(t, map[string][]byte{"/.env.bak": body})
	assertFarmExactlyOneCandidateAt(t, findings, "/.env.bak")
	got := classifyBody(famSuffix, body)
	if got.level != levelCandidate {
		t.Fatalf("env placeholder-only suffix: level=%v want candidate (evidence: %s)", got.level, got.evidence)
	}
	if !strings.Contains(got.evidence, "placeholder") {
		t.Fatalf("evidence must record the placeholder exclusion, got: %s", got.evidence)
	}
}

// Unit pins for the suffix placeholder-token exclusion behind traps
// 6-7, plus the mixed-body equivalence pin: placeholder pairs earn
// nothing, but >=2 real tokens elsewhere still CONFIRM.
func TestClassifySuffixPlaceholderExclusion(t *testing.T) {
	cases := []struct {
		name string
		body string
		want contentLevel
	}{
		{"php placeholder defines only", "<?php\ndefine('DB_PASSWORD','your-password-here');\ndefine('API_KEY','changeme');\n", levelCandidate},
		{"env placeholder pairs only", "DB_PASSWORD=changeme\nAPI_KEY=your-api-key-here\n", levelCandidate},
		{"placeholder var assignment only", "<?php\n$db_password = 'changeme';\n", levelCandidate},
		{"mixed placeholder plus real php tokens", "<?php\ndefine('DB_PASSWORD','your-password-here');\ndefine('DB_HOST','localhost');\n$api_key = 'ANPU_FIXTURE_CANARY_VALUE';\n", levelConfirmed},
		{"mixed placeholder plus real env tokens", "DB_PASSWORD=changeme\nAPP_NAME=bench\nANPU_FIXTURE_CANARY_API_KEY=ANPU_FIXTURE_CANARY_VALUE\n", levelConfirmed},
		{"non-placeholder php still confirms", "<?php\ndefine('DB_PASSWORD','ANPU_FIXTURE_CANARY_PW');\n", levelConfirmed},
		{"prose without pairs stays none", strings.Repeat("ordinary prose without any modelled pattern. ", 8), levelNone},
		// Fix round B2: benign $var placeholders manufacture nothing.
		// $foo/$template are not config-like (no php-config token,
		// no span blanking) and match no family pre-blank, so the
		// suffix level stays none — never a manufactured candidate.
		{"benign $foo placeholder", "$foo = 'example';\n", levelNone},
		{"benign $template placeholder", "$template = 'placeholder';\n", levelNone},
		{"benign $foo under php open", "<?php\n$foo = 'example';\n", levelCandidate},
		// Genuine conversions still preserve candidate via the
		// pre-blank guard: pre-blank >= candidate, post-blank below.
		{"config-like $config placeholder alone", "$config = 'test';\n", levelCandidate},
		{"benign env placeholders stay candidate", "APP_NAME=example\nAPP_ENV=test\n", levelCandidate},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyBody(famSuffix, []byte(tc.body))
			if got.level != tc.want {
				t.Fatalf("%s: level=%v want %v (evidence: %s)", tc.name, got.level, tc.want, got.evidence)
			}
			for _, leaked := range []string{"changeme", "your-password-here", "your-api-key-here", "ANPU_FIXTURE_CANARY_VALUE", "ANPU_FIXTURE_CANARY_PW"} {
				if strings.Contains(got.evidence, leaked) {
					t.Fatalf("%s: evidence leaks value %q: %s", tc.name, leaked, got.evidence)
				}
			}
		})
	}
}

// Trap 8 (#144): gzip of a placeholder-only php body stays a
// Medium/Medium candidate at /backup.gz (gzip proof yields at least
// a candidate; placeholder tokens cannot confirm), while the
// FAKE_GZ_TEXT-shaped bench body (non-placeholder canary values)
// still CONFIRMS at the classify level.
func TestBackupFarmGzPlaceholderOnlyStaysCandidate(t *testing.T) {
	body := makeGz(t, "<?php\ndefine('DB_PASSWORD','your-password-here');\ndefine('API_KEY','changeme');\n")
	findings := runFarmBackup(t, map[string][]byte{"/backup.gz": body})
	assertFarmExactlyOneCandidateAt(t, findings, "/backup.gz")
	got := classifyBody(famGz, body)
	if got.level != levelCandidate {
		t.Fatalf("gz placeholder-only: level=%v want candidate (evidence: %s)", got.level, got.evidence)
	}
	// Bench-shaped pin: FAKE_GZ_TEXT from tests/bench/server.py
	// (DB_PASSWORD canary is a non-placeholder whole value).
	fakeGzText := "<?php\n// FAKE fixture single-file gzip backup. Not real credentials.\n" +
		"define('DB_PASSWORD', 'ANPU_FIXTURE_CANARY_PW');\n" +
		"ANPU_FIXTURE_CANARY_API_KEY=ANPU_FIXTURE_CANARY_VALUE\n"
	got = classifyBody(famGz, makeGz(t, fakeGzText))
	if got.level != levelConfirmed {
		t.Fatalf("gz FAKE_GZ_TEXT-shaped: level=%v want confirmed (evidence: %s)", got.level, got.evidence)
	}
}

// Parity table for isPlaceholderTextValue (#144): mirrors
// TestIsPlaceholderEnvValueParityTable in internal/exposedconfig
// (keep the two predicates in sync). Whole-value only: shaped
// values merely containing a placeholder word (sk_test_...) are
// NOT placeholders.
func TestIsPlaceholderTextValueParityTable(t *testing.T) {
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
		if got := isPlaceholderTextValue(tc.value); got != tc.want {
			t.Fatalf("isPlaceholderTextValue(%q)=%v want %v", tc.value, got, tc.want)
		}
	}
}

// Trap 9 (fix round B2): benign $var placeholder assignments at
// suffix paths manufacture no candidate. $foo/$template are not
// config-like (no php-config-define token, no blanking span) and
// match no pattern family pre-blank, so the pre-blank guard keeps
// the suffix level at none (pre-PR behavior restored for these).
// Expected tier: no finding at either path.
func TestBackupFarmBenignVarPlaceholderNoFinding(t *testing.T) {
	findings := runFarmBackup(t, map[string][]byte{
		"/index.php.bak":  []byte("$foo = 'example';\n"),
		"/config.yml.bak": []byte("$template = 'placeholder';\n"),
	})
	if len(findings) != 0 {
		t.Fatalf("benign $var placeholders must yield no finding, got %+v", findings)
	}
}

// Trap 1: /backup.zip serves a 200 text/html error/landing page.
// classifyZip requires PK magic at offset 0, so HTML-as-.zip is no
// finding at all. Expected tier: no finding.
func TestBackupFarmZipHTMLPageNoFinding(t *testing.T) {
	html := []byte("<!doctype html><html><head><title>Downloads</title></head><body>" +
		"<h1>Backup downloads</h1><p>Please sign in to download archived releases " +
		"from the committee portal.</p></body></html>")
	findings := runFarmBackup(t, map[string][]byte{"/backup.zip": html})
	if len(findings) != 0 {
		t.Fatalf("HTML at .zip path must yield no finding, got %+v", findings)
	}
}

// Trap 2: truncated ZIP — PK\x03\x04 magic plus garbage, no valid
// central directory. Zip confirmation needs a parseable listing;
// magic alone (the 7z/rar/bz2 magic-only rule does not apply here)
// is a candidate. Expected tier: exactly one Medium/Medium
// candidate for /backup.zip.
func TestBackupFarmTruncatedZipStaysCandidate(t *testing.T) {
	body := append([]byte{'P', 'K', 0x03, 0x04}, []byte("garbage-not-a-zip")...)
	findings := runFarmBackup(t, map[string][]byte{"/backup.zip": body})
	assertFarmExactlyOneCandidateAt(t, findings, "/backup.zip")
}

// Trap 3 (contract-pinned): a valid zip whose listing is a single
// benign README.txt. classify.go's listingConfirms needs >=2 entries
// OR >=1 backup-ish entry name, so a single non-backup-ish entry is
// a candidate — the trap asserts exactly that. The replacement
// variant (config-looking names with benign contents) is NOT used:
// entry contents are never read, so a backup-ish name confirms by
// design regardless of contents (see listingConfirms); asserting
// otherwise would test against a by-design confirmation.
// Expected tier: exactly one Medium/Medium candidate.
func TestBackupFarmSingleReadmeZipStaysCandidate(t *testing.T) {
	body := makeZip(t, []archiveEntry{{"README.txt", "release notes for the picnic committee\n"}})
	findings := runFarmBackup(t, map[string][]byte{"/backup.zip": body})
	assertFarmExactlyOneCandidateAt(t, findings, "/backup.zip")
}

// Trap 4: .bak suffix roots serve benign prose with no credential or
// config content tokens. The suffix family needs >=2 distinct
// pattern families on >=2 distinct tokens; prose matches none.
// Expected tier: no finding.
func TestBackupFarmBakBenignProseNoFinding(t *testing.T) {
	prose := []byte(strings.Repeat("ordinary prose about committee minutes and picnic logistics for everyone. ", 4))
	findings := runFarmBackup(t, map[string][]byte{
		"/index.php.bak":         prose,
		"/config.yml.bak":        prose,
		"/config.yaml.bak":       prose,
		"/.env.bak":              prose,
		"/.env.save":             prose,
		"/configuration.php.bak": prose,
	})
	if len(findings) != 0 {
		t.Fatalf("benign prose at .bak paths must yield no finding, got %+v", findings)
	}
}

// Trap 5: /backup.gz serves a gzip of benign README text (no config
// or SQL tokens). classifyGz requires >=2 text pattern families on
// >=2 distinct tokens in the decompressed prefix; generic text is a
// candidate. Expected tier: exactly one Medium/Medium candidate.
func TestBackupFarmGzBenignTextStaysCandidate(t *testing.T) {
	body := makeGz(t, "release notes for the picnic committee annual outing\n")
	findings := runFarmBackup(t, map[string][]byte{"/backup.gz": body})
	assertFarmExactlyOneCandidateAt(t, findings, "/backup.gz")
}
