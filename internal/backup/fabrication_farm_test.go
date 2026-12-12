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
