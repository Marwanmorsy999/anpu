package exposedgit

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	anpuhttp "github.com/Marwanmorsy999/anpu/internal/http"
	"github.com/Marwanmorsy999/anpu/internal/scanner"
	"github.com/Marwanmorsy999/anpu/pkg/models"
)

func TestClassifyGitConfig(t *testing.T) {
	cases := []struct {
		name string
		body string
		want bool
	}{
		{"all families", "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://example.invalid/x.git\n", true},
		{"core only", "[core]\n\trepositoryformatversion = 0\n", false},
		{"remote without url", "[core]\n[remote \"origin\"]\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n", false},
		{"url without remote section", "[core]\n\turl = https://example.invalid/x.git\n", false},
		{"generic ini", "[server]\n\thost = x\n", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := gitConfigCorroborated(tc.body); got != tc.want {
				t.Fatalf("corroborated=%v want %v", got, tc.want)
			}
		})
	}
}

// runGitBodies serves bodies by path (404 elsewhere) and runs the stage.
func runGitBodies(t *testing.T, bodies map[string]string) ([]models.Finding, int64, int) {
	t.Helper()
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		if body, ok := bodies[r.URL.Path]; ok {
			_, _ = w.Write([]byte(body))
			return
		}
		w.WriteHeader(404)
		_, _ = w.Write([]byte("not found controlunique"))
	}))
	t.Cleanup(srv.Close)

	client := anpuhttp.NewClientWithLocalNetworkAllowed(true)
	ledger := anpuhttp.NewLedger(100000)
	ledger.SetCap("ExposedGit", 1000)
	sc := &scanner.ScanContext{
		Target:     &scanner.ValidatedTarget{Raw: srv.URL, Host: "127.0.0.1"},
		Ledger:     ledger,
		StageLabel: "ExposedGit",
		Config:     models.ScanConfig{Target: srv.URL, Profile: models.ProfileAdvanced},
	}
	res, err := New(client).Run(context.Background(), sc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return res.Findings, hits, ledger.Count("ExposedGit")
}

func TestGitConfirmedRequiresConfigFamiliesAndRedactsURL(t *testing.T) {
	canary := "CANARYVAL-GITURL-42d9be"
	config := "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://" + canary + "@example.invalid/bench.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
	findings, hits, charged := runGitBodies(t, map[string]string{
		"/.git/HEAD":   "ref: refs/heads/main\n",
		"/.git/config": config,
	})
	if int64(charged) != hits {
		t.Fatalf("budget parity: hits=%d ledger=%d", hits, charged)
	}
	if hits > 4 {
		t.Fatalf("hits=%d exceeds stage budget 4", hits)
	}
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1 confirmed", len(findings))
	}
	f := findings[0]
	if f.Title != "Exposed .git repository (source code downloadable)" || f.Severity != models.SeverityHigh || f.Confidence != models.ConfidenceHigh {
		t.Fatalf("confirmed shape wrong: %+v", f)
	}
	raw, _ := json.Marshal(f)
	if strings.Contains(string(raw), canary) {
		t.Fatalf("finding leaks remote url canary: %s", raw)
	}
	if strings.Contains(string(raw), "refs/heads/main") {
		t.Fatalf("finding leaks ref value: %s", raw)
	}
}

func TestGitCandidateTiers(t *testing.T) {
	cases := []struct {
		name   string
		bodies map[string]string
	}{
		{"head plus core only", map[string]string{
			"/.git/HEAD":   "ref: refs/heads/main\n",
			"/.git/config": "[core]\n\trepositoryformatversion = 0\n",
		}},
		{"head only config 404", map[string]string{
			"/.git/HEAD": "ref: refs/heads/main\n",
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings, _, _ := runGitBodies(t, tc.bodies)
			if len(findings) != 1 {
				t.Fatalf("got %d findings, want 1 candidate", len(findings))
			}
			f := findings[0]
			if f.Title != "Possible exposed .git metadata (single marker)" || f.Severity != models.SeverityMedium || f.Confidence != models.ConfidenceMedium {
				t.Fatalf("candidate shape wrong: %+v", f)
			}
		})
	}
}

func TestGitNoFindingOnHTMLHead(t *testing.T) {
	findings, _, _ := runGitBodies(t, map[string]string{
		"/.git/HEAD":   "<html><body>ref: refs/heads/main not here</body></html>",
		"/.git/config": "[core]\n[remote \"origin\"]\n\turl = https://example.invalid/x.git\n",
	})
	if len(findings) != 0 {
		t.Fatalf("HTML HEAD body must not produce a finding, got %+v", findings)
	}
}
