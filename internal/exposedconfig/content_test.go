package exposedconfig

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

func TestClassifyEnv(t *testing.T) {
	p := probe{kind: kindEnv}
	cases := []struct {
		name string
		body string
		want contentLevel
	}{
		{"confirmed shaped value", "APP_NAME=x\nAWS_ACCESS_KEY_ID=AKIAANPUFIXTURECANAR\n", levelConfirmed},
		{"confirmed sensitive key name", "APP_NAME=x\nMY_SECRET_TOKEN=plainvalue123\n", levelConfirmed},
		{"confirmed conn string password", "APP_NAME=x\nDATABASE_URL=postgres://u:p@h/db\n", levelConfirmed}, // shaped-value leg only: DATABASE_URL is not a sensitive name
		{"candidate DATABASE_URL sqlite no password", "APP_NAME=x\nDATABASE_URL=sqlite:///bench.db\n", levelCandidate},
		{"candidate single pair", "MY_SECRET_TOKEN=plainvalue123\n", levelCandidate},
		{"candidate pairs no credential family", "APP_NAME=x\nAPP_DEBUG=true\n", levelCandidate},
		{"duplicate key counts once", "APP_NAME=x\nAPP_NAME=y\n", levelCandidate},
		{"none empty values", "APP_NAME=\nAPP_DEBUG=\n", levelNone},
		{"none html login", "<html><body><form><input name=\"q\"></form></body></html>", levelNone},
		{"none json", "{\"API_KEY\": \"plainvalue123\", \"OTHER\": \"x\"}", levelNone},
		{"none generic text", "hello world\nnothing here\n", levelNone},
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
		})
	}
}

func TestClassifyEnvKeyNameCap(t *testing.T) {
	overlong := strings.Repeat("A", 100)
	body := overlong + "=value123\nAPP_NAME=x\n"
	got, ev := classify(probe{kind: kindEnv}, body)
	if got != levelCandidate {
		t.Fatalf("level=%v want candidate (evidence %q)", got, ev)
	}
	if strings.Contains(ev, overlong) {
		t.Fatalf("evidence prints the full overlong key name: %q", ev)
	}
	if !strings.Contains(ev, strings.Repeat("A", 64)+"…") {
		t.Fatalf("evidence must show the name truncated at 64 chars with ellipsis: %q", ev)
	}
	if len(ev) > 256 {
		t.Fatalf("evidence unbounded by overlong key name: %d bytes %q", len(ev), ev)
	}
}

func TestClassifyWebConfig(t *testing.T) {
	p := probe{kind: kindWebConfig}
	cases := []struct {
		name string
		body string
		want contentLevel
	}{
		{"confirmed connectionStrings", "<configuration><connectionStrings><add name=\"x\"/></connectionStrings></configuration>", levelConfirmed},
		{"confirmed appSettings", "<configuration><appSettings><add key=\"k\"/></appSettings></configuration>", levelConfirmed},
		{"candidate root only", "<configuration><system.web/></configuration>", levelCandidate},
		{"none section without root", "<root><connectionStrings/><appSettings/></root>", levelNone},
		{"none html mentioning configuration", "<html><body>configuration settings page</body></html>", levelNone},
		{"none generic xml", "<root><item>x</item></root>", levelNone},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := classify(p, tc.body)
			if got != tc.want {
				t.Fatalf("level=%v want %v", got, tc.want)
			}
		})
	}
}

func TestClassifyCompose(t *testing.T) {
	p := probe{kind: kindCompose}
	cases := []struct {
		name string
		body string
		want contentLevel
	}{
		{"confirmed image+environment", "services:\n  app:\n    image: nginx:latest\n    environment:\n      - A=1\n", levelConfirmed},
		{"confirmed build+ports", "services:\n  app:\n    build: .\n    ports:\n      - \"80:80\"\n", levelConfirmed},
		{"candidate services+image only", "services:\n  app:\n    image: nginx:latest\n", levelCandidate},
		{"candidate services only", "services:\n  app:\n", levelCandidate},
		{"none json", "{\"services\":{\"app\":{\"image\":\"x\",\"environment\":{},\"ports\":[]}}}", levelNone},
		{"none yaml other keys", "foo:\n  image: x\n  ports: y\n", levelNone},
		{"none html", "<html><body>services</body></html>", levelNone},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := classify(p, tc.body)
			if got != tc.want {
				t.Fatalf("level=%v want %v", got, tc.want)
			}
		})
	}
}

func TestClassifyAWSCreds(t *testing.T) {
	p := probe{kind: kindAWSCreds}
	cases := []struct {
		name string
		body string
		want contentLevel
	}{
		{"confirmed section+both keys", "[default]\naws_access_key_id=AKIAX\naws_secret_access_key=secretval\n", levelConfirmed},
		{"candidate section+one key", "[default]\naws_access_key_id=AKIAX\n", levelCandidate},
		{"candidate both keys no section", "aws_access_key_id=AKIAX\naws_secret_access_key=secretval\n", levelCandidate},
		{"none section only", "[default]\nregion=us-east-1\n", levelNone},
		{"none generic ini", "[server]\nhost=x\nport=443\n", levelNone},
		{"none html", "<html><body>credentials</body></html>", levelNone},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := classify(p, tc.body)
			if got != tc.want {
				t.Fatalf("level=%v want %v", got, tc.want)
			}
		})
	}
}

func TestClassifyPHPBak(t *testing.T) {
	p := probe{kind: kindPHPBak}
	cases := []struct {
		name string
		body string
		want contentLevel
	}{
		{"confirmed define password", "<?php\ndefine('DB_HOST','localhost');\ndefine('DB_PASSWORD','x');\n", levelConfirmed},
		{"candidate define no credential name", "<?php\ndefine('DB_HOST','localhost');\ndefine('DB_NAME','bench');\n", levelCandidate},
		{"candidate password word in comment only", "<?php\n// rotate the PASSWORD regularly\ndefine('DB_HOST','localhost');\n", levelCandidate},
		{"none html bak page", "<html><body>config backup missing</body></html>", levelNone},
		{"none generic text password", "db password is hunter2 renamed value\n", levelNone},
		{"none php without config define", "<?php echo 'hello';\n", levelNone},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := classify(p, tc.body)
			if got != tc.want {
				t.Fatalf("level=%v want %v", got, tc.want)
			}
		})
	}
}

// runBodies serves bodies by path (404 elsewhere, a distinct homepage)
// and runs the stage, returning findings plus hit/ledger counts for
// budget parity.
func runBodies(t *testing.T, bodies map[string]string) ([]models.Finding, int64, int) {
	t.Helper()
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		if body, ok := bodies[r.URL.Path]; ok {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write([]byte(body))
			return
		}
		if r.URL.Path == "/" {
			_, _ = w.Write([]byte("<html><body>home page unique words here</body></html>"))
			return
		}
		w.WriteHeader(404)
		_, _ = w.Write([]byte("not found controlunique"))
	}))
	t.Cleanup(srv.Close)

	client := anpuhttp.NewClientWithLocalNetworkAllowed(true)
	ledger := anpuhttp.NewLedger(100000)
	ledger.SetCap("ExposedConfig", 1000)
	sc := &scanner.ScanContext{
		Target:     &scanner.ValidatedTarget{Raw: srv.URL, Host: "127.0.0.1"},
		Ledger:     ledger,
		StageLabel: "ExposedConfig",
		Config:     models.ScanConfig{Target: srv.URL, Profile: models.ProfileAdvanced},
	}
	res, err := New(client).Run(context.Background(), sc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return res.Findings, hits, ledger.Count("ExposedConfig")
}

func findingText(f models.Finding) string {
	raw, _ := json.Marshal(f)
	return string(raw)
}

func TestConfirmedFindingsRedactedAndBudgetParity(t *testing.T) {
	// Canary values exist only in this test's served bodies; findings
	// must never contain them (evidence may name key names only).
	canaries := []string{
		"CANARYVAL-ENV-9f27ac",
		"CANARYVAL-AWS-51bd03",
		"CANARYVAL-PHP-77e1aa",
		"CANARYVAL-XML-2c90de",
		"CANARYVAL-COMPOSE-08f4b6",
	}
	bodies := map[string]string{
		"/.env.production":    "APP_NAME=bench\nANPU_FIXTURE_CANARY_API_KEY=" + canaries[0] + "\nDATABASE_URL=postgres://bench:" + canaries[0] + "@localhost/db\n",
		"/web.config":         "<configuration><connectionStrings><add name=\"x\" connectionString=\"Password=" + canaries[3] + ";\"/></connectionStrings></configuration>",
		"/docker-compose.yml": "services:\n  app:\n    image: nginx:latest\n    environment:\n      - API_KEY=" + canaries[4] + "\n    ports:\n      - \"8080:80\"\n",
		"/.aws/credentials":   "[default]\naws_access_key_id=AKIAANPUFIXTURECANAR\naws_secret_access_key=" + canaries[1] + "\n",
		"/config.php.bak":     "<?php\ndefine('DB_HOST','localhost');\ndefine('DB_PASSWORD','" + canaries[2] + "');\n",
		"/web.config.bak":     "<configuration><appSettings><add key=\"k\" value=\"" + canaries[3] + "\"/></appSettings></configuration>",
	}
	findings, hits, charged := runBodies(t, bodies)
	if int64(charged) != hits {
		t.Fatalf("budget parity: hits=%d ledger=%d", hits, charged)
	}
	if hits > 14 {
		t.Fatalf("hits=%d exceeds declared stage budget 14", hits)
	}
	byURL := map[string]models.Finding{}
	for _, f := range findings {
		byURL[f.URL] = f
		text := findingText(f)
		for _, c := range canaries {
			if strings.Contains(text, c) {
				t.Fatalf("finding for %s leaks canary value %q: %s", f.URL, c, text)
			}
		}
		if strings.Contains(text, "AKIAANPUFIXTURECANAR") {
			t.Fatalf("finding for %s leaks AWS canary id: %s", f.URL, text)
		}
	}
	wantTitles := map[string]string{
		"/.env.production":    "Exposed environment file confirmed (/.env.production)",
		"/web.config":         "Exposed IIS configuration confirmed (/web.config)",
		"/docker-compose.yml": "Exposed Docker Compose file confirmed (/docker-compose.yml)",
		"/.aws/credentials":   "Exposed cloud credentials confirmed (/.aws/credentials)",
		"/web.config.bak":     "Exposed IIS configuration backup confirmed (/web.config.bak)",
		"/config.php.bak":     "Exposed PHP configuration backup confirmed (/config.php.bak)",
	}
	for path, wantTitle := range wantTitles {
		f, ok := byURLCount(findings, path)
		if !ok {
			t.Fatalf("missing confirmed finding for %s (got %d findings)", path, len(findings))
		}
		if f.Title != wantTitle {
			t.Fatalf("%s title=%q want %q", path, f.Title, wantTitle)
		}
		if f.Severity != models.SeverityHigh || f.Confidence != models.ConfidenceHigh {
			t.Fatalf("%s tier=%v/%v want High/High", path, f.Severity, f.Confidence)
		}
	}
}

func byURLCount(findings []models.Finding, path string) (models.Finding, bool) {
	var found *models.Finding
	n := 0
	for i := range findings {
		if strings.HasSuffix(findings[i].URL, path) {
			found = &findings[i]
			n++
		}
	}
	if n != 1 {
		return models.Finding{}, false
	}
	return *found, true
}

func TestCandidateTiersAndNoFindingCases(t *testing.T) {
	// Single env pair: candidate at the pre-sharpening title/tier.
	findings, _, _ := runBodies(t, map[string]string{
		"/.env.local": "ONLY_SECRET=" + "CANARYVAL-SINGLE-1234\n",
	})
	if len(findings) != 1 {
		t.Fatalf("single-pair env: got %d findings, want 1 candidate", len(findings))
	}
	f := findings[0]
	if f.Title != "Exposed environment file (/.env.local)" || f.Severity != models.SeverityMedium || f.Confidence != models.ConfidenceMedium {
		t.Fatalf("candidate shape wrong: %+v", f)
	}
	if strings.Contains(findingText(f), "CANARYVAL-SINGLE-1234") {
		t.Fatal("candidate finding leaks canary value")
	}

	// <configuration> alone: candidate, not confirmed.
	findings, _, _ = runBodies(t, map[string]string{
		"/web.config": "<configuration><system.web/></configuration>",
	})
	if len(findings) != 1 || findings[0].Severity != models.SeverityMedium || findings[0].Confidence != models.ConfidenceMedium {
		t.Fatalf("web.config root-only: got %+v, want one Medium/Medium candidate", findings)
	}

	// HTML served at probe paths (soft-404/login shapes): no findings.
	findings, _, _ = runBodies(t, map[string]string{
		"/web.config":         "<html><body>login configuration error page</body></html>",
		"/config.php.bak":     "<html><body>not found page with words</body></html>",
		"/docker-compose.yml": "<html><body>services unavailable</body></html>",
		"/.env.production":    "<html><body>environment error</body></html>",
	})
	if len(findings) != 0 {
		t.Fatalf("HTML bodies must not produce findings, got %+v", findings)
	}
}
