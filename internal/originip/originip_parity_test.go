package originip

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	anpuhttp "github.com/Marwanmorsy999/anpu/internal/http"
	"github.com/Marwanmorsy999/anpu/internal/scanner"
	"github.com/Marwanmorsy999/anpu/pkg/models"
)

// TestOriginIPBudgetParity drives the CDN path: stubbed CNAME/A lookups
// (the scanner's lookupCNAME/lookupIP seams, mirroring the subdomains
// dnsLookup stub pattern from PR #113 — no real DNS) put the host behind
// a CDN, so the stage fetches a homepage baseline and then probes the
// resolved IP directly with a Host override.
//
// The direct-IP probe URL is built portless (scheme://IP/), so it would
// dial the fixture IP on the default port — an httptest server on a
// random port can never receive it, and binding :80 is privileged on
// many systems. To keep the probe hermetic and still counted at the
// fixture, HTTP_PROXY routes the (http-scheme) requests through the
// httptest server itself, which answers as origin and counts every hit.
func TestOriginIPBudgetParity(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`<html><head><title>Fixture Origin</title></head><body>origin fixture body words for similarity matching</body></html>`))
	}))
	defer srv.Close()

	t.Setenv("HTTP_PROXY", srv.URL)
	t.Setenv("http_proxy", srv.URL)
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	u, _ := url.Parse(srv.URL)
	client := anpuhttp.NewClientWithLocalNetworkAllowed(true)
	ledger := anpuhttp.NewLedger(100000)
	ledger.SetCap("OriginIP", 1000)
	sc := &scanner.ScanContext{
		Target:     &scanner.ValidatedTarget{Raw: srv.URL, URL: u, Host: "originfixture.example"},
		Ledger:     ledger,
		StageLabel: "OriginIP",
		Config:     models.ScanConfig{Target: srv.URL, Profile: models.ProfileAdvanced},
	}
	s := New(client)
	s.lookupCNAME = func(_ string) (string, error) {
		return "originfixture.example.cdn.cloudflare.net.", nil
	}
	s.lookupIP = func(_ string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	}
	res, err := s.Run(context.Background(), sc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	// Pin the direct-IP branch: the signals-only finding
	// (originip-signals, 0 requests) must not satisfy this test.
	foundDirect := false
	for _, f := range res.Findings {
		if f.ID == "originip-direct-exposure" {
			foundDirect = true
		}
	}
	if !foundDirect {
		t.Fatalf("expected finding ID originip-direct-exposure, got findings %v", res.Findings)
	}
	if int64(ledger.Count("OriginIP")) != hits {
		t.Fatalf("budget parity: hits=%d ledger=%d", hits, ledger.Count("OriginIP"))
	}
	if hits == 0 {
		t.Fatal("expected originip to issue requests in fixture")
	}
	// Stage.Budget cap from cmd/anpu/pipeline_stages.go.
	if hits > 3 {
		t.Fatalf("hits=%d exceeds stage budget cap 3", hits)
	}
}
