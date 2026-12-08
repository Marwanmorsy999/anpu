package h2smuggle

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	anpuhttp "github.com/Marwanmorsy999/anpu/internal/http"
	"github.com/Marwanmorsy999/anpu/internal/scanner"
	"github.com/Marwanmorsy999/anpu/pkg/models"
)

// TestH2SmuggleBudgetParity drives the adversarial-gated CL.TE pair
// against an HTTP/2-enabled TLS fixture and asserts every hit is
// charged. Timing outcomes are not asserted (no differential is
// injected) and no desync finding is asserted; only request counts
// are compared.
//
// The stage gates on an ALPN handshake reporting "h2" for a non-IP
// https host, which a loopback fixture hostname cannot satisfy via a
// real handshake (the fixture is only reachable as 127.0.0.1). The
// scanner exposes alpnProtocols as a test-overridable seam for exactly
// this, so it is stubbed to report h2.
//
// The server is HTTP/2-enabled (EnableHTTP2 + StartTLS), but through
// the shared anpuhttp client the negotiated protocol is expected to
// be HTTP/1.1: the client's transport sets a custom TLSClientConfig
// and DialContext without ForceAttemptHTTP2, which disables automatic
// HTTP/2 negotiation. Parity counting is unaffected — ChargeBudget
// runs before each probe regardless of the negotiated protocol, and
// the server receives all probes either way.
func TestH2SmuggleBudgetParity(t *testing.T) {
	var hits int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	client := anpuhttp.NewInsecureClientWithLocalNetworkAllowed(true)
	ledger := anpuhttp.NewLedger(100000)
	ledger.SetCap("H2Smuggle", 1000)
	sc := &scanner.ScanContext{
		Target:     &scanner.ValidatedTarget{Raw: srv.URL, URL: u, Host: "h2fixture.example", Port: u.Port()},
		Ledger:     ledger,
		StageLabel: "H2Smuggle",
		Config: models.ScanConfig{
			Target:  srv.URL,
			Profile: models.ProfileAdvanced,
			Modules: models.ModuleConfig{Adversarial: true},
		},
	}
	s := New(client)
	s.alpnProtocols = func(_, _ string) []string { return []string{"h2"} }
	_, err := s.Run(context.Background(), sc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if int64(ledger.Count("H2Smuggle")) != hits {
		t.Fatalf("budget parity: hits=%d ledger=%d", hits, ledger.Count("H2Smuggle"))
	}
	if hits == 0 {
		t.Fatal("expected h2smuggle to issue requests in fixture")
	}
	// Stage.Budget cap from cmd/anpu/pipeline_stages.go.
	if hits > 5 {
		t.Fatalf("hits=%d exceeds stage budget cap 5", hits)
	}
}
