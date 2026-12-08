package graphqlschema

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

// TestGraphQLSchemaBudgetParity drives the introspection POST against a
// discovered GraphQL endpoint and asserts every hit is charged. The
// discovered endpoint (/api/graphql) is deliberately distinct from the
// scanner's /graphql fallback, and the fixture only answers
// introspection at the discovered path — so a discovery regression
// cannot silently pass via the fallback, and the finding's URL (the
// exact URL that was POSTed) must name the discovered endpoint.
func TestGraphQLSchemaBudgetParity(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		if r.URL.Path != "/api/graphql" {
			w.WriteHeader(404)
			_, _ = w.Write([]byte("not found"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"User"},{"name":"Post"}]}}}`))
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	client := anpuhttp.NewClientWithLocalNetworkAllowed(true)
	ledger := anpuhttp.NewLedger(100000)
	ledger.SetCap("GraphQLSchema", 1000)
	sc := &scanner.ScanContext{
		Target:     &scanner.ValidatedTarget{Raw: srv.URL, URL: u, Host: "127.0.0.1"},
		Ledger:     ledger,
		StageLabel: "GraphQLSchema",
		Config:     models.ScanConfig{Target: srv.URL, Profile: models.ProfileAdvanced},
		Endpoints: []models.Endpoint{
			{URL: srv.URL + "/api/graphql", Category: models.EndpointAPI},
		},
	}
	s := New(client)
	res, err := s.Run(context.Background(), sc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Findings) == 0 {
		t.Fatalf("expected an introspection finding, got none")
	}
	if res.Findings[0].URL != srv.URL+"/api/graphql" {
		t.Fatalf("expected finding URL to be the discovered endpoint %s, got %s (fallback /graphql must not satisfy this test)", srv.URL+"/api/graphql", res.Findings[0].URL)
	}
	if int64(ledger.Count("GraphQLSchema")) != hits {
		t.Fatalf("budget parity: hits=%d ledger=%d", hits, ledger.Count("GraphQLSchema"))
	}
	if hits == 0 {
		t.Fatal("expected graphqlschema to issue requests in fixture")
	}
	// Stage.Budget cap from cmd/anpu/pipeline_stages.go.
	if hits > 3 {
		t.Fatalf("hits=%d exceeds stage budget cap 3", hits)
	}
}
