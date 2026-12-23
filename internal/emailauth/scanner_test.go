package emailauth

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	anpuhttp "github.com/Marwanmorsy999/anpu/internal/http"
	"github.com/Marwanmorsy999/anpu/internal/scanner"
)

type dnsOutcome struct {
	recs []string
	err  error
}

func notFound(name string) error {
	return &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func servfail(name string) error {
	return &net.DNSError{Err: "server misbehaving", Name: name, IsNotFound: false}
}

// testScanner stubs all DNS TXT lookups and the MTA-STS fetch. The apex
// and DMARC records are healthy so only DKIM behavior varies.
func testScanner(outcomes map[string]dnsOutcome) *Scanner {
	s := &Scanner{
		fetchSTS: func(context.Context, string) (*anpuhttp.Response, error) {
			return nil, errors.New("offline test")
		},
	}
	s.lookupTXT = func(_ context.Context, name string) ([]string, error) {
		if o, ok := outcomes[name]; ok {
			return o.recs, o.err
		}
		switch name {
		case "example.com":
			return []string{"v=spf1 -all"}, nil
		case "_dmarc.example.com":
			return []string{"v=DMARC1; p=reject"}, nil
		default:
			// BIMI, TLS-RPT, and unprobed selectors: genuine absence.
			return nil, notFound(name)
		}
	}
	return s
}

func runEmailauth(t *testing.T, outcomes map[string]dnsOutcome) scanner.StageResult {
	t.Helper()
	sc := &scanner.ScanContext{Target: &scanner.ValidatedTarget{
		Raw:  "https://example.com",
		Host: "example.com",
	}}
	res, err := testScanner(outcomes).Run(context.Background(), sc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return res
}

func hasFindingID(res scanner.StageResult, id string) bool {
	for _, f := range res.Findings {
		if f.ID == id {
			return true
		}
	}
	return false
}

// All three selector lookups fail (SERVFAIL/timeout/transport): DKIM
// state is unknown, so no absence finding may be emitted; the failure
// is surfaced as a warning naming how many selectors failed.
func TestDKIMAllSelectorLookupsFailWarnsNoFinding(t *testing.T) {
	res := runEmailauth(t, map[string]dnsOutcome{
		"default._domainkey.example.com":   {err: servfail("default._domainkey.example.com")},
		"selector1._domainkey.example.com": {err: context.DeadlineExceeded},
		"google._domainkey.example.com":    {err: errors.New("dial tcp: connection refused")},
	})
	if hasFindingID(res, "emailauth-dkim-unconfirmed") {
		t.Fatalf("unconfirmed DKIM finding emitted when all lookups failed: %+v", res.Findings)
	}
	joined := strings.Join(res.Warnings, "\n")
	for _, want := range []string{"DKIM lookup failed for 3 of 3 selectors", "default: lookup default._domainkey.example.com: server misbehaving", "selector1: context deadline exceeded", "google: dial tcp: connection refused"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("warnings = %q, want %q", res.Warnings, want)
		}
	}
}

// A subset of selector lookups failing leaves state unknown too: no
// absence finding, and the warning reports only the failed selectors.
func TestDKIMPartialSelectorLookupFailureWarnsNoFinding(t *testing.T) {
	res := runEmailauth(t, map[string]dnsOutcome{
		"default._domainkey.example.com":   {recs: nil},
		"selector1._domainkey.example.com": {err: servfail("selector1._domainkey.example.com")},
		"google._domainkey.example.com":    {recs: nil},
	})
	if hasFindingID(res, "emailauth-dkim-unconfirmed") {
		t.Fatalf("unconfirmed DKIM finding emitted with unknown selector: %+v", res.Findings)
	}
	joined := strings.Join(res.Warnings, "\n")
	if !strings.Contains(joined, "DKIM lookup failed for 1 of 3 selectors") || !strings.Contains(joined, "selector1: lookup selector1._domainkey.example.com: server misbehaving") {
		t.Fatalf("warnings = %q, want 1-of-3 selector failure", res.Warnings)
	}
}

// NXDOMAIN/NODATA from every selector is a definitive absence: keep
// the existing informational finding and add no warning.
func TestDKIMGenuineAbsenceKeepsFinding(t *testing.T) {
	res := runEmailauth(t, nil)
	if !hasFindingID(res, "emailauth-dkim-unconfirmed") {
		t.Fatalf("genuine DKIM absence did not emit finding: %+v", res.Findings)
	}
	if len(res.Warnings) != 0 {
		t.Fatalf("warnings = %v, want none for definitive NXDOMAIN", res.Warnings)
	}
}

// Empty successful TXT responses (err nil, no records) count as absence.
func TestDKIMEmptySuccessIsAbsence(t *testing.T) {
	res := runEmailauth(t, map[string]dnsOutcome{
		"default._domainkey.example.com":   {recs: []string{}},
		"selector1._domainkey.example.com": {recs: []string{}},
		"google._domainkey.example.com":    {recs: []string{}},
	})
	if !hasFindingID(res, "emailauth-dkim-unconfirmed") {
		t.Fatalf("empty successful responses did not emit finding: %+v", res.Findings)
	}
	if len(res.Warnings) != 0 {
		t.Fatalf("warnings = %v, want none", res.Warnings)
	}
}

// A confirmed DKIM key suppresses the finding even when an earlier
// selector errored or another selector is absent.
func TestDKIMFoundSuppressesFinding(t *testing.T) {
	res := runEmailauth(t, map[string]dnsOutcome{
		"default._domainkey.example.com":   {err: servfail("default._domainkey.example.com")},
		"selector1._domainkey.example.com": {recs: nil},
		"google._domainkey.example.com":    {recs: []string{"v=DKIM1; k=rsa; p=AAAA"}},
	})
	if hasFindingID(res, "emailauth-dkim-unconfirmed") {
		t.Fatalf("DKIM confirmed, finding must be suppressed: %+v", res.Findings)
	}
	if len(res.Warnings) != 0 {
		t.Fatalf("warnings = %v, want none when DKIM is confirmed", res.Warnings)
	}
}

// Healthy SPF/DMARC with no sign of trouble stays finding-free.
func TestHealthyEmailAuthNoFindings(t *testing.T) {
	res := runEmailauth(t, map[string]dnsOutcome{
		"default._domainkey.example.com": {recs: []string{"v=DKIM1; k=rsa; p=AAAA"}},
	})
	if len(res.Findings) != 0 || len(res.Warnings) != 0 {
		t.Fatalf("healthy records produced findings=%+v warnings=%v", res.Findings, res.Warnings)
	}
}
