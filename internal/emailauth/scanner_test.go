package emailauth

import (
	"context"
	"errors"
	"fmt"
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

func runEmailauthScanner(t *testing.T, s *Scanner) scanner.StageResult {
	t.Helper()
	sc := &scanner.ScanContext{Target: &scanner.ValidatedTarget{
		Raw:  "https://example.com",
		Host: "example.com",
	}}
	res, err := s.Run(context.Background(), sc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return res
}

func runEmailauth(t *testing.T, outcomes map[string]dnsOutcome) scanner.StageResult {
	t.Helper()
	return runEmailauthScanner(t, testScanner(outcomes))
}

func testScannerWithSTS(outcomes map[string]dnsOutcome, fetch func(context.Context, string) (*anpuhttp.Response, error)) *Scanner {
	s := testScanner(outcomes)
	s.fetchSTS = fetch
	return s
}

func healthyOutcomes() map[string]dnsOutcome {
	return map[string]dnsOutcome{
		"default._domainkey.example.com": {recs: []string{"v=DKIM1; k=rsa; p=AAAA"}},
	}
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
	res := runEmailauth(t, healthyOutcomes())
	if len(res.Findings) != 0 || len(res.Warnings) != 0 {
		t.Fatalf("healthy records produced findings=%+v warnings=%v", res.Findings, res.Warnings)
	}
}

// New wires the live TXT lookup and, only when a client is supplied,
// the MTA-STS fetcher. No network call is made here.
func TestNewWiresDependencies(t *testing.T) {
	noClient := New(nil)
	if noClient == nil || noClient.lookupTXT == nil {
		t.Fatal("New(nil) must still wire lookupTXT")
	}
	if noClient.fetchSTS != nil {
		t.Fatal("New(nil) must leave fetchSTS nil (optional fetch dependency)")
	}
	withClient := New(anpuhttp.NewClient())
	if withClient.lookupTXT == nil || withClient.fetchSTS == nil {
		t.Fatal("New(client) must wire lookupTXT and fetchSTS")
	}
}

// A nil optional fetch dependency skips MTA-STS quietly: no panic, no
// finding, no warning.
func TestNilFetchSTSSkipsMTASTS(t *testing.T) {
	s := testScanner(healthyOutcomes())
	s.fetchSTS = nil
	res := runEmailauthScanner(t, s)
	if len(res.Findings) != 0 || len(res.Warnings) != 0 {
		t.Fatalf("nil fetchSTS produced findings=%+v warnings=%v", res.Findings, res.Warnings)
	}
}

// A 200 response containing a mode: policy emits the MTA-STS finding
// and fetches the exact well-known URL for the target host.
func TestMTASTSSuccessEmitsFinding(t *testing.T) {
	var gotURL string
	fetch := func(_ context.Context, u string) (*anpuhttp.Response, error) {
		gotURL = u
		return &anpuhttp.Response{
			StatusCode: 200,
			Body:       []byte("version: STSv1\nmode: enforce\nmax_age: 86400\nmx: *.example.com\n"),
		}, nil
	}
	res := runEmailauthScanner(t, testScannerWithSTS(healthyOutcomes(), fetch))
	if gotURL != "https://mta-sts.example.com/.well-known/mta-sts.txt" {
		t.Fatalf("fetch URL = %q, want MTA-STS well-known URL", gotURL)
	}
	if !hasFindingID(res, "emailauth-mtasts-present") {
		t.Fatalf("valid MTA-STS policy did not emit finding: %+v", res.Findings)
	}
	if len(res.Findings) != 1 || len(res.Warnings) != 0 {
		t.Fatalf("unexpected extra findings=%+v warnings=%v", res.Findings, res.Warnings)
	}
}

// Invalid, unsuccessful or failed MTA-STS fetches must stay silent:
// no finding and no warning noise.
func TestMTASTSInvalidOrFailedResponsesEmitNoFinding(t *testing.T) {
	cases := []struct {
		name  string
		fetch func(context.Context, string) (*anpuhttp.Response, error)
	}{
		{"non-200 status", func(context.Context, string) (*anpuhttp.Response, error) {
			return &anpuhttp.Response{StatusCode: 404, Body: []byte("mode: enforce")}, nil
		}},
		{"200 without mode field", func(context.Context, string) (*anpuhttp.Response, error) {
			return &anpuhttp.Response{StatusCode: 200, Body: []byte("version: STSv1\nmax_age: 86400")}, nil
		}},
		{"200 empty body", func(context.Context, string) (*anpuhttp.Response, error) {
			return &anpuhttp.Response{StatusCode: 200}, nil
		}},
		{"nil response", func(context.Context, string) (*anpuhttp.Response, error) {
			return nil, nil
		}},
		{"transport error", func(context.Context, string) (*anpuhttp.Response, error) {
			return nil, errors.New("dial tcp: connection refused")
		}},
		{"canceled fetch", func(context.Context, string) (*anpuhttp.Response, error) {
			return nil, context.Canceled
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := runEmailauthScanner(t, testScannerWithSTS(healthyOutcomes(), tc.fetch))
			if hasFindingID(res, "emailauth-mtasts-present") {
				t.Fatalf("unexpected MTA-STS finding: %+v", res.Findings)
			}
			if len(res.Findings) != 0 || len(res.Warnings) != 0 {
				t.Fatalf("unexpected findings=%+v warnings=%v", res.Findings, res.Warnings)
			}
		})
	}
}

// A wrapped NXDOMAIN/NODATA error is still a definitive absence: keep
// the absence finding and emit no warning.
func TestDKIMWrappedNotFoundIsAbsence(t *testing.T) {
	outcomes := map[string]dnsOutcome{}
	for _, sel := range dkimSelectors {
		name := sel + "._domainkey.example.com"
		outcomes[name] = dnsOutcome{err: fmt.Errorf("lookup %s: %w", name, notFound(name))}
	}
	res := runEmailauth(t, outcomes)
	if !hasFindingID(res, "emailauth-dkim-unconfirmed") {
		t.Fatalf("wrapped NXDOMAIN did not emit absence finding: %+v", res.Findings)
	}
	if len(res.Warnings) != 0 {
		t.Fatalf("warnings = %v, want none for wrapped NXDOMAIN", res.Warnings)
	}
}

// Wrapped SERVFAIL/timeout errors and cancellation stay unknown: warn
// and emit no absence finding.
func TestDKIMWrappedFailuresAndCancellationAreUnknown(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"wrapped SERVFAIL", fmt.Errorf("lookup: %w", servfail("sel")), "server misbehaving"},
		{"wrapped deadline", fmt.Errorf("lookup: %w", context.DeadlineExceeded), "context deadline exceeded"},
		{"raw cancellation", context.Canceled, "context canceled"},
		{"wrapped cancellation", fmt.Errorf("lookup: %w", context.Canceled), "context canceled"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			outcomes := map[string]dnsOutcome{}
			for _, sel := range dkimSelectors {
				outcomes[sel+"._domainkey.example.com"] = dnsOutcome{err: tc.err}
			}
			res := runEmailauth(t, outcomes)
			if hasFindingID(res, "emailauth-dkim-unconfirmed") {
				t.Fatalf("unknown DKIM state emitted absence finding: %+v", res.Findings)
			}
			joined := strings.Join(res.Warnings, "\n")
			if !strings.Contains(joined, "DKIM lookup failed for 3 of 3 selectors") || !strings.Contains(joined, tc.want) {
				t.Fatalf("warnings = %q, want 3-of-3 failure containing %q", res.Warnings, tc.want)
			}
		})
	}
}

// A confirmed selector after an earlier selector failure suppresses the
// finding, emits no warning, and stops probing later selectors.
func TestDKIMSuccessAfterEarlierSelectorFailureStopsProbing(t *testing.T) {
	s := testScanner(map[string]dnsOutcome{
		"default._domainkey.example.com":   {err: servfail("default._domainkey.example.com")},
		"selector1._domainkey.example.com": {recs: []string{"v=DKIM1; k=rsa; p=BBBB"}},
	})
	orig := s.lookupTXT
	var lookedUp []string
	s.lookupTXT = func(ctx context.Context, name string) ([]string, error) {
		lookedUp = append(lookedUp, name)
		return orig(ctx, name)
	}
	res := runEmailauthScanner(t, s)
	if hasFindingID(res, "emailauth-dkim-unconfirmed") {
		t.Fatalf("confirmed selector after failure must suppress finding: %+v", res.Findings)
	}
	if len(res.Warnings) != 0 {
		t.Fatalf("warnings = %v, want none when DKIM is confirmed", res.Warnings)
	}
	seen := map[string]bool{}
	for _, name := range lookedUp {
		seen[name] = true
	}
	if !seen["selector1._domainkey.example.com"] {
		t.Fatalf("selector1 was not probed: %v", lookedUp)
	}
	if seen["google._domainkey.example.com"] {
		t.Fatalf("google selector probed after DKIM confirmation: %v", lookedUp)
	}
}
