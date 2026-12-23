package dnsintel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/Marwanmorsy999/anpu/internal/scanner"
	"github.com/Marwanmorsy999/anpu/pkg/models"
)

// stubResolver answers DNS from fixed maps/errors — no network. txtErr
// entries simulate NXDOMAIN vs SERVFAIL vs timeout per name, which is
// exactly the error-vs-absence axis under test.
type stubResolver struct {
	txt        map[string][]string
	txtErr     map[string]error
	mxErr      error
	mxPresent  bool
	nsPresent  bool
	nsIPErr    bool
	ipOverride map[string]error
}

func nxdomainErr() error {
	return &net.DNSError{Err: "no such host", Name: "example.com", IsNotFound: true}
}

func servfailErr() error {
	return &net.DNSError{Err: "server misbehaving", Name: "example.com", IsTemporary: true}
}

func timeoutErr() error {
	return &net.DNSError{Err: "i/o timeout", Name: "example.com", IsTimeout: true}
}

func (s *stubResolver) LookupIP(_ context.Context, _, host string) ([]net.IP, error) {
	if err, ok := s.ipOverride[host]; ok {
		return nil, err
	}
	if s.nsIPErr && strings.Contains(host, "ns1.") {
		return nil, servfailErr()
	}
	return []net.IP{net.ParseIP("93.184.216.34")}, nil
}

func (s *stubResolver) LookupAddr(_ context.Context, _ string) ([]string, error) {
	return nil, nxdomainErr()
}

func (s *stubResolver) LookupCNAME(_ context.Context, host string) (string, error) {
	return host + ".", nil
}

func (s *stubResolver) LookupMX(_ context.Context, _ string) ([]*net.MX, error) {
	if s.mxErr != nil {
		return nil, s.mxErr
	}
	if s.mxPresent {
		return []*net.MX{{Host: "mail.example.com.", Pref: 10}}, nil
	}
	return nil, nxdomainErr()
}

func (s *stubResolver) LookupNS(_ context.Context, _ string) ([]*net.NS, error) {
	if s.nsPresent {
		return []*net.NS{{Host: "ns1.example.com."}}, nil
	}
	return nil, nxdomainErr()
}

func (s *stubResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	if err, ok := s.txtErr[name]; ok {
		return nil, err
	}
	return s.txt[name], nil
}

// The classifier is the whole fix in miniature: only NXDOMAIN/NODATA
// counts as absence; SERVFAIL, timeouts, and transport errors are
// unknown and must never read as "record missing".
func TestClassifyLookup(t *testing.T) {
	cases := []struct {
		name string
		err  error
		n    int
		want lookupVerdict
	}{
		{"records present", nil, 2, verdictPresent},
		{"empty success is absence", nil, 0, verdictAbsent},
		{"nxdomain is absence", nxdomainErr(), 0, verdictAbsent},
		{"no such host string without flag is absence",
			&net.DNSError{Err: "no such host", Name: "example.com"}, 0, verdictAbsent},
		{"servfail is unknown", servfailErr(), 0, verdictUnknown},
		{"timeout is unknown", timeoutErr(), 0, verdictUnknown},
		{"wrapped deadline is unknown", context.DeadlineExceeded, 0, verdictUnknown},
		{"wrapped deadline is unknown", fmt.Errorf("lookup: %w", context.DeadlineExceeded), 0, verdictUnknown},
		{"canceled context is unknown", context.Canceled, 0, verdictUnknown},
		{"wrapped canceled is unknown", fmt.Errorf("lookup: %w", context.Canceled), 0, verdictUnknown},
		{"transport error is unknown", errors.New("dial udp 8.8.8.8:53: connection refused"), 0, verdictUnknown},
		{"nxdomain with records still absent", nxdomainErr(), 0, verdictAbsent},
		{"other dns error is unknown", &net.DNSError{Err: "server misbehaving", Name: "example.com"}, 0, verdictUnknown},
	}
	for _, tc := range cases {
		if got := classifyLookup(tc.err, tc.n); got != tc.want {
			t.Errorf("%s: classifyLookup = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func runStub(t *testing.T, stub *stubResolver) scanner.StageResult {
	t.Helper()
	s := &Scanner{resolver: stub}
	sc := &scanner.ScanContext{
		Target: &scanner.ValidatedTarget{Raw: "https://example.com", Host: "example.com"},
		Config: models.ScanConfig{},
	}
	res, err := s.Run(context.Background(), sc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return res
}

func hasFinding(res scanner.StageResult, id string) bool {
	for _, f := range res.Findings {
		if f.ID == id {
			return true
		}
	}
	return false
}

func findingByID(res scanner.StageResult, id string) *models.Finding {
	for i := range res.Findings {
		if res.Findings[i].ID == id {
			return &res.Findings[i]
		}
	}
	return nil
}

func warningsJoin(res scanner.StageResult) string {
	return strings.Join(res.Warnings, "\n")
}

// DMARC: genuine NXDOMAIN at _dmarc with MX present fires the missing
// finding exactly as before (absence path unchanged); SERVFAIL and
// timeout suppress it and warn instead (the field bug: Mediums/Lows
// emitted while the lookup itself failed).
func TestRunDMARCErrorVsAbsence(t *testing.T) {
	base := func() *stubResolver {
		return &stubResolver{
			txt:       map[string][]string{"example.com": {"v=spf1 -all"}},
			txtErr:    map[string]error{},
			mxPresent: true,
		}
	}

	t.Run("nxdomain fires missing finding unchanged", func(t *testing.T) {
		stub := base()
		stub.txtErr["_dmarc.example.com"] = nxdomainErr()
		res := runStub(t, stub)
		if !hasFinding(res, "dns-dmarc-missing") {
			t.Fatalf("want dns-dmarc-missing on NXDOMAIN, findings: %+v", res.Findings)
		}
		if hasFinding(res, "dns-dmarc-absent") {
			t.Fatalf("MX-present absence must not emit dns-dmarc-absent: %+v", res.Findings)
		}
		for _, f := range res.Findings {
			if f.ID == "dns-dmarc-missing" && (f.Severity != models.SeverityLow ||
				f.Title != "No DMARC record for example.com") {
				t.Fatalf("absence path changed: %+v", f)
			}
		}
	})

	for name, lookupErr := range map[string]error{
		"servfail":  servfailErr(),
		"timeout":   timeoutErr(),
		"transport": errors.New("dial udp: i/o timeout"),
	} {
		t.Run(name+" suppresses finding and warns", func(t *testing.T) {
			stub := base()
			stub.txtErr["_dmarc.example.com"] = lookupErr
			res := runStub(t, stub)
			if hasFinding(res, "dns-dmarc-missing") || hasFinding(res, "dns-dmarc-absent") {
				t.Fatalf("%s: DMARC finding fired on lookup error: %+v", name, res.Findings)
			}
			if !strings.Contains(warningsJoin(res), "DMARC lookup failed") {
				t.Fatalf("%s: want DMARC warning, got %q", name, res.Warnings)
			}
		})
	}
}

// SPF is derived from the apex TXT lookup: NXDOMAIN there (with MX
// present) is genuine absence and fires as before; a failed TXT
// lookup is unknown — no finding, explicit warning.
func TestRunSPFErrorVsAbsence(t *testing.T) {
	base := func() *stubResolver {
		return &stubResolver{
			txt:       map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=reject"}},
			txtErr:    map[string]error{},
			mxPresent: true,
		}
	}

	t.Run("nxdomain fires missing finding unchanged", func(t *testing.T) {
		stub := base()
		stub.txtErr["example.com"] = nxdomainErr()
		res := runStub(t, stub)
		if !hasFinding(res, "dns-spf-missing") {
			t.Fatalf("want dns-spf-missing on NXDOMAIN, findings: %+v", res.Findings)
		}
		for _, f := range res.Findings {
			if f.ID == "dns-spf-missing" && (f.Severity != models.SeverityMedium ||
				f.Title != "No SPF record for example.com") {
				t.Fatalf("absence path changed: %+v", f)
			}
		}
	})

	for name, lookupErr := range map[string]error{
		"servfail":  servfailErr(),
		"timeout":   timeoutErr(),
		"transport": errors.New("dial udp 8.8.8.8:53: connection refused"),
		"canceled":  fmt.Errorf("lookup example.com: %w", context.Canceled),
	} {
		t.Run(name+" suppresses finding and warns", func(t *testing.T) {
			stub := base()
			stub.txtErr["example.com"] = lookupErr
			res := runStub(t, stub)
			if hasFinding(res, "dns-spf-missing") {
				t.Fatalf("%s: SPF missing fired on lookup error: %+v", name, res.Findings)
			}
			if !strings.Contains(warningsJoin(res), "SPF unknown") {
				t.Fatalf("%s: want SPF unknown warning, got %q", name, res.Warnings)
			}
		})
	}
}

// NS host present but its A lookup fails: the AXFR probe skips that NS
// cleanly (no panic, no fabricated finding) and SPF/DMARC still work.
func TestRunNSResolveFailureSkipsAXFR(t *testing.T) {
	stub := &stubResolver{
		txt: map[string][]string{
			"example.com":        {"v=spf1 -all"},
			"_dmarc.example.com": {"v=DMARC1; p=reject"},
		},
		txtErr:    map[string]error{},
		mxPresent: true,
		nsPresent: true,
		nsIPErr:   true,
	}
	res := runStub(t, stub)
	if !hasFinding(res, "dns-ns-records") {
		t.Fatalf("NS finding missing: %+v", res.Findings)
	}
	for _, f := range res.Findings {
		if strings.HasPrefix(f.ID, "dns-axfr-") {
			t.Fatalf("AXFR finding fabricated when NS resolution failed: %+v", f)
		}
	}
}

// Successful empty TXT response (err nil, zero records): like NODATA,
// it is genuine absence — the missing-record findings still fire.
func TestRunEmptySuccessIsAbsence(t *testing.T) {
	stub := &stubResolver{
		txt:       map[string][]string{},
		txtErr:    map[string]error{},
		mxPresent: true,
	}
	res := runStub(t, stub)
	if !hasFinding(res, "dns-spf-missing") {
		t.Fatalf("empty TXT success (no SPF) must fire dns-spf-missing: %+v", res.Findings)
	}
	if !hasFinding(res, "dns-dmarc-missing") {
		t.Fatalf("empty TXT success (no DMARC) must fire dns-dmarc-missing: %+v", res.Findings)
	}
	if w := warningsJoin(res); strings.Contains(w, "unknown") {
		t.Fatalf("empty success is absence, not unknown: %q", res.Warnings)
	}
}

// MX lookup failures: unknown (SERVFAIL/timeout/transport) warns and
// never silently presents as "no mail infrastructure"; a genuine
// NXDOMAIN/NODATA answer stays silent as before.
func TestRunMXLookupFailureClassification(t *testing.T) {
	presentTXT := map[string][]string{
		"example.com":        {"v=spf1 -all"},
		"_dmarc.example.com": {"v=DMARC1; p=reject"},
	}

	t.Run("servfail warns and suppresses absence findings", func(t *testing.T) {
		stub := &stubResolver{
			txt:       presentTXT,
			txtErr:    map[string]error{},
			mxErr:     servfailErr(),
			mxPresent: false,
		}
		res := runStub(t, stub)
		if !strings.Contains(warningsJoin(res), "MX lookup failed") {
			t.Fatalf("want MX lookup failure warning, got %q", res.Warnings)
		}
		if hasFinding(res, "dns-spf-missing") || hasFinding(res, "dns-dmarc-missing") || hasFinding(res, "dns-dmarc-absent") {
			t.Fatalf("MX unknown must not produce absence findings: %+v", res.Findings)
		}
	})

	t.Run("timeout warns", func(t *testing.T) {
		stub := &stubResolver{
			txt:       presentTXT,
			txtErr:    map[string]error{},
			mxErr:     timeoutErr(),
			mxPresent: false,
		}
		res := runStub(t, stub)
		if !strings.Contains(warningsJoin(res), "MX lookup failed") {
			t.Fatalf("want MX lookup failure warning, got %q", res.Warnings)
		}
	})

	t.Run("nxdomain is quiet and keeps absence contract", func(t *testing.T) {
		stub := &stubResolver{
			txt: map[string][]string{
				"example.com":        {"v=spf1 -all"},
				"_dmarc.example.com": {}, // answered empty → absence
			},
			txtErr:    map[string]error{},
			mxPresent: false,
		}
		res := runStub(t, stub)
		if strings.Contains(warningsJoin(res), "MX lookup failed") {
			t.Fatalf("NXDOMAIN MX must not warn as unknown: %q", res.Warnings)
		}
		if !hasFinding(res, "dns-dmarc-absent") {
			t.Fatalf("DMARC absent finding must fire with genuine MX NXDOMAIN: %+v", res.Findings)
		}
		if hasFinding(res, "dns-dmarc-missing") {
			t.Fatalf("genuine MX NXDOMAIN must not emit dns-dmarc-missing: %+v", res.Findings)
		}
		f := findingByID(res, "dns-dmarc-absent")
		if f == nil || f.Title != "No DMARC record for example.com" ||
			f.Severity != models.SeverityInfo || f.Confidence != models.ConfidenceHigh ||
			f.Evidence.Location != "DNS TXT (DMARC)" ||
			f.Evidence.Observed != "no TXT at _dmarc.example.com" {
			t.Fatalf("genuine MX-absence finding contract changed: %+v", f)
		}
	})

	t.Run("SPF unknown still warns with IP-only gate (no MX)", func(t *testing.T) {
		stub := &stubResolver{
			txt:       map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=reject"}},
			txtErr:    map[string]error{"example.com": servfailErr()},
			mxPresent: false,
		}
		res := runStub(t, stub)
		if hasFinding(res, "dns-spf-missing") {
			t.Fatalf("SPF missing fired on unknown TXT lookup: %+v", res.Findings)
		}
		if !strings.Contains(warningsJoin(res), "SPF unknown") {
			t.Fatalf("want SPF unknown warning, got %q", res.Warnings)
		}
	})
}

// Answered records with no SPF (other TXT present) remain genuine
// absence — the finding fires exactly as before.
func TestRunSPFAnsweredWithoutRecordFires(t *testing.T) {
	stub := &stubResolver{
		txt: map[string][]string{
			"example.com":        {"google-site-verification=abc"},
			"_dmarc.example.com": {"v=DMARC1; p=reject"},
		},
		txtErr:    map[string]error{},
		mxPresent: true,
	}
	res := runStub(t, stub)
	if !hasFinding(res, "dns-spf-missing") {
		t.Fatalf("want dns-spf-missing when TXT answered without SPF, findings: %+v", res.Findings)
	}
}

// Genuine DMARC absence with an unknown MX lookup must not infer MX
// absence from the empty mxHosts slice: preserve the MX warning and
// emit neither DMARC absence finding.
func TestRunMXUnknownWithDMARCAbsenceSuppressesAbsenceFindings(t *testing.T) {
	mxFailures := map[string]error{
		"servfail":  servfailErr(),
		"timeout":   timeoutErr(),
		"transport": errors.New("dial udp 8.8.8.8:53: connection refused"),
	}
	dmarcAbsence := map[string]func(*stubResolver){
		"nxdomain": func(s *stubResolver) { s.txtErr["_dmarc.example.com"] = nxdomainErr() },
		"empty success": func(s *stubResolver) {
			s.txt["_dmarc.example.com"] = []string{}
		},
	}

	for mxName, mxErr := range mxFailures {
		for dmarcName, makeDMARCAbsent := range dmarcAbsence {
			t.Run(mxName+"/"+dmarcName, func(t *testing.T) {
				stub := &stubResolver{
					txt:       map[string][]string{"example.com": {"v=spf1 -all"}},
					txtErr:    map[string]error{},
					mxErr:     mxErr,
					mxPresent: false,
				}
				makeDMARCAbsent(stub)
				res := runStub(t, stub)
				warn := warningsJoin(res)
				if !strings.Contains(warn, "MX lookup failed") {
					t.Fatalf("want MX lookup warning preserved, got %q", res.Warnings)
				}
				if strings.Contains(warn, "DMARC lookup failed") {
					t.Fatalf("genuine DMARC absence must not warn as unknown: %q", res.Warnings)
				}
				if hasFinding(res, "dns-dmarc-missing") || hasFinding(res, "dns-dmarc-absent") {
					t.Fatalf("unknown MX must suppress both DMARC absence findings: %+v", res.Findings)
				}
				if hasFinding(res, "dns-mx-records") {
					t.Fatalf("failed MX lookup must not emit an MX records finding: %+v", res.Findings)
				}
				for _, f := range res.Findings {
					claim := strings.ToLower(f.Title + " " + f.Description)
					if strings.Contains(claim, "no mx records") || strings.Contains(claim, "mx records do not exist") {
						t.Fatalf("unsupported confirmed MX-absence claim in finding %s: %+v", f.ID, f)
					}
				}
			})
		}
	}
}

// DMARC presence remains valid and reportable even when MX lookup failed.
func TestRunDMARCPresentWithMXUnknownStillReportsRecord(t *testing.T) {
	mxFailures := map[string]error{
		"servfail":  servfailErr(),
		"timeout":   timeoutErr(),
		"transport": errors.New("dial udp 8.8.8.8:53: connection refused"),
	}

	for name, mxErr := range mxFailures {
		t.Run(name, func(t *testing.T) {
			stub := &stubResolver{
				txt: map[string][]string{
					"example.com":        {"v=spf1 -all"},
					"_dmarc.example.com": {"v=DMARC1; p=reject"},
				},
				txtErr:    map[string]error{},
				mxErr:     mxErr,
				mxPresent: false,
			}
			res := runStub(t, stub)
			if !strings.Contains(warningsJoin(res), "MX lookup failed") {
				t.Fatalf("want MX lookup warning preserved, got %q", res.Warnings)
			}
			if !hasFinding(res, "dns-dmarc-record") {
				t.Fatalf("DMARC presence must still be reported when MX is unknown: %+v", res.Findings)
			}
			if hasFinding(res, "dns-dmarc-missing") || hasFinding(res, "dns-dmarc-absent") {
				t.Fatalf("DMARC present must not emit absence findings: %+v", res.Findings)
			}
			f := findingByID(res, "dns-dmarc-record")
			if f == nil || f.Title != "DMARC record for example.com" ||
				f.Severity != models.SeverityInfo ||
				f.Evidence.Location != "DNS TXT (DMARC)" ||
				f.Evidence.Observed != "v=DMARC1; p=reject" {
				t.Fatalf("DMARC record contract changed: %+v", f)
			}
		})
	}
}

// All-present happy path: no missing findings, no error warnings.
func TestRunAllPresentNoMissingNoUnknownWarnings(t *testing.T) {
	stub := &stubResolver{
		txt: map[string][]string{
			"example.com":        {"v=spf1 -all"},
			"_dmarc.example.com": {"v=DMARC1; p=reject"},
		},
		txtErr:    map[string]error{},
		mxPresent: true,
	}
	res := runStub(t, stub)
	if hasFinding(res, "dns-spf-missing") || hasFinding(res, "dns-dmarc-missing") || hasFinding(res, "dns-dmarc-absent") {
		t.Fatalf("missing finding fired with all records present: %+v", res.Findings)
	}
	if !hasFinding(res, "dns-spf-present") || !hasFinding(res, "dns-dmarc-record") {
		t.Fatalf("want present findings, got: %+v", res.Findings)
	}
	if w := warningsJoin(res); strings.Contains(w, "unknown") || strings.Contains(w, "lookup failed") {
		t.Fatalf("unexpected error warnings on happy path: %q", res.Warnings)
	}
}
