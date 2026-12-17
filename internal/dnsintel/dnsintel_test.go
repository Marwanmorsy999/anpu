package dnsintel

import (
	"context"
	"errors"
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
	txt       map[string][]string
	txtErr    map[string]error
	mxErr     error
	mxPresent bool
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

func (s *stubResolver) LookupIP(_ context.Context, _, _ string) ([]net.IP, error) {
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
		{"transport error is unknown", errors.New("dial udp 8.8.8.8:53: connection refused"), 0, verdictUnknown},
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
		"servfail": servfailErr(),
		"timeout":  timeoutErr(),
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
