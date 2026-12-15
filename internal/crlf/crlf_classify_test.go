package crlf

import (
	"net/http"
	"regexp"
	"testing"

	"github.com/Marwanmorsy999/anpu/internal/evidence"
)

// TestCRLFCorroboratedMatrix pins the wrapper truth table: every leg
// is necessary. Unlike SSTI there is no stricter-than-shared
// threshold — the matrix sends exactly two probes, so the shared
// evidence.Corroborated ≥2 threshold already requires both splits.
func TestCRLFCorroboratedMatrix(t *testing.T) {
	cases := []struct {
		name string
		legs evidence.Legs
		want bool
	}{
		{"all legs hold at exactly 2", evidence.Legs{BaselineOK: true, DistinctSignals: 2, ControlAttempted: true, ControlClean: true}, true},
		{"exactly 1 split", evidence.Legs{BaselineOK: true, DistinctSignals: 1, ControlAttempted: true, ControlClean: true}, false},
		{"0 splits", evidence.Legs{BaselineOK: true, DistinctSignals: 0, ControlAttempted: true, ControlClean: true}, false},
		{"baseline not OK (marker absent or probe header in baseline)", evidence.Legs{BaselineOK: false, DistinctSignals: 2, ControlAttempted: true, ControlClean: true}, false},
		{"control not attempted", evidence.Legs{BaselineOK: true, DistinctSignals: 2, ControlAttempted: false, ControlClean: true}, false},
		{"control not clean (probe header in control response)", evidence.Legs{BaselineOK: true, DistinctSignals: 2, ControlAttempted: true, ControlClean: false}, false},
		{"control not attempted and not clean", evidence.Legs{BaselineOK: true, DistinctSignals: 2, ControlAttempted: false, ControlClean: false}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := crlfCorroborated(tc.legs); got != tc.want {
				t.Fatalf("crlfCorroborated(%+v) = %v, want %v", tc.legs, got, tc.want)
			}
			// The CRLF wrapper is exactly the shared predicate (no
			// stricter threshold at a 2-probe matrix): pin the
			// equivalence so any future tightening is deliberate.
			if got := evidence.Corroborated(tc.legs); got != tc.want {
				t.Fatalf("evidence.Corroborated(%+v) = %v, want %v (CRLF wrapper must track the shared predicate)", tc.legs, got, tc.want)
			}
		})
	}
}

var (
	farmNonceRe = regexp.MustCompile(`^[0-9a-f]{16}$`)
	farmNameRe  = regexp.MustCompile(`^X-ANPU-[0-9a-f]{16}$`)
)

// TestBuildCRLFProbesInvariants: every generated matrix has 2 probes
// plus a control, all distinct, name/value nonces token-safe hex,
// and each value is exactly marker + CRLF + "Name: nonce".
func TestBuildCRLFProbesInvariants(t *testing.T) {
	const marker = "anpu-crlf-12345"
	for iter := 0; iter < 100; iter++ {
		probes, control := buildCRLFProbes(marker)
		if len(probes) != 2 {
			t.Fatalf("iter %d: probes = %d, want 2", iter, len(probes))
		}
		seen := map[string]bool{}
		for _, p := range append(append([]crlfProbe{}, probes...), control) {
			if !farmNonceRe.MatchString(p.Nonce) {
				t.Fatalf("iter %d: nonce %q not 16-char lowercase hex", iter, p.Nonce)
			}
			if !farmNameRe.MatchString(p.HeaderName) {
				t.Fatalf("iter %d: header name %q shape wrong", iter, p.HeaderName)
			}
			if p.HeaderName != "X-ANPU-"+p.Nonce {
				t.Fatalf("iter %d: name %q must embed nonce %q", iter, p.HeaderName, p.Nonce)
			}
			wantValue := marker + "\r\n" + p.HeaderName + ": " + p.Nonce
			if p.Value != wantValue {
				t.Fatalf("iter %d: value = %q, want %q", iter, p.Value, wantValue)
			}
			if seen[p.Nonce] || seen[p.HeaderName] || seen[p.Value] {
				t.Fatalf("iter %d: duplicate nonce/name/value %q", iter, p.Nonce)
			}
			seen[p.Nonce] = true
			seen[p.HeaderName] = true
			seen[p.Value] = true
		}
	}
}

func TestCRLFProbeSplit(t *testing.T) {
	p := crlfProbe{HeaderName: "X-ANPU-0123456789abcdef", Nonce: "0123456789abcdef", Value: "m\r\nX-ANPU-0123456789abcdef: 0123456789abcdef"}
	cases := []struct {
		name    string
		headers http.Header
		want    bool
	}{
		{"exact name and value", http.Header{"X-ANPU-0123456789abcdef": {"0123456789abcdef"}}, true},
		{"canonicalised name case", http.Header{"X-Anpu-0123456789abcdef": {"0123456789abcdef"}}, true},
		{"lowercase name case", http.Header{"x-anpu-0123456789abcdef": {"0123456789abcdef"}}, true},
		{"mixed-case name case", http.Header{"x-aNpU-0123456789abcdef": {"0123456789abcdef"}}, true},
		{"value whitespace trimmed (header parsing)", http.Header{"X-Anpu-0123456789abcdef": {"  0123456789abcdef "}}, true},
		{"second value matches", http.Header{"X-Anpu-0123456789abcdef": {"other", "0123456789abcdef"}}, true},
		{"wrong value", http.Header{"X-Anpu-0123456789abcdef": {"ffffffffffffffff"}}, false},
		{"right value wrong name", http.Header{"X-Other-0123456789abcdef": {"0123456789abcdef"}}, false},
		{"nonce substring of value is not exact", http.Header{"X-Anpu-0123456789abcdef": {"x0123456789abcdef"}}, false},
		{"no such header", http.Header{"Content-Type": {"text/html"}}, false},
		{"empty header map", http.Header{}, false},
		{"nil header map", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := crlfProbeSplit(tc.headers, p); got != tc.want {
				t.Fatalf("split(%v) = %v, want %v", tc.headers, got, tc.want)
			}
		})
	}
	// Zero-value probe never splits (guards the empty-name/value trap).
	if crlfProbeSplit(http.Header{"X-Anpu-": {""}}, crlfProbe{}) {
		t.Fatal("zero-value probe must not split")
	}
}

func TestFirstProbeHeaderIn(t *testing.T) {
	probes, _ := buildCRLFProbes("anpu-crlf-999")
	h := http.Header{}
	h.Set(probes[1].HeaderName, probes[1].Nonce)
	if got := firstProbeHeaderIn(h, probes); got != probes[1].HeaderName {
		t.Fatalf("firstProbeHeaderIn = %q, want second probe %q", got, probes[1].HeaderName)
	}
	// Both present: slice order wins.
	h.Set(probes[0].HeaderName, probes[0].Nonce)
	if got := firstProbeHeaderIn(h, probes); got != probes[0].HeaderName {
		t.Fatalf("firstProbeHeaderIn both = %q, want first probe %q", got, probes[0].HeaderName)
	}
	// Probe-shaped header with a wrong nonce is not contamination:
	// the baseline/control legs key on exact name+nonce.
	wrong := http.Header{"X-ANPU-deadbeefdeadbeef": {"deadbeefdeadbeef"}}
	if got := firstProbeHeaderIn(wrong, probes); got != "" {
		t.Fatalf("wrong-nonce header must not count, got %q", got)
	}
	if got := firstProbeHeaderIn(nil, probes); got != "" {
		t.Fatalf("nil headers must not count, got %q", got)
	}
}

func TestCRLFParamPriority(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"http://127.0.0.1/x?z=1&q=2", "q"},
		{"http://127.0.0.1/x?b=2&a=1", "a"},
		{"http://127.0.0.1/x?next=n&q=2", "q"},
		{"http://127.0.0.1/x?next=n&search=s", "search"},
		{"http://127.0.0.1/x?Q=upper&z=1", "Q"},
		{"http://127.0.0.1/x", ""},
		{"://bad url", ""},
	}
	for _, tc := range cases {
		if got := crlfParam(tc.raw); got != tc.want {
			t.Fatalf("crlfParam(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}
