package ssti

import (
	"strconv"
	"strings"
	"testing"

	"github.com/Marwanmorsy999/anpu/internal/evidence"
)

// TestSSTICorroboratedMatrix pins the wrapper truth table: every leg
// is necessary, and the SSTI threshold (≥3) is strictly stronger than
// the shared evidence.Corroborated threshold (≥2) — the distinct=2
// case is corroborated by the shared predicate yet must not confirm
// here (it is a candidate).
func TestSSTICorroboratedMatrix(t *testing.T) {
	cases := []struct {
		name   string
		legs   evidence.Legs
		want   bool
		shared bool // evidence.Corroborated outcome, for the stricter-than-shared pins
	}{
		{"all legs hold at exactly 3", evidence.Legs{BaselineOK: true, DistinctSignals: 3, ControlAttempted: true, ControlClean: true}, true, true},
		{"all legs hold at 6", evidence.Legs{BaselineOK: true, DistinctSignals: 6, ControlAttempted: true, ControlClean: true}, true, true},
		{"exactly 2 evaluated: shared yes, SSTI no", evidence.Legs{BaselineOK: true, DistinctSignals: 2, ControlAttempted: true, ControlClean: true}, false, true},
		{"1 evaluated", evidence.Legs{BaselineOK: true, DistinctSignals: 1, ControlAttempted: true, ControlClean: true}, false, false},
		{"0 evaluated", evidence.Legs{BaselineOK: true, DistinctSignals: 0, ControlAttempted: true, ControlClean: true}, false, false},
		{"baseline not OK (marker absent or product in baseline)", evidence.Legs{BaselineOK: false, DistinctSignals: 6, ControlAttempted: true, ControlClean: true}, false, false},
		{"control not attempted", evidence.Legs{BaselineOK: true, DistinctSignals: 6, ControlAttempted: false, ControlClean: true}, false, false},
		{"control not clean (probe product in control response)", evidence.Legs{BaselineOK: true, DistinctSignals: 6, ControlAttempted: true, ControlClean: false}, false, false},
		{"control not attempted and not clean", evidence.Legs{BaselineOK: true, DistinctSignals: 3, ControlAttempted: false, ControlClean: false}, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := sstiCorroborated(tc.legs); got != tc.want {
				t.Fatalf("sstiCorroborated(%+v) = %v, want %v", tc.legs, got, tc.want)
			}
			if got := evidence.Corroborated(tc.legs); got != tc.shared {
				t.Fatalf("evidence.Corroborated(%+v) = %v, want %v (stricter-than-shared pin)", tc.legs, got, tc.shared)
			}
			if tc.want && !tc.shared {
				t.Fatalf("SSTI confirmation must imply shared corroboration: %+v", tc.legs)
			}
		})
	}
}

// TestBuildMathProbesInvariants: every generated matrix has 3 brace +
// 3 dollar probes and a brace control, 5-digit operands, correct
// products, and hashing-distinct products/expressions with no
// substring collisions.
func TestBuildMathProbesInvariants(t *testing.T) {
	for iter := 0; iter < 100; iter++ {
		probes, control := buildMathProbes()
		if len(probes) != 6 {
			t.Fatalf("iter %d: probes = %d, want 6", iter, len(probes))
		}
		families := map[string]int{}
		seen := map[string]bool{}
		all := append(append([]sstiProbe{}, probes...), control)
		for _, p := range all {
			families[p.Family]++
			if seen[p.Product] {
				t.Fatalf("iter %d: duplicate product %s", iter, p.Product)
			}
			if seen[p.Expression] {
				t.Fatalf("iter %d: duplicate expression %s", iter, p.Expression)
			}
			seen[p.Product] = true
			seen[p.Expression] = true
			a, b, product := parseMathProbe(t, iter, p)
			if a < sstiOperandMin || a > sstiOperandMax || b < sstiOperandMin || b > sstiOperandMax {
				t.Fatalf("iter %d: operands not 5-digit: %d*%d", iter, a, b)
			}
			if got := strconv.FormatInt(a*b, 10); got != product {
				t.Fatalf("iter %d: product %s != %d*%d=%s", iter, p.Product, a, b, got)
			}
			// No product inside any other expression/product.
			for _, other := range all {
				if other.Expression == p.Expression {
					continue
				}
				if strings.Contains(other.Expression, p.Product) {
					t.Fatalf("iter %d: product %s inside expression %s", iter, p.Product, other.Expression)
				}
				if other.Product != p.Product && strings.Contains(other.Product, p.Product) {
					t.Fatalf("iter %d: product %s substring of %s", iter, p.Product, other.Product)
				}
			}
		}
		if families["brace"] != 4 || families["dollar"] != 3 {
			t.Fatalf("iter %d: families = %v, want 4 brace (3 probes + control) + 3 dollar", iter, families)
		}
		if control.Family != "brace" || !strings.HasPrefix(control.Expression, "{{") {
			t.Fatalf("iter %d: control must be brace family, got %+v", iter, control)
		}
		probeFamilies := map[string]int{}
		for _, p := range probes {
			probeFamilies[p.Family]++
		}
		if probeFamilies["brace"] != 3 || probeFamilies["dollar"] != 3 {
			t.Fatalf("iter %d: probe families = %v, want 3+3", iter, probeFamilies)
		}
	}
}

func parseMathProbe(t *testing.T, iter int, p sstiProbe) (a, b int64, product string) {
	t.Helper()
	var expr string
	switch p.Family {
	case "brace":
		if !strings.HasPrefix(p.Expression, "{{") || !strings.HasSuffix(p.Expression, "}}") {
			t.Fatalf("iter %d: brace expression shape %q", iter, p.Expression)
		}
		expr = strings.TrimSuffix(strings.TrimPrefix(p.Expression, "{{"), "}}")
	case "dollar":
		if !strings.HasPrefix(p.Expression, "${") || !strings.HasSuffix(p.Expression, "}") || strings.HasSuffix(p.Expression, "}}") {
			t.Fatalf("iter %d: dollar expression shape %q", iter, p.Expression)
		}
		expr = strings.TrimSuffix(strings.TrimPrefix(p.Expression, "${"), "}")
	default:
		t.Fatalf("iter %d: unknown family %q", iter, p.Family)
	}
	parts := strings.Split(expr, "*")
	if len(parts) != 2 {
		t.Fatalf("iter %d: expression %q is not a*b", iter, p.Expression)
	}
	av, err1 := strconv.ParseInt(parts[0], 10, 64)
	bv, err2 := strconv.ParseInt(parts[1], 10, 64)
	if err1 != nil || err2 != nil {
		t.Fatalf("iter %d: unparsable operands in %q", iter, p.Expression)
	}
	return av, bv, p.Product
}

func TestSSTIProbeEvaluated(t *testing.T) {
	p := sstiProbe{Family: "brace", Expression: "{{12345*67890}}", Product: "838102050"}
	cases := []struct {
		name string
		body string
		want bool
	}{
		{"product present raw absent", "<p>result 838102050</p>", true},
		{"raw reflected verbatim", "<p>{{12345*67890}}</p>", false},
		{"both product and raw present", "<p>{{12345*67890}} 838102050</p>", false},
		{"product absent", "<p>hello</p>", false},
		{"empty body (transport failure)", "", false},
		{"different product present", "<p>838102051</p>", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := sstiProbeEvaluated(tc.body, p); got != tc.want {
				t.Fatalf("evaluated(%q) = %v, want %v", tc.body, got, tc.want)
			}
		})
	}
	// Zero-value probe never evaluates (guards the empty-product
	// contains-everything trap).
	if sstiProbeEvaluated("anything", sstiProbe{}) {
		t.Fatal("zero-value probe must not evaluate")
	}
}

func TestContainsAnyProduct(t *testing.T) {
	if got := containsAnyProduct("a 111 b 222", []string{"333", "222", "111"}); got != "222" {
		t.Fatalf("first-in-slice-order = %q, want 222", got)
	}
	if got := containsAnyProduct("plain", []string{"111", "222"}); got != "" {
		t.Fatalf("absent = %q, want empty", got)
	}
	if got := containsAnyProduct("plain", []string{"", "111"}); got != "" {
		t.Fatalf("empty product must never match, got %q", got)
	}
}

func TestSSTIParamPriority(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"http://127.0.0.1/x?z=1&q=2", "q"},
		{"http://127.0.0.1/x?b=2&a=1", "a"},
		{"http://127.0.0.1/x?template=t&name=n", "template"},
		{"http://127.0.0.1/x?name=n&template=t", "template"},
		{"http://127.0.0.1/x?Q=upper&z=1", "Q"},
		{"http://127.0.0.1/x", ""},
		{"://bad url", ""},
	}
	for _, tc := range cases {
		if got := sstiParam(tc.raw); got != tc.want {
			t.Fatalf("sstiParam(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}
