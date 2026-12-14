// Package ssti — ssti_classify.go: math-probe generation, the pure
// probe-evaluation predicate, and the SSTI-specific corroboration
// wrapper for the contract documented in scanner.go.
//
// Probe operands are per-run random 5-digit × 5-digit integer pairs
// (crypto/rand), normalised so every product is distinct, no product
// string is a substring of any expression or of another product, and
// the control product differs from every probe product. A 9–10 digit
// product is collision-safe against page content in a way the classic
// fixed 7*7 → 49 probe is not: a static page containing the exact
// random product by coincidence is negligible, and the baseline leg
// (probe products absent from the baseline response) is checked
// regardless.
//
// Family coverage (deviation from a single mixed 3-probe matrix,
// documented in scanner.go): three probes per syntax family —
// {{a*b}} ×3 and ${a*b} ×3. Real template engines implement one
// family, not both, so a mixed 2+1 matrix could never reach three
// evaluated probes on a single-family engine; 3-per-family is the
// smallest fixed matrix that lets either family confirm on its own
// while a both-families engine confirms with six.
package ssti

import (
	cryptorand "crypto/rand"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"

	"github.com/Marwanmorsy999/anpu/internal/evidence"
)

// sstiProbe is one benign integer-multiplication probe. Expression is
// the exact value sent in the parameter; Product is its decimal
// rendering; Family is "brace" ({{…}}) or "dollar" (${…}).
type sstiProbe struct {
	Family     string
	Expression string
	Product    string
}

// sstiOperandRange is the inclusive 5-digit operand span.
const (
	sstiOperandMin = 10000
	sstiOperandMax = 99999
)

// sstiProbesPerFamily is the number of distinct arithmetic probes sent
// per syntax family (see the package comment above).
const sstiProbesPerFamily = 3

// randomOperand returns a uniform-enough 5-digit integer from
// crypto/rand. Modulo bias over 90000 values from a 32-bit draw is
// negligible for probe uniqueness (distinctness is enforced
// explicitly in buildMathProbes); the draw failing is not a realistic
// runtime path, and the time-based fallback keeps the scanner
// fail-soft (warn-and-skip overall) rather than fabricating operands.
func randomOperand() int64 {
	var b [4]byte
	if _, err := cryptorand.Read(b[:]); err == nil {
		n := binary.LittleEndian.Uint32(b[:])
		return int64(sstiOperandMin) + int64(n%uint32(sstiOperandMax-sstiOperandMin+1))
	}
	return int64(sstiOperandMin) + (nextFallbackNonce() % int64(sstiOperandMax-sstiOperandMin+1))
}

// nextFallbackNonce is a tiny monotonic counter used only if
// crypto/rand fails (see randomOperand). Sequential use only, like
// the evidence.Fetcher that drives these probes.
var fallbackNonce int64

func nextFallbackNonce() int64 {
	fallbackNonce++
	return fallbackNonce * 2654435761
}

// buildMathProbes generates the per-parameter probe matrix: three
// brace-family and three dollar-family probes plus one brace-family
// control expression ({{a*b}} pattern, distinct operands/product),
// mirroring the user-specified control shape. All seven products are
// pairwise distinct and none is a substring of any expression or of
// another product, so a product appearing in a response can only have
// come from evaluation of its own expression (or from planted page
// content, which the baseline/control legs then catch).
func buildMathProbes() (probes []sstiProbe, control sstiProbe) {
	used := map[string]bool{}
	add := func(family string) sstiProbe {
		for {
			a := randomOperand()
			b := randomOperand()
			product := strconv.FormatInt(a*b, 10)
			var expr string
			if family == "dollar" {
				expr = fmt.Sprintf("${%d*%d}", a, b)
			} else {
				expr = fmt.Sprintf("{{%d*%d}}", a, b)
			}
			if used[product] || used[expr] {
				continue
			}
			// No product may hide inside another expression or
			// product (substring collisions would let one probe's
			// response satisfy another probe's evaluation check).
			collision := false
			for key := range used {
				if strings.Contains(key, product) || strings.Contains(product, key) || strings.Contains(expr, key) {
					// used holds products and expressions alike;
					// a prior product inside this expression (or
					// vice versa) would be a substring collision.
					// Prior expressions contain no 9+ digit runs
					// (operands are 5 digits, separators break
					// runs), so this is a belt-and-braces check.
					collision = true
					break
				}
			}
			if collision {
				continue
			}
			used[product] = true
			used[expr] = true
			return sstiProbe{Family: family, Expression: expr, Product: product}
		}
	}
	for i := 0; i < sstiProbesPerFamily; i++ {
		probes = append(probes, add("brace"))
	}
	for i := 0; i < sstiProbesPerFamily; i++ {
		probes = append(probes, add("dollar"))
	}
	control = add("brace")
	return probes, control
}

// sstiProbeEvaluated reports whether a probe response proves
// evaluation: the computed product is present AND the raw expression
// is absent verbatim. Raw reflection (expression echoed unchanged),
// a static product number that is not this probe's product, and an
// empty/transport-failed body (empty body contains nothing) all fail.
func sstiProbeEvaluated(body string, p sstiProbe) bool {
	if p.Product == "" || p.Expression == "" {
		return false
	}
	return strings.Contains(body, p.Product) && !strings.Contains(body, p.Expression)
}

// containsAnyProduct reports the first product (in slice order) found
// in body, or "" when none is present.
func containsAnyProduct(body string, products []string) string {
	for _, p := range products {
		if p != "" && strings.Contains(body, p) {
			return p
		}
	}
	return ""
}

// sstiCorroborated is the SSTI-specific confirmation predicate. It
// adopts the shared evidence.Corroborated legs (eligible baseline +
// at least two distinct signals + a clean, actually-attempted
// control) and adds the SSTI contract's stricter threshold — three
// distinct evaluated probes:
//
//   - BaselineOK (supplied by the caller): the random-marker baseline
//     response was received, reflected the marker raw, and contained
//     none of the probe products (baseline-absence leg folded into
//     BaselineOK, mirroring how dalfox/redirectpack supply their
//     class-specific baseline eligibility).
//   - DistinctSignals: count of distinct evaluated probe products
//     (evidence.CountDistinct over the evaluated products).
//   - ControlAttempted / ControlClean: the control expression was
//     actually requested and its response contains no probe product.
//
// Threshold-equivalence proof (strictly-more-evidence direction):
// CONFIRMED requires DistinctSignals ≥ 3; a candidate requires only
// ≥ 1 evaluated probe on a reflected baseline. Every CONFIRMED leg
// is necessary (the unit matrix pins each single-leg flip), the
// shared ≥2 threshold is implied by ≥3, and relaxing any leg can
// only demote CONFIRMED → candidate (never silent once evaluation
// evidence exists, never upward). Lowering the threshold from 3 to
// the shared 2 is the only relaxation that would promote candidates
// with exactly two evaluated probes — the matrix test pins that
// exact gap (shared predicate true, SSTI wrapper false at 2).
func sstiCorroborated(l evidence.Legs) bool {
	return evidence.Corroborated(l) && l.DistinctSignals >= 3
}
