// Package crlf — crlf_classify.go: probe generation, the pure
// header-split predicate, and the CRLF corroboration wrapper for
// the contract documented in scanner.go.
//
// Probe nonces are per-run crypto-random (crypto/rand, 8 bytes hex)
// and distinct across both probes and the control. Header name and
// value share the nonce ("X-ANPU-<nonce>: <nonce>") so a split is
// pinned by exact name (case-insensitive) AND exact value: a server
// that merely reflects the name, or sets the name with a different
// value, has not split for this probe.
package crlf

import (
	cryptorand "crypto/rand"
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"github.com/Marwanmorsy999/anpu/internal/evidence"
)

// crlfProbe is one benign header-injection probe. Value is the exact
// parameter value sent: marker + "\r\n" + HeaderName + ": " + Nonce.
// HeaderName is "X-ANPU-<Nonce>".
type crlfProbe struct {
	HeaderName string
	Nonce      string
	Value      string
}

// buildCRLFProbes generates the per-parameter matrix: two distinct
// probes plus one distinct-nonce control, all sharing the baseline
// marker prefix. Distinctness is enforced explicitly, so no probe
// header can satisfy another probe's split check.
func buildCRLFProbes(marker string) (probes []crlfProbe, control crlfProbe) {
	used := map[string]bool{}
	add := func() crlfProbe {
		for {
			nonce := randomNonce()
			if nonce == "" || used[nonce] {
				continue
			}
			used[nonce] = true
			name := "X-ANPU-" + nonce
			return crlfProbe{
				HeaderName: name,
				Nonce:      nonce,
				Value:      marker + "\r\n" + name + ": " + nonce,
			}
		}
	}
	probes = append(probes, add(), add())
	control = add()
	return probes, control
}

// randomNonce returns a 16-char lowercase hex token from crypto/rand.
// The fallback (crypto/rand failure is not a realistic runtime path)
// keeps the scanner fail-soft with a time+counter-derived token
// rather than fabricating collisions; distinctness is still enforced
// by buildCRLFProbes.
func randomNonce() string {
	var b [8]byte
	if _, err := cryptorand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	nextFallbackNonce()
	return hex.EncodeToString([]byte{byte(fallbackNonce), byte(fallbackNonce >> 8), byte(fallbackNonce >> 16), byte(fallbackNonce >> 24), byte(time.Now().UnixNano()), byte(time.Now().UnixNano() >> 8), byte(time.Now().UnixNano() >> 16), byte(time.Now().UnixNano() >> 24)})
}

// fallbackNonce backs randomNonce's crypto/rand-failure fallback.
// Sequential use only, like the evidence.Fetcher driving the probes.
var fallbackNonce int64

func nextFallbackNonce() int64 {
	fallbackNonce++
	return fallbackNonce*2654435761 + time.Now().UnixNano()
}

// crlfProbeSplit reports whether respHeaders prove a split for p:
// some header whose name equals p.HeaderName case-insensitively
// carries a value exactly equal (after trimming surrounding
// whitespace, as header parsing does) to p.Nonce. Body content is
// never consulted — body-only appearance of the header line is not
// a split (see scanner.go). A zero-value probe or nil header never
// splits.
func crlfProbeSplit(respHeaders http.Header, p crlfProbe) bool {
	if p.HeaderName == "" || p.Nonce == "" || respHeaders == nil {
		return false
	}
	for name, values := range respHeaders {
		if !strings.EqualFold(name, p.HeaderName) {
			continue
		}
		for _, v := range values {
			if strings.TrimSpace(v) == p.Nonce {
				return true
			}
		}
	}
	return false
}

// firstProbeHeaderIn returns the HeaderName of the first probe (in
// slice order) whose exact header is present in respHeaders, or ""
// when none is. Used for the baseline-absence and control-clean
// legs, which are about probe headers, not arbitrary headers.
func firstProbeHeaderIn(respHeaders http.Header, probes []crlfProbe) string {
	for _, p := range probes {
		if crlfProbeSplit(respHeaders, p) {
			return p.HeaderName
		}
	}
	return ""
}

// crlfCorroborated is the CRLF confirmation predicate: the shared
// evidence.Corroborated legs (eligible baseline + at least two
// distinct signals + a clean, actually-attempted control). Unlike
// SSTI's wrapper there is no stricter threshold here — the matrix
// sends exactly two probes, so the shared ≥2 threshold already
// requires both of them to split:
//
//   - BaselineOK (supplied by the caller): the random-marker
//     baseline response was received, reflected the marker raw in
//     the body, and carried neither probe's exact header
//     (baseline-absence leg folded into BaselineOK, mirroring how
//     ssti/redirectpack supply their class-specific baseline).
//   - DistinctSignals: count of distinct split probe headers
//     (evidence.CountDistinct over the split probes' header names).
//   - ControlAttempted / ControlClean: the control request was
//     actually issued and received, and its headers contain neither
//     probe header. The control's own nonce splitting or not is
//     immaterial — only probe-nonce absence matters (see
//     scanner.go).
//
// Threshold-equivalence proof (strictly-more-evidence direction):
// CONFIRMED requires 2 splits + baseline + attempt-clean control;
// a candidate requires only ≥1 split on a reflected baseline.
// Every CONFIRMED leg is necessary (the unit matrix pins each
// single-leg flip), and relaxing any leg can only demote
// CONFIRMED → candidate (never silent once split evidence exists,
// never upward).
func crlfCorroborated(l evidence.Legs) bool {
	return evidence.Corroborated(l)
}
