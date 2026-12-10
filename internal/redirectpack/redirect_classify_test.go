package redirectpack

import (
	"strings"
	"testing"
)

const (
	testSentinel = "anpu-12345.external.invalid"
	testTarget   = "127.0.0.1"
)

func TestClassifyRedirectLocation(t *testing.T) {
	s := testSentinel
	cases := []struct {
		name string
		loc  string
		want redirectLocationClass
	}{
		{"empty", "", locNone},
		{"relative path", "/home", locRelative},
		{"relative dotdot", "../up?x=1", locRelative},
		{"query only", "?next=/x", locRelative},
		{"encoded slashes stay relative", "%2f%2f" + s + "/anpu", locRelative},
		{"double encoded slashes stay relative", "%252f%252f" + s + "/anpu", locRelative},
		{"absolute sentinel", "https://" + s + "/anpu", locSentinel},
		{"absolute sentinel http", "http://" + s, locSentinel},
		{"absolute sentinel no slashes", "https:" + s + "/anpu", locSentinel},
		{"absolute sentinel one slash", "https:/" + s + "/anpu", locSentinel},
		{"absolute sentinel triple slash", "https:///" + s + "/anpu", locSentinel},
		{"scheme relative sentinel", "//" + s + "/anpu", locSentinel},
		{"triple slash sentinel", "///" + s + "/anpu", locSentinel},
		{"quad slash sentinel", "////" + s + "/anpu", locSentinel},
		{"backslash double", `\\` + s + "/anpu", locSentinel},
		{"backslash mixed", `/\` + s + "/anpu", locSentinel},
		{"backslash scheme", `https:\\` + s + "/anpu", locSentinel},
		{"backslash scheme mixed", `https:/\` + s + "/anpu", locSentinel},
		{"tab stripped scheme relative", "/\t/" + s + "/anpu", locSentinel},
		{"tab inside scheme", "https\t://" + s + "/anpu", locSentinel},
		{"newline stripped", "https://\n" + s + "/anpu", locSentinel},
		{"leading spaces stripped", "  https://" + s + "/anpu  ", locSentinel},
		{"uppercase scheme and host", "HTTPS://" + strings.ToUpper(s) + "/ANPU", locSentinel},
		{"sentinel with port", "https://" + s + ":8443/anpu", locSentinel},
		{"sentinel fragment trick", "https://" + s + "#@127.0.0.1/anpu", locSentinel},
		{"userinfo own host real host sentinel", "https://127.0.0.1@" + s + "/anpu", locSentinel},
		{"scheme relative userinfo", "//127.0.0.1@" + s + "/anpu", locSentinel},
		{"userinfo with password and port", "https://user:pass@" + s + ":8443/anpu", locSentinel},
		{"fragment mentioning sentinel is not host", "https://127.0.0.1/#@" + s, locSameHost},
		{"same host absolute", "http://127.0.0.1:8080/home", locSameHost},
		{"same host scheme relative", "//127.0.0.1/home", locSameHost},
		{"absolute other", "https://evil.example/anpu", locExternal},
		{"sentinel lookalike prefix", "https://" + s + ".evil.example/anpu", locExternal},
		{"sentinel lookalike subdomain", "https://sub." + s + "/anpu", locExternal},
		{"javascript scheme", "javascript:alert(1)", locOtherScheme},
		{"data scheme", "data:text/html,anpu", locOtherScheme},
		{"empty absolute invalid", "https://", locInvalid},
		{"empty scheme relative invalid", "//", locInvalid},
		{"space in host invalid", "https://exa mple.com/", locInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyRedirectLocation(tc.loc, testTarget, s); got != tc.want {
				t.Fatalf("classify(%q) = %s, want %s", tc.loc, got, tc.want)
			}
		})
	}
}

func TestClassifyRedirectLocationSubdomain(t *testing.T) {
	cases := []struct {
		name       string
		loc        string
		targetHost string
		want       redirectLocationClass
	}{
		{"subdomain", "https://www.example.com/home", "example.com", locSubdomain},
		{"deep subdomain", "//a.b.example.com/home", "example.com", locSubdomain},
		{"same host named", "https://example.com/home", "example.com", locSameHost},
		{"lookalike no dot boundary", "https://evil-example.com/home", "example.com", locExternal},
		{"target as subdomain of other", "https://example.com.evil.example/home", "example.com", locExternal},
		{"sentinel beats subdomain logic", "https://" + testSentinel + "/x", "external.invalid", locSentinel},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyRedirectLocation(tc.loc, tc.targetHost, testSentinel); got != tc.want {
				t.Fatalf("classify(%q, target %q) = %s, want %s", tc.loc, tc.targetHost, got, tc.want)
			}
		})
	}
}

func TestRedirectCorroboratedMatrix(t *testing.T) {
	cases := []struct {
		name             string
		baselineAttempt  bool
		baselineClass    redirectLocationClass
		distinctFamilies int
		controlAttempted bool
		controlClass     redirectLocationClass
		want             bool
	}{
		{"all legs hold", true, locRelative, 2, true, locRelative, true},
		{"baseline none ok", true, locNone, 3, true, locNone, true},
		{"baseline same-host ok", true, locSameHost, 2, true, locRelative, true},
		{"baseline subdomain ok", true, locSubdomain, 2, true, locRelative, true},
		{"baseline not attempted", false, locRelative, 2, true, locRelative, false},
		{"baseline external-other", true, locExternal, 2, true, locRelative, false},
		{"baseline sentinel", true, locSentinel, 2, true, locRelative, false},
		{"baseline invalid", true, locInvalid, 2, true, locRelative, false},
		{"baseline other scheme", true, locOtherScheme, 2, true, locRelative, false},
		{"zero families", true, locRelative, 0, true, locRelative, false},
		{"one family", true, locRelative, 1, true, locRelative, false},
		{"control not attempted", true, locRelative, 2, false, locRelative, false},
		{"control hit sentinel", true, locRelative, 2, true, locSentinel, false},
		{"control external-other is not sentinel", true, locNone, 2, true, locExternal, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := redirectCorroborated(tc.baselineAttempt, tc.baselineClass, tc.distinctFamilies, tc.controlAttempted, tc.controlClass)
			if got != tc.want {
				t.Fatalf("corroborated(bAttempt=%v bClass=%s families=%d cAttempt=%v cClass=%s) = %v, want %v",
					tc.baselineAttempt, tc.baselineClass, tc.distinctFamilies, tc.controlAttempted, tc.controlClass, got, tc.want)
			}
		})
	}
}

func TestRedirectVariantsGeneration(t *testing.T) {
	variants := redirectVariants(testSentinel, testTarget)
	if len(variants) != 12 {
		t.Fatalf("variant count = %d, want 12 (baseline+control+12 variants+3 danger = 17/param worst case)", len(variants))
	}
	families := map[string]int{}
	for _, v := range variants {
		families[v.Family]++
		if !strings.Contains(v.Payload, testSentinel) && !strings.Contains(strings.ToLower(v.Payload), strings.ToLower(testSentinel)) {
			// The double-encoded form carries the sentinel in clear
			// after the %2f%2f prefix; every payload must name it.
			t.Fatalf("variant %q payload does not contain sentinel: %q", v.Name, v.Payload)
		}
	}
	for _, fam := range []string{"absolute", "scheme-relative", "triple-slash", "backslash", "encoding", "allowlist-absolute", "allowlist-scheme-relative"} {
		if families[fam] == 0 {
			t.Fatalf("missing family %q in %v", fam, families)
		}
	}
	if families["backslash"] != 4 {
		t.Fatalf("backslash family count = %d, want 4 grouped sub-variants", families["backslash"])
	}
	// Without a target host the allowlist forms are omitted.
	if got := len(redirectVariants(testSentinel, "")); got != 10 {
		t.Fatalf("variants without target host = %d, want 10", got)
	}
	// Control double-encodes the slashes in the value.
	if got := redirectControlValue(testSentinel); got != "%252f%252f"+testSentinel+"/anpu" {
		t.Fatalf("control = %q", got)
	}
	if cls := classifyRedirectLocation(redirectControlValue(testSentinel), testTarget, testSentinel); cls == locSentinel {
		t.Fatalf("control must not classify as sentinel on a single-decode sink, got %s", cls)
	}
}

func TestExternalLocationWrapper(t *testing.T) {
	if !externalLocation("https://evil.example/x", "example.com") {
		t.Fatal("external host must be external")
	}
	if externalLocation("https://www.example.com/x", "example.com") {
		t.Fatal("subdomain must not be external")
	}
	if externalLocation("/relative", "example.com") {
		t.Fatal("relative must not be external")
	}
}
