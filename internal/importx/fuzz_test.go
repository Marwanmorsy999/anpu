package importx

import "testing"

// Fuzz targets for the import parsers, which consume untrusted
// third-party files (HAR captures, Burp XML exports, ZAP JSON
// reports). The fuzz invariant is no-panic: outputs and errors are
// intentionally ignored, because the expected result for arbitrarily
// mutated inputs is unknowable (mutations may still parse, just
// differently). Semantic correctness (severity/CWE mapping, 5xx
// harvesting, and so on) is pinned by the existing fixture tests in
// importx_test.go.
//
// Note: SARIF is write-only in this repo (internal/reporting
// WriteSARIF) and has no parser, so it is out of scope here.

func FuzzParseHAR(f *testing.F) {
	f.Add([]byte(`{"log":{"entries":[{"request":{"url":"https://example.com/","method":"GET"},"response":{"status":200}},{"request":{"url":"https://example.com/broken","method":"GET"},"response":{"status":500}}]}}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(``))
	f.Add([]byte(`{"log":{"entries":[{"request":{"url":"https://example.com/`))
	f.Add([]byte("\x00\xff\xfe garbage \x01\x02 {\"log\":"))

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = ParseHAR(data, "https://example.com")
	})
}

func FuzzParseBurp(f *testing.F) {
	f.Add([]byte(`<?xml version="1.0"?><issues><issue><name>SQL injection</name><severity>High</severity><host>example.com</host><path>/search?q=1</path><issueDetail>SQL syntax error.</issueDetail><remediationBackground>Use parameterized queries.</remediationBackground></issue></issues>`))
	f.Add([]byte(`<issues></issues>`))
	f.Add([]byte(``))
	f.Add([]byte(`<issues><issue><name>SQL injection</name><severity>High`))
	f.Add([]byte("\x00\xff\xfe garbage <issues><issue>"))

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseBurp(data, "https://example.com")
	})
}

func FuzzParseZAP(f *testing.F) {
	f.Add([]byte(`{"site":[{"alerts":[{"alert":"SQL Injection","riskdesc":"High","riskcode":"3","desc":"Possible SQLi.","solution":"Parameterize.","uri":"https://example.com/search?q=1","cweid":"89","confidence":"Low"}]}]}`))
	f.Add([]byte(`{"site":[]}`))
	f.Add([]byte(``))
	f.Add([]byte(`{"site":[{"alerts":[{"alert":"SQL Injection","riskdesc":"High`))
	f.Add([]byte("\x00\xff\xfe garbage {\"site\":"))

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseZAP(data, "https://example.com")
	})
}
