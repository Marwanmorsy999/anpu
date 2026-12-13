package backup

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"strings"
	"testing"
)

type archiveEntry struct {
	name string
	body string
}

func makeZip(t *testing.T, entries []archiveEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		w, err := zw.Create(e.name)
		if err != nil {
			t.Fatalf("zip create %s: %v", e.name, err)
		}
		if _, err := w.Write([]byte(e.body)); err != nil {
			t.Fatalf("zip write %s: %v", e.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

func makeTar(t *testing.T, entries []archiveEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		hdr := &tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.body)), Format: tar.FormatUSTAR}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar header %s: %v", e.name, err)
		}
		if _, err := tw.Write([]byte(e.body)); err != nil {
			t.Fatalf("tar write %s: %v", e.name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	return buf.Bytes()
}

func makeTarGz(t *testing.T, entries []archiveEntry) []byte {
	t.Helper()
	raw := makeTar(t, entries)
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(raw); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func makeGz(t *testing.T, text string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write([]byte(text)); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

const fakeSQLDump = "-- MySQL dump 10.13\n-- Host: localhost\n" +
	"CREATE TABLE users (id INT PRIMARY KEY, pw VARCHAR(255));\n" +
	"INSERT INTO users VALUES (1, 'CANARY_SECRET_ROW_VALUE');\n"

const fakePHPBak = "<?php\n// FAKE fixture data. Not real credentials.\n" +
	"define('DB_HOST', 'localhost');\ndefine('DB_PASSWORD', 'CANARY_SECRET_VALUE');\n"

func TestClassifyFamilies(t *testing.T) {
	html404 := []byte("<!doctype html><html><head><title>Not Found</title></head><body><h1>404</h1><p>nothing here at all, please check the address and try again later today</p></body></html>")
	cases := []struct {
		name  string
		fam   backupFamily
		body  []byte
		level contentLevel
	}{
		// zip: magic + parseable directory + listing second signal
		{"zip confirmed two entries", famZip, makeZip(t, []archiveEntry{{"README.txt", "fake\n"}, {"config/app.conf", "fake\n"}}), levelConfirmed},
		{"zip confirmed single backup-ish entry", famZip, makeZip(t, []archiveEntry{{"config.php", "<?php // fake\n"}}), levelConfirmed},
		{"zip candidate single index.html", famZip, makeZip(t, []archiveEntry{{"index.html", "<html>fake</html>\n"}}), levelCandidate},
		{"zip candidate empty", famZip, makeZip(t, nil), levelCandidate},
		{"zip candidate corrupt magic", famZip, append([]byte{'P', 'K', 0x03, 0x04}, []byte("garbage-not-a-zip")...), levelCandidate},
		{"zip none html decoy", famZip, html404, levelNone},
		{"zip none php text decoy", famZip, []byte(fakePHPBak), levelNone},
		// tar: ustar magic at 257 + headers + listing second signal
		{"tar confirmed two entries", famTar, makeTar(t, []archiveEntry{{"README.txt", "fake\n"}, {"config/app.conf", "fake\n"}}), levelConfirmed},
		{"tar confirmed single backup-ish entry", famTar, makeTar(t, []archiveEntry{{"db/dump.sql", "-- fake\n"}}), levelConfirmed},
		{"tar candidate single index.html", famTar, makeTar(t, []archiveEntry{{"index.html", "<html>fake</html>\n"}}), levelCandidate},
		{"tar none html decoy", famTar, html404, levelNone},
		// tar.gz: gzip magic+header + tar headers after decompression
		{"tgz confirmed two entries", famTarGz, makeTarGz(t, []archiveEntry{{"README.txt", "fake\n"}, {"config/app.conf", "fake\n"}}), levelConfirmed},
		{"tgz candidate single index.html", famTarGz, makeTarGz(t, []archiveEntry{{"index.html", "<html>fake</html>\n"}}), levelCandidate},
		{"tgz candidate empty tar", famTarGz, makeTarGz(t, nil), levelCandidate},
		{"tgz none html decoy", famTarGz, html404, levelNone},
		{"tgz candidate corrupt gzip magic", famTarGz, []byte{0x1f, 0x8b, 0x08, 0x00}, levelCandidate},
		// single-file gzip: header + non-empty decompressed prefix + pattern families
		{"gz confirmed php+credential text", famGz, makeGz(t, fakePHPBak), levelConfirmed},
		{"gz candidate PASSWORD=x shared token", famGz, makeGz(t, "PASSWORD=x\n"), levelCandidate},
		{"gz candidate single family", famGz, makeGz(t, "<?php echo 'fake';\n"), levelCandidate},
		{"gz candidate generic text", famGz, makeGz(t, "just some plain prose with no modelled pattern at all\n"), levelCandidate},
		{"gz candidate corrupt gzip magic", famGz, []byte{0x1f, 0x8b, 0x08, 0x00}, levelCandidate},
		{"gz none html decoy", famGz, html404, levelNone},
		// sql.gz: gzip + SQL patterns in decompressed prefix
		{"sqlgz confirmed dump", famSQLGz, makeGz(t, fakeSQLDump), levelConfirmed},
		{"sqlgz candidate single pattern", famSQLGz, makeGz(t, "CREATE TABLE t (id INT);\n"), levelCandidate},
		{"sqlgz candidate non-sql text", famSQLGz, makeGz(t, "plain prose, no sql here\n"), levelCandidate},
		{"sqlgz none html decoy", famSQLGz, html404, levelNone},
		// sql: >=2 distinct patterns confirm, 1 candidate, 0 none
		{"sql confirmed dump", famSQL, []byte(fakeSQLDump), levelConfirmed},
		{"sql candidate single pattern", famSQL, []byte("CREATE TABLE t (id INT);\n"), levelCandidate},
		{"sql none plain text", famSQL, []byte("hello world, nothing sql-shaped here\n"), levelNone},
		{"sql none html decoy", famSQL, html404, levelNone},
		// magic-only families: exact magic + size sanity (+ 7z version byte)
		{"7z confirmed", fam7z, append([]byte{0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, 0x00, 0x04}, make([]byte, 64)...), levelConfirmed},
		{"7z candidate short magic only", fam7z, []byte{0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c}, levelCandidate},
		{"7z candidate bad version byte", fam7z, append([]byte{0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, 0x09, 0x04}, make([]byte, 64)...), levelCandidate},
		{"7z none html decoy", fam7z, html404, levelNone},
		{"rar5 confirmed", famRar, append([]byte{0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00}, make([]byte, 64)...), levelConfirmed},
		{"rar4 confirmed", famRar, append([]byte{0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00}, make([]byte, 64)...), levelConfirmed},
		{"rar candidate short magic only", famRar, []byte{0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00}, levelCandidate},
		{"rar none html decoy", famRar, html404, levelNone},
		{"bz2 confirmed", famBz2, append([]byte("BZh9"), make([]byte, 64)...), levelConfirmed},
		{"bz2 none bad digit zero", famBz2, append([]byte("BZh0"), make([]byte, 64)...), levelNone},
		{"bz2 candidate short", famBz2, []byte("BZh9"), levelCandidate},
		{"bz2 none html decoy", famBz2, html404, levelNone},
		// suffix copies: >=2 content pattern families confirm
		{"suffix confirmed php bak", famSuffix, []byte(fakePHPBak), levelConfirmed},
		// APP_NAME value is a non-placeholder filler ("bench"): a
		// placeholder value such as "fake" would earn no token (#144).
		{"suffix confirmed env bak", famSuffix, []byte("APP_NAME=bench\nANPU_FAKE_API_KEY=CANARY_SECRET_VALUE\n"), levelConfirmed},
		// Token independence (fix round): one token claimed by two families
		// is one token of evidence, however many families it matches.
		{"suffix candidate db_password alone single token", famSuffix, []byte("db_password\n"), levelCandidate},
		{"suffix candidate PASSWORD=x shared token", famSuffix, []byte("PASSWORD=x\n"), levelCandidate},
		{"suffix confirmed php-open plus define token", famSuffix, []byte("<?php define('DB_PASSWORD','x');\n"), levelConfirmed},
		{"suffix candidate php-open only", famSuffix, []byte("<?php echo 'fake';\n"), levelCandidate},
		{"suffix none html 404 page", famSuffix, html404, levelNone},
		{"suffix none plain prose", famSuffix, []byte(strings.Repeat("ordinary prose without any modelled pattern. ", 8)), levelNone},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyBody(tc.fam, tc.body)
			if got.level != tc.level {
				t.Fatalf("%s: level=%v want %v (evidence: %s)", tc.name, got.level, tc.level, got.evidence)
			}
			// Redaction: planted canary values must never appear in evidence.
			for _, canary := range []string{"CANARY_SECRET_VALUE", "CANARY_SECRET_ROW_VALUE"} {
				if strings.Contains(got.evidence, canary) {
					t.Fatalf("%s: evidence leaks canary value: %s", tc.name, got.evidence)
				}
			}
		})
	}
}

// Archive evidence may name entries (names only) but never contents.
func TestClassifyArchiveEvidenceNamesEntriesNotContents(t *testing.T) {
	body := makeZip(t, []archiveEntry{{"config/app.conf", "CANARY_SECRET_VALUE in contents\n"}, {"README.txt", "fake\n"}})
	got := classifyBody(famZip, body)
	if got.level != levelConfirmed {
		t.Fatalf("level=%v want confirmed (%s)", got.level, got.evidence)
	}
	if !strings.Contains(got.evidence, "config/app.conf") {
		t.Fatalf("evidence must name entries, got: %s", got.evidence)
	}
	if strings.Contains(got.evidence, "CANARY_SECRET_VALUE") {
		t.Fatalf("evidence must not contain entry contents: %s", got.evidence)
	}
	if !strings.Contains(got.evidence, "504b0304") {
		t.Fatalf("evidence must carry zip magic hex, got: %s", got.evidence)
	}
}

func TestTarUstarMagicOffsets(t *testing.T) {
	body := makeTar(t, []archiveEntry{{"a.txt", "x\n"}})
	if len(body) < 263 || string(body[257:263]) != "ustar\x00" {
		t.Fatalf("fixture tar must carry ustar magic at offset 257")
	}
	if !hasUstarMagic(body) {
		t.Fatal("hasUstarMagic must accept the fixture tar")
	}
	if got := classifyBody(famTar, makeTar(t, []archiveEntry{{"README.txt", "fake\n"}, {"config/app.conf", "fake\n"}})); !strings.Contains(got.evidence, "757374617200") {
		t.Fatalf("tar evidence must carry ustar magic hex at offset 257, got: %s", got.evidence)
	}
	if hasUstarMagic([]byte(strings.Repeat("x", 600))) {
		t.Fatal("hasUstarMagic must reject padded non-tar body")
	}
}

// Truncated tgz (pinned documented behavior): tar listings retain the
// headers collected before the stream fails — a tgz truncated after two
// headers were read still confirms on that partial listing (>=2 entries),
// and the gzip trailer CRC is never verified. Stripping the 8-byte gzip
// trailer (CRC32+ISIZE) truncates the stream after both headers.
func TestClassifyTruncatedTgzPartialListingConfirms(t *testing.T) {
	full := makeTarGz(t, []archiveEntry{{"README.txt", "fake\n"}, {"config/app.conf", "fake\n"}})
	if len(full) <= 8 {
		t.Fatalf("fixture tgz too short: %d bytes", len(full))
	}
	truncated := full[:len(full)-8]
	got := classifyBody(famTarGz, truncated)
	if got.level != levelConfirmed {
		t.Fatalf("truncated tgz after 2 headers: level=%v want confirmed (partial listing retained), evidence: %s", got.level, got.evidence)
	}
	if !strings.Contains(got.evidence, "2 entries") {
		t.Fatalf("truncated tgz evidence must show the retained 2-entry listing, got: %s", got.evidence)
	}
}

// Budget arithmetic guard: the declared stage cap in pipeline_stages.go
// (Backup Budget: 72) must equal 2 baseline fetches + root probes +
// endpoint-base suffix probes, and maxProbes must equal the probe paths.
func TestBackupBudgetArithmetic(t *testing.T) {
	probes := len(rootBackupPaths) + maxEndpointBases*len(backupSuffixes)
	if probes != maxProbes {
		t.Fatalf("maxProbes=%d want len(root)=%d + %d*%d=%d", maxProbes, len(rootBackupPaths), maxEndpointBases, len(backupSuffixes), probes)
	}
	if got := probes + 2; got != backupStageBudget {
		t.Fatalf("backupStageBudget=%d want probes+2=%d (must match pipeline Stage.Budget)", backupStageBudget, got)
	}
	paths := map[string]backupFamily{}
	for _, rb := range rootBackupPaths {
		if _, dup := paths[rb.path]; dup {
			t.Fatalf("duplicate root probe path %s", rb.path)
		}
		paths[rb.path] = rb.family
	}
	for path, fam := range map[string]backupFamily{
		"/backup.zip": famZip, "/backup.tar": famTar, "/backup.tgz": famTarGz,
		"/backup.7z": fam7z, "/backup.rar": famRar, "/backup.gz": famGz,
		"/dump.sql": famSQL, "/db.sql.gz": famSQLGz, "/index.php.bak": famSuffix,
	} {
		if paths[path] != fam {
			t.Fatalf("root probe %s family=%v want %v", path, paths[path], fam)
		}
	}
	for _, owned := range []string{"/config.php.bak", "/web.config.bak"} {
		if _, present := paths[owned]; present {
			t.Fatalf("%s is exposedconfig-owned and must not be in backup root probes", owned)
		}
		if !isExposedConfigOwnedPath(owned) {
			t.Fatalf("%s must be in the exposedconfig partition set", owned)
		}
	}
}
