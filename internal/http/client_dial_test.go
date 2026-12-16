package http

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Metadata-class addresses (cloud instance metadata endpoints and
// their shared-space kin) get the tight dial bound; ordinary public
// addresses keep the dialer's own timeout (tightDialTimeout == 0).
func TestTightDialTimeoutMetadataClass(t *testing.T) {
	for _, tc := range []struct {
		ip   string
		want time.Duration
	}{
		{"169.254.169.254", LinkLocalDialTimeout}, // AWS/Azure/GCP IMDS
		{"169.254.1.1", LinkLocalDialTimeout},     // link-local range
		{"fe80::1", LinkLocalDialTimeout},         // IPv6 link-local
		{"100.100.100.200", LinkLocalDialTimeout}, // Alibaba metadata (RFC 6598)
		{"8.8.8.8", 0},
		{"93.184.216.34", 0},
		{"127.0.0.1", 0},
	} {
		ip := net.ParseIP(tc.ip)
		if ip == nil {
			t.Fatalf("bad test IP %q", tc.ip)
		}
		if got := tightDialTimeout(ip); got != tc.want {
			t.Errorf("tightDialTimeout(%s) = %s, want %s", tc.ip, got, tc.want)
		}
	}
	if got := tightDialTimeout(nil); got != 0 {
		t.Errorf("tightDialTimeout(nil) = %s, want 0", got)
	}
}

// Default posture: a link-local metadata address is refused before
// any dial (checkIPNotPrivate), so it can never SYN-SENT stall.
func TestSafeDialRefusesLinkLocalByDefault(t *testing.T) {
	c := NewClient()
	start := time.Now()
	_, err := c.safeDialContext(context.Background(), "tcp", "169.254.169.254:80")
	if err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("err = %v, want refusal of non-public address", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("refusal took %s, want immediate", d)
	}
}

// Explicit local-network override (bench fixtures): the dial to a
// link-local metadata address is tightly bounded — present it
// answers in ms, absent (non-cloud host) it fails fast at the bound
// instead of burning the dialer's 10s. Environment-independent
// assertion: elapsed stays under the bound plus slack whether the
// SYN is refused instantly, times out at the bound, or (on a real
// cloud host) connects.
func TestSafeDialLinkLocalBoundedWithLocalOverride(t *testing.T) {
	c := NewClientWithLocalNetworkAllowed(true)
	start := time.Now()
	conn, err := c.safeDialContext(context.Background(), "tcp", "169.254.169.254:81")
	elapsed := time.Since(start)
	if conn != nil {
		_ = conn.Close() // a real metadata service answered — still fast
	}
	if elapsed > LinkLocalDialTimeout+3*time.Second {
		t.Fatalf("link-local dial took %s (err=%v), want bounded near %s", elapsed, err, LinkLocalDialTimeout)
	}
}

// GhostDialTLS was an unbounded net.Dial + unbounded handshake; it
// is now bounded generally (10s) and tightly for metadata-class
// IPs. Assert the bound on the metadata address and that a real
// TLS endpoint still handshakes.
func TestGhostDialTLSBoundedAndWorks(t *testing.T) {
	start := time.Now()
	conn, err := GhostDialTLS("tcp", "169.254.169.254:81", nil)
	if conn != nil {
		_ = conn.Close()
	}
	if d := time.Since(start); d > LinkLocalDialTimeout+3*time.Second {
		t.Fatalf("GhostDialTLS to metadata IP took %s (err=%v), want tight bound", d, err)
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "https://")
	conn, err = GhostDialTLS("tcp", addr, &tls.Config{InsecureSkipVerify: true}) // #nosec G402 -- test fixture
	if err != nil || conn == nil {
		t.Fatalf("GhostDialTLS to TLS fixture: conn=%v err=%v", conn, err)
	}
	_ = conn.Close()
}

// Existing behavior preserved: with the local override, an ordinary
// responding endpoint still serves through the guarded client.
func TestGuardedClientRespondingEndpointPreserved(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("probe-ok"))
	}))
	defer srv.Close()
	resp, err := NewClientWithLocalNetworkAllowed(true).Get(context.Background(), srv.URL)
	if err != nil || resp == nil || resp.StatusCode != 200 || string(resp.Body) != "probe-ok" {
		t.Fatalf("resp=%+v err=%v, want 200 probe-ok", resp, err)
	}
}
