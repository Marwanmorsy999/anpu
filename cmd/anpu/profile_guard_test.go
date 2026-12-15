package main

import (
	"testing"

	"github.com/Marwanmorsy999/anpu/internal/api"
	anpuhttp "github.com/Marwanmorsy999/anpu/internal/http"
	"github.com/Marwanmorsy999/anpu/internal/scanner"
	"github.com/Marwanmorsy999/anpu/pkg/models"
)

// TestProfileDefaultsAndGuards pins safety-critical profile defaults:
// ultra is never the default, ZAP (an active DAST scanner) is enabled only
// on ultra, and the local-network guard is off by default.
func TestProfileDefaultsAndGuards(t *testing.T) {
	if models.DefaultModuleConfig(models.ProfileSafe).ZAP {
		t.Fatal("safe profile must not enable ZAP")
	}
	if models.DefaultModuleConfig(models.ProfileAdvanced).ZAP {
		t.Fatal("advanced profile must not enable ZAP")
	}
	if !models.DefaultModuleConfig(models.ProfileUltra).ZAP {
		t.Fatal("ultra profile must enable ZAP")
	}
	if scanner.AllowLocalNetwork {
		t.Fatal("local-network guard must be off by default")
	}
}

// TestDalfoxProfileGating pins the reflected-XSS stage assignment:
// the dalfox embedded corroboration families run only where the stage
// already ran (advanced/ultra). Safe produces no dalfox requests or
// findings because the stage is disabled, and the stage declares the
// embedded worst-case budget (10 targets x 3 params x 6 requests).
func TestDalfoxProfileGating(t *testing.T) {
	if models.DefaultModuleConfig(models.ProfileSafe).Dalfox {
		t.Fatal("safe profile must not enable Dalfox")
	}
	if !models.DefaultModuleConfig(models.ProfileAdvanced).Dalfox {
		t.Fatal("advanced profile must enable Dalfox")
	}
	if !models.DefaultModuleConfig(models.ProfileUltra).Dalfox {
		t.Fatal("ultra profile must enable Dalfox")
	}
	for _, tc := range []struct {
		profile models.Profile
		enabled bool
	}{
		{models.ProfileSafe, false},
		{models.ProfileAdvanced, true},
		{models.ProfileUltra, true},
	} {
		mc := models.DefaultModuleConfig(tc.profile)
		pipe := buildPipeline(anpuhttp.NewClient(), mc, models.AuthContext{}, api.Config{}, tc.profile, false, nil)
		var saw bool
		for _, st := range pipe.Stages {
			if st.Label != "Dalfox" {
				continue
			}
			saw = true
			if st.Enabled != tc.enabled {
				t.Errorf("%s: Dalfox stage enabled=%v want %v", tc.profile, st.Enabled, tc.enabled)
			}
			if st.Budget != 180 {
				t.Errorf("%s: Dalfox stage budget=%d want 180", tc.profile, st.Budget)
			}
		}
		if !saw {
			t.Fatalf("%s: Dalfox stage missing from pipeline", tc.profile)
		}
	}
}

// TestRedirectPackProfileGating pins the open-redirect stage
// assignment: the corroboration families run only where the stage
// already ran (advanced/ultra). Safe produces no redirectpack
// requests because the stage is disabled, and the stage declares the
// corroboration worst-case budget (6 targets x 17 requests).
func TestRedirectPackProfileGating(t *testing.T) {
	if models.DefaultModuleConfig(models.ProfileSafe).RedirectPack {
		t.Fatal("safe profile must not enable RedirectPack")
	}
	if !models.DefaultModuleConfig(models.ProfileAdvanced).RedirectPack {
		t.Fatal("advanced profile must enable RedirectPack")
	}
	if !models.DefaultModuleConfig(models.ProfileUltra).RedirectPack {
		t.Fatal("ultra profile must enable RedirectPack")
	}
	for _, tc := range []struct {
		profile models.Profile
		enabled bool
	}{
		{models.ProfileSafe, false},
		{models.ProfileAdvanced, true},
		{models.ProfileUltra, true},
	} {
		mc := models.DefaultModuleConfig(tc.profile)
		pipe := buildPipeline(anpuhttp.NewClient(), mc, models.AuthContext{}, api.Config{}, tc.profile, false, nil)
		var saw bool
		for _, st := range pipe.Stages {
			if st.Label != "RedirectPack" {
				continue
			}
			saw = true
			if st.Enabled != tc.enabled {
				t.Errorf("%s: RedirectPack stage enabled=%v want %v", tc.profile, st.Enabled, tc.enabled)
			}
			if st.Budget != 102 {
				t.Errorf("%s: RedirectPack stage budget=%d want 102", tc.profile, st.Budget)
			}
		}
		if !saw {
			t.Fatalf("%s: RedirectPack stage missing from pipeline", tc.profile)
		}
	}
}

// TestSSTIProfileGating pins the SSTI stage assignment: the
// math-differential corroboration families run only on
// advanced/ultra. Safe produces no ssti requests because the stage
// is disabled (zero SSTI payloads), and the stage declares the
// corroboration worst-case budget (6 targets x 8 requests).
func TestSSTIProfileGating(t *testing.T) {
	if models.DefaultModuleConfig(models.ProfileSafe).SSTI {
		t.Fatal("safe profile must not enable SSTI")
	}
	if !models.DefaultModuleConfig(models.ProfileAdvanced).SSTI {
		t.Fatal("advanced profile must enable SSTI")
	}
	if !models.DefaultModuleConfig(models.ProfileUltra).SSTI {
		t.Fatal("ultra profile must enable SSTI")
	}
	for _, tc := range []struct {
		profile models.Profile
		enabled bool
	}{
		{models.ProfileSafe, false},
		{models.ProfileAdvanced, true},
		{models.ProfileUltra, true},
	} {
		mc := models.DefaultModuleConfig(tc.profile)
		pipe := buildPipeline(anpuhttp.NewClient(), mc, models.AuthContext{}, api.Config{}, tc.profile, false, nil)
		var saw bool
		for _, st := range pipe.Stages {
			if st.Label != "SSTI" {
				continue
			}
			saw = true
			if st.Enabled != tc.enabled {
				t.Errorf("%s: SSTI stage enabled=%v want %v", tc.profile, st.Enabled, tc.enabled)
			}
			if st.Budget != 48 {
				t.Errorf("%s: SSTI stage budget=%d want 48", tc.profile, st.Budget)
			}
		}
		if !saw {
			t.Fatalf("%s: SSTI stage missing from pipeline", tc.profile)
		}
	}
}

// TestCRLFProfileGating pins the CRLF stage assignment: the
// header-injection corroboration families run only on
// advanced/ultra. Safe produces no crlf requests because the stage
// is disabled (zero CRLF payloads), and the stage declares the
// corroboration worst-case budget (6 targets x 4 requests).
func TestCRLFProfileGating(t *testing.T) {
	if models.DefaultModuleConfig(models.ProfileSafe).CRLF {
		t.Fatal("safe profile must not enable CRLF")
	}
	if !models.DefaultModuleConfig(models.ProfileAdvanced).CRLF {
		t.Fatal("advanced profile must enable CRLF")
	}
	if !models.DefaultModuleConfig(models.ProfileUltra).CRLF {
		t.Fatal("ultra profile must enable CRLF")
	}
	for _, tc := range []struct {
		profile models.Profile
		enabled bool
	}{
		{models.ProfileSafe, false},
		{models.ProfileAdvanced, true},
		{models.ProfileUltra, true},
	} {
		mc := models.DefaultModuleConfig(tc.profile)
		pipe := buildPipeline(anpuhttp.NewClient(), mc, models.AuthContext{}, api.Config{}, tc.profile, false, nil)
		var saw bool
		for _, st := range pipe.Stages {
			if st.Label != "CRLF" {
				continue
			}
			saw = true
			if st.Enabled != tc.enabled {
				t.Errorf("%s: CRLF stage enabled=%v want %v", tc.profile, st.Enabled, tc.enabled)
			}
			if st.Budget != 24 {
				t.Errorf("%s: CRLF stage budget=%d want 24", tc.profile, st.Budget)
			}
		}
		if !saw {
			t.Fatalf("%s: CRLF stage missing from pipeline", tc.profile)
		}
	}
}

// TestScanDefaultProfileIsSafe ensures the --profile flag defaults to safe,
// never ultra, so an active scan is never the default behavior.
func TestScanDefaultProfileIsSafe(t *testing.T) {
	cmd := newScanCmd()
	f := cmd.Flags().Lookup("profile")
	if f == nil {
		t.Fatal("scan command has no --profile flag")
	}
	if f.DefValue != "safe" {
		t.Fatalf("--profile default must be safe, got %q", f.DefValue)
	}
}
