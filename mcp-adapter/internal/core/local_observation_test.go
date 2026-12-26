package core

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func localProbeFixture(t testing.TB, name, body string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestGatewayStatusRequiresCompleteFirmwareObservation(t *testing.T) {
	c, ctx, _, _ := seededApplianceCore(t)
	dir := localProbeFixture(t, "vcgencmd", `[ "$1" = "get_throttled" ] && [ "$#" -eq 1 ] || exit 2
printf '%s' "$FIXTURE_THROTTLED"
case "$FIXTURE_PROBE_MODE" in
  large_stdout) printf '%*s' 262144 '' ;;
  large_stderr) printf '%*s' 262144 '' >&2 ;;
  diagnostic) printf 'fixture warning\n' >&2 ;;
  failure) exit 1 ;;
esac`)
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte("#!/bin/sh\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	for _, tc := range []struct{ name, payload, mode, want string }{
		{"zero", "throttled=0x0\n", "", "0x0"},
		{"flags", "throttled=0x50005\r\n", "", "0x50005"},
		{"hex_eof", "throttled=0xDEADBEEF", "", "0xDEADBEEF"},
		{"stderr_warning", "throttled=0x0\n", "diagnostic", "0x0"},
		{"wrong_key", "not_throttled=0x0\n", "", "unknown"},
		{"blank", "throttled=\n", "", "unknown"},
		{"decimal", "throttled=0", "", "unknown"},
		{"invalid_hex", "throttled=0xno", "", "unknown"},
		{"empty_hex", "throttled=0x", "", "unknown"},
		{"signed_hex", "throttled=0x+0", "", "unknown"},
		{"hex_separator", "throttled=0x0_0", "", "unknown"},
		{"multiple_records", "throttled=0x0\nthrottled=0x1\n", "", "unknown"},
		{"overflow", "throttled=0x100000000", "", "unknown"},
		{"embedded_space", "throttled= 0x0", "", "unknown"},
		{"leading_banner", "fixture\nthrottled=0x0", "", "unknown"},
		{"trailing_banner", "throttled=0x0\nfixture", "", "unknown"},
		{"large_stdout", "throttled=0x0", "large_stdout", "unknown"},
		{"large_stderr", "throttled=0x0\n", "large_stderr", "unknown"},
		{"failure", "throttled=0x0\n", "failure", "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("FIXTURE_THROTTLED", tc.payload)
			t.Setenv("FIXTURE_PROBE_MODE", tc.mode)
			got := c.GatewayStatus(ctx, "fixture-"+tc.name)
			if !got.OK || got.Result == nil {
				t.Fatalf("optional probe poisoned required status: %+v", got)
			}
			result := got.Result.(map[string]any)
			if result["throttled"] != tc.want || result["gateway_status"] != "ok" || result["database"] == nil {
				t.Errorf("throttled=%q want %q; required status=%v", result["throttled"], tc.want, result["gateway_status"])
			}
		})
	}
}

func TestFirmwareObservationDeadlineIncludesInheritedPipes(t *testing.T) {
	dir := localProbeFixture(t, "vcgencmd", `printf 'throttled=0x0\n'
(sleep 1.4) &
exit 0`)
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	got := getThrottled(ctx)
	elapsed := time.Since(start)
	if got != "unknown" || elapsed > 850*time.Millisecond {
		t.Errorf("expired observation returned %q after %v", got, elapsed)
	}
}

func TestServiceStatesRejectMalformedDuplicateIdentity(t *testing.T) {
	const a = "Id=a.service\nLoadState=loaded\nActiveState=active"
	const b = "Id=b.service\nLoadState=loaded\nActiveState=inactive"
	for _, tc := range []struct{ name, input, a, b string }{
		{"normal", a + "\n\n" + b + "\n", "active", "inactive"},
		{"reordered", "LoadState=loaded\nActiveState=failed\nId=a.service\n\n" + b, "failed", "inactive"},
		{"duplicate_after_bad_line", a + "\n\n" + b + "\n\ninvalid\nId=a.service\nLoadState=loaded\nActiveState=failed", "unknown", "inactive"},
		{"duplicate_before_id", a + "\n\nLoadState=loaded\nLoadState=loaded\nId=a.service\nActiveState=inactive\n\n" + b, "unknown", "inactive"},
		{"ambiguous_two_ids", "Id=a.service\nId=b.service\nLoadState=loaded\nActiveState=active\n\n" + b, "unknown", "unknown"},
		{"unexpected_property", a + "\nExtra=fixture\n\n" + b, "unknown", "inactive"},
		{"unattributed_corruption", a + "\n\n" + b + "\n\ninvalid", "unknown", "unknown"},
		{"load_missing", "Id=a.service\nActiveState=active\n\n" + b, "unknown", "inactive"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := parseServiceStates(tc.input, []string{"a.service", "b.service"})
			if got["a.service"] != tc.a || got["b.service"] != tc.b {
				t.Errorf("states=%v want a=%s b=%s", got, tc.a, tc.b)
			}
		})
	}
}

// Benchmarks use the actual process and Gateway diagnostic parser, not a
// Raspberry Pi. Timed work excludes fixture creation.
func BenchmarkFirmwareProbeLargeOutput(b *testing.B) {
	dir := localProbeFixture(b, "vcgencmd", `printf 'throttled=0x0'
printf '%*s' 1048576 ''`)
	b.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	b.ReportAllocs()
	for b.Loop() {
		got := getThrottled(context.Background())
		if !strings.HasPrefix(got, "0x") && got != "unknown" {
			b.Fatal(fmt.Sprintf("unexpected result %q", got))
		}
	}
}

func TestLocalServiceObservationRequiresBoundedCompleteCommand(t *testing.T) {
	dir := localProbeFixture(t, "systemctl", `[ "$#" -eq 8 ] && [ "$1" = "show" ] && [ "$2" = "--no-pager" ] && [ "$3" = "--property=Id" ] && [ "$4" = "--property=ActiveState" ] && [ "$5" = "--property=LoadState" ] && [ "$6" = "--" ] && [ "$7" = "a.service" ] && [ "$8" = "b.service" ] || exit 2
printf '%s' "$FIXTURE_SERVICE_OUTPUT"
case "$FIXTURE_PROBE_MODE" in
  large_stdout) printf '%*s' 262144 '' ;;
  large_stderr) printf '%*s' 262144 '' >&2 ;;
  diagnostic) printf 'fixture warning\n' >&2 ;;
  failure) exit 1 ;;
  inherited) (sleep 1.4) & ;;
esac`)
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	const loaded = "Id=a.service\nLoadState=loaded\nActiveState=active\n\nId=b.service\nLoadState=loaded\nActiveState=failed\n"
	const bad = "unknown\nId=a.service\nLoadState=loaded\nActiveState=active"
	for _, tc := range []struct{ name, output, mode, a, b string }{
		{"complete", loaded, "", "active", "failed"},
		{"reloading", strings.Replace(loaded, "active\n", "reloading\n", 1), "", "active", "failed"},
		{"unloaded", strings.Replace(loaded, "loaded\nActiveState=active", "not-found\nActiveState=inactive", 1), "", "unknown", "failed"},
		{"missing_unit", "Id=a.service\nLoadState=loaded\nActiveState=active\n", "", "active", "unknown"},
		{"warning", loaded, "diagnostic", "active", "failed"},
		{"malformed_duplicate", loaded + "\n" + bad, "", "unknown", "failed"},
		{"stdout_cap", loaded, "large_stdout", "unknown", "unknown"},
		{"stderr_cap", loaded, "large_stderr", "unknown", "unknown"},
		{"nonzero", loaded, "failure", "unknown", "unknown"},
		{"inherited_deadline", loaded, "inherited", "unknown", "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("FIXTURE_SERVICE_OUTPUT", tc.output)
			t.Setenv("FIXTURE_PROBE_MODE", tc.mode)
			duration := time.Second
			if tc.mode == "inherited" {
				duration = 150 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), duration)
			defer cancel()
			start := time.Now()
			got := observeServiceStates(ctx, []string{"a.service", "b.service"})
			if got["a.service"] != tc.a || got["b.service"] != tc.b {
				t.Errorf("got %v want a=%s b=%s", got, tc.a, tc.b)
			}
			if tc.mode == "inherited" && time.Since(start) > 850*time.Millisecond {
				t.Errorf("pipe drain exceeded deadline: %v", time.Since(start))
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := observeServiceStates(ctx, []string{"a.service", "b.service"}); got["a.service"] != "unknown" || got["b.service"] != "unknown" {
		t.Fatalf("cancelled service observation: %v", got)
	}
}

func TestGatewayStatusRetainsRequiredDataWhenOptionalCommandBudgetExpires(t *testing.T) {
	c, _, _, _ := seededApplianceCore(t)
	dir := localProbeFixture(t, "vcgencmd", `printf 'throttled=0x0\n'
(sleep 1.4) &
exit 0`)
	// If a real daemon is present, prove the expired context never starts
	// a second observation command.
	marker := filepath.Join(dir, "service-probe-started")
	t.Setenv("FIXTURE_SERVICE_MARKER", marker)
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte("#!/bin/sh\ntouch \"$FIXTURE_SERVICE_MARKER\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	got := c.GatewayStatus(ctx, "fixture-deadline")
	if !got.OK {
		t.Fatalf("required status lost: %+v", got)
	}
	fields := got.Result.(map[string]any)
	if fields["throttled"] != "unknown" || fields["gateway_status"] != "ok" || fields["database"] == nil || fields["observation_budget_exhausted"] != true {
		t.Errorf("incomplete observation not distinguished: %+v", fields)
	}
	if time.Since(start) > 900*time.Millisecond {
		t.Errorf("expired optional observation exceeded deadline: %v", time.Since(start))
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("second probe dispatched after expiry, stat=%v", err)
	}
	states, ok := fields["services"].(map[string]string)
	if !ok || len(states) != len(ApplianceObservedServiceUnits()) {
		t.Fatalf("service inventory lost: %v", fields["services"])
	}
	for _, state := range states {
		if state != "unknown" {
			t.Errorf("false service observation %q", state)
		}
	}
}

func BenchmarkFirmwareProbeNormalOutput(b *testing.B) {
	dir := localProbeFixture(b, "vcgencmd", `printf 'throttled=0x0\n'`)
	b.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	b.ReportAllocs()
	for b.Loop() {
		if got := getThrottled(context.Background()); got != "0x0" {
			b.Fatalf("unexpected observation %q", got)
		}
	}
}
