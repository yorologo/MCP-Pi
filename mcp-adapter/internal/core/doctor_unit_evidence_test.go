package core

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The fixture is a real process with observable commands and exit statuses.
// Only appliance detection and HTTP readiness are substituted, so the actual
// Doctor control path and result/audit semantics execute normally.
func TestDoctorOptionalUnitStateRequiresEvidence(t *testing.T) {
	c, ctx, _, _ := seededApplianceCore(t)
	dir := localProbeFixture(t, "systemctl", `printf '%s\n' "$*" >> "$FIXTURE_LOG"
case "$1" in
show)
    case "$*" in
    *"--property=UnitFileState"*) printf '%s' "$FIXTURE_FRAME" ;;
    *) printf '%s' "$FIXTURE_REQUIRED_FRAME" ;;
    esac
    [ "$FIXTURE_MODE" != command-error ] || exit 1
    if [ "$FIXTURE_MODE" = truncated ]; then printf '%*s' 262144 ''; fi
    ;;
is-enabled)
    case "$3" in
    mcp-gateway-network-recovery.timer) exit 0 ;;
    mcp-gateway-tunnel.service)
        [ "$FIXTURE_MODE" != enable-error ] || exit 7
        [ "$FIXTURE_MODE" != missing-tunnel ] || exit 4
        exit 1 ;;
    *) exit 1 ;;
    esac ;;
is-active) exit 0 ;;
is-failed)
    [ "$FIXTURE_MODE" != recovery-failed ] || exit 0
    [ "$FIXTURE_MODE" != recovery-query-error ] || exit 7
    exit 1 ;;
*) exit 2 ;;
esac`)
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	const readyFrame = "Id=mcp-gateway-admin.service\nLoadState=loaded\nActiveState=active\nUnitFileState=static\n\n" +
		"Id=mcp-gateway-mcp.service\nLoadState=loaded\nActiveState=active\nUnitFileState=static\n\n" +
		"Id=mcp-gateway-maintenance.timer\nLoadState=loaded\nActiveState=active\nUnitFileState=static\n\n" +
		"Id=mcp-gateway-postboot.service\nLoadState=loaded\nActiveState=active\nUnitFileState=static\n\n" +
		"Id=mcp-gateway-network-recovery.timer\nLoadState=loaded\nActiveState=active\nUnitFileState=enabled\n\n" +
		"Id=mcp-gateway-network-recovery.service\nLoadState=loaded\nActiveState=inactive\nUnitFileState=static\n\n" +
		"Id=mcp-gateway-tunnel.service\nLoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n\n" +
		"Id=mcp-gateway-gemini.service\nLoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n\n" +
		"Id=mcp-gateway-cloudflared.service\nLoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n\n" +
		"Id=mcp-gateway-maintenance.service\nLoadState=loaded\nActiveState=inactive\nUnitFileState=static\n"
	for _, tc := range []struct {
		name, mode, frame, tunnel  string
		recoveryPassed, requiredOK bool
	}{
		{"normal", "", readyFrame, "SKIP", true, true},
		{"tunnel-enabled", "", strings.Replace(readyFrame, "Id=mcp-gateway-tunnel.service\nLoadState=loaded\nActiveState=inactive\nUnitFileState=disabled", "Id=mcp-gateway-tunnel.service\nLoadState=loaded\nActiveState=active\nUnitFileState=enabled-runtime", 1), "PASS", true, true},
		{"gemini-enabled", "", strings.Replace(readyFrame, "Id=mcp-gateway-gemini.service\nLoadState=loaded\nActiveState=inactive\nUnitFileState=disabled", "Id=mcp-gateway-gemini.service\nLoadState=loaded\nActiveState=active\nUnitFileState=enabled", 1), "SKIP", true, true},
		{"gemini-not-ready", "", strings.Replace(readyFrame, "Id=mcp-gateway-gemini.service\nLoadState=loaded\nActiveState=inactive\nUnitFileState=disabled", "Id=mcp-gateway-gemini.service\nLoadState=loaded\nActiveState=active\nUnitFileState=enabled", 1), "SKIP", true, true},
		{"missing-tunnel", "missing-tunnel", strings.Replace(readyFrame, "Id=mcp-gateway-tunnel.service\nLoadState=loaded\nActiveState=inactive\nUnitFileState=disabled", "Id=mcp-gateway-tunnel.service\nLoadState=not-found\nActiveState=inactive\nUnitFileState=", 1), "SKIP", true, true},
		{"enable-query-failed", "enable-error", strings.Replace(readyFrame, "Id=mcp-gateway-tunnel.service\nLoadState=loaded\nActiveState=inactive\nUnitFileState=disabled", "Id=mcp-gateway-tunnel.service\nLoadState=loaded\nActiveState=inactive\nUnitFileState=", 1), "WARN", true, true},
		{"recovery-query-failed", "recovery-query-error", strings.Replace(readyFrame, "Id=mcp-gateway-network-recovery.service\nLoadState=loaded\nActiveState=inactive\nUnitFileState=static", "Id=mcp-gateway-network-recovery.service\nLoadState=loaded\nActiveState=unknown\nUnitFileState=static", 1), "SKIP", false, true},
		{"recovery-failed", "recovery-failed", strings.Replace(readyFrame, "Id=mcp-gateway-network-recovery.service\nLoadState=loaded\nActiveState=inactive", "Id=mcp-gateway-network-recovery.service\nLoadState=loaded\nActiveState=failed", 1), "SKIP", false, true},
		{"command-error", "command-error", readyFrame, "WARN", false, false},
		{"truncated", "truncated", readyFrame, "WARN", false, false},
		{"duplicate-tunnel", "", readyFrame + "\nId=mcp-gateway-tunnel.service\nLoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n", "WARN", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := filepath.Join(t.TempDir(), "calls")
			t.Setenv("FIXTURE_LOG", log)
			t.Setenv("FIXTURE_MODE", tc.mode)
			var required, optional []string
			for _, block := range strings.Split(strings.TrimSuffix(tc.frame, "\n"), "\n\n") {
				switch {
				case strings.HasPrefix(block, "Id="+gatewayAdminServiceUnit+"\n"),
					strings.HasPrefix(block, "Id="+gatewayMCPServiceUnit+"\n"),
					strings.HasPrefix(block, "Id="+gatewayMaintenanceTimerUnit+"\n"),
					strings.HasPrefix(block, "Id="+gatewayPostbootServiceUnit+"\n"):
					var runtimeFields []string
					for _, field := range strings.Split(block, "\n") {
						if !strings.HasPrefix(field, "UnitFileState=") {
							runtimeFields = append(runtimeFields, field)
						}
					}
					required = append(required, strings.Join(runtimeFields, "\n"))
				case strings.HasPrefix(block, "Id="+gatewayMaintenanceServiceUnit+"\n"):
					// The maintenance worker is not a Doctor acceptance criterion.
				default:
					optional = append(optional, block)
				}
			}
			t.Setenv("FIXTURE_REQUIRED_FRAME", strings.Join(required, "\n\n")+"\n")
			t.Setenv("FIXTURE_FRAME", strings.Join(optional, "\n\n")+"\n")
			geminiProbes := 0
			resp := c.gatewayDoctor(ctx, "doctor-unit-fixture", DoctorOptions{}, func() bool { return true }, func(_ context.Context, endpoint string) (bool, string) {
				if strings.Contains(endpoint, ":8092/") {
					geminiProbes++
					if tc.name == "gemini-not-ready" {
						return false, "fixture not ready"
					}
				}
				return true, "fixture ready"
			})
			result := resp.Result.(map[string]any)
			status := result["control_path"].(map[string]any)["tunnel"].(map[string]string)["status"]
			if status != tc.tunnel {
				t.Errorf("tunnel=%s want %s", status, tc.tunnel)
			}
			if resp.OK != tc.requiredOK {
				t.Errorf("Doctor response OK=%v want %v", resp.OK, tc.requiredOK)
			}
			found := false
			for _, check := range result["checks"].([]DoctorCheck) {
				if check.Name == "Network Recovery" {
					found = true
					if check.Passed != tc.recoveryPassed {
						t.Errorf("network recovery passed=%v want %v: %s", check.Passed, tc.recoveryPassed, check.Message)
					}
				}
			}
			if !found {
				t.Error("network recovery observation missing, not proven disabled")
			}
			calls, err := os.ReadFile(log)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("systemctl calls=%d", strings.Count(string(calls), "\n"))
			wantCalls := "show --no-pager --property=Id --property=ActiveState --property=LoadState -- " +
				strings.Join([]string{gatewayAdminServiceUnit, gatewayMCPServiceUnit, gatewayMaintenanceTimerUnit, gatewayPostbootServiceUnit}, " ") + "\n" +
				"show --all --no-pager --property=Id --property=ActiveState --property=LoadState --property=UnitFileState -- " +
				strings.Join([]string{gatewayGeminiServiceUnit, gatewayTunnelServiceUnit, gatewayCloudflaredServiceUnit, gatewayNetworkRecoveryServiceUnit, gatewayNetworkRecoveryTimerUnit}, " ") + "\n"
			if string(calls) != wantCalls {
				t.Errorf("Doctor must keep bounded required and optional observations independent: %q", calls)
			}
			control := result["control_path"].(map[string]any)
			for _, key := range []string{"gemini_ingress", "cloudflare_tunnel"} {
				want := "SKIP"
				if !tc.requiredOK {
					want = "WARN"
				}
				if key == "gemini_ingress" {
					switch tc.name {
					case "gemini-enabled":
						want = "PASS"
					case "gemini-not-ready":
						want = "WARN"
					}
				}
				if got := control[key].(map[string]string)["status"]; got != want {
					t.Errorf("%s=%s want %s", key, got, want)
				}
			}
			wantProbes := 0
			if strings.HasPrefix(tc.name, "gemini-") {
				wantProbes = 1
			}
			if geminiProbes != wantProbes {
				t.Errorf("Gemini readiness requests=%d want %d", geminiProbes, wantProbes)
			}
		})
	}
}

func TestDoctorUnitEnablementEvidence(t *testing.T) {
	for _, tc := range []struct{ load, active, file, want string }{
		{"loaded", "active", "enabled", "enabled"},
		{"loaded", "active", "enabled-runtime", "enabled"},
		{"loaded", "inactive", "static", "enabled"},
		{"loaded", "inactive", "disabled", "disabled"},
		{"loaded", "inactive", "linked", "disabled"},
		{"loaded", "inactive", "indirect", "enabled"},
		{"not-found", "inactive", "", "disabled"},
		{"not-found", "active", "", "unknown"},
		{"masked", "inactive", "masked", "disabled"},
		{"masked", "active", "masked", "unknown"},
		{"loaded", "inactive", "", "unknown"},
		{"loaded", "inactive", "bad", "unknown"},
		{"loaded", "inactive", "invalid", "unknown"},
		{"error", "inactive", "disabled", "unknown"},
		{"", "", "", "unknown"},
	} {
		u := unitObservation{load: tc.load, active: tc.active, fileState: tc.file}
		if got := u.enablement(); got != tc.want {
			t.Errorf("enablement %+v=%s want %s", u, got, tc.want)
		}
	}
}

func TestDoctorUnitFrameMissingOrDuplicateFileState(t *testing.T) {
	const base = "Id=a.service\nLoadState=loaded\nActiveState=active"
	for _, raw := range []string{base, base + "\nUnitFileState=enabled\nUnitFileState=disabled", base + "\nUnitFileState=enabled\n\nmalformed"} {
		if got := parseUnitObservations(raw, []string{"a.service"}, true)["a.service"]; got != (unitObservation{}) {
			t.Errorf("invalid observation accepted: %+v", got)
		}
	}
}
