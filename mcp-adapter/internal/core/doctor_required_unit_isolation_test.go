package core

import (
	"context"
	"os"
	"strings"
	"testing"
)

// A real appliance installer reached ready but its Doctor could not prove
// either required service after the all-unit observation failed. An optional
// inventory timeout must not erase independent positive runtime evidence.
func TestDoctorRequiredUnitsSurviveOptionalInventoryFailure(t *testing.T) {
	for _, mode := range []string{"optional-timeout", "optional-error", "required-error"} {
		t.Run(mode, func(t *testing.T) {
			c, ctx, _, _ := seededApplianceCore(t)
			dir := localProbeFixture(t, "systemctl", `case "$*" in
*"--property=UnitFileState"*)
    case "$FIXTURE_MODE" in
    optional-timeout) exec sleep 6 ;;
    optional-error) exit 1 ;;
    esac
    printf 'Id=mcp-gateway-tunnel.service\nLoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n'
    ;;
*)
    if [ "$FIXTURE_MODE" = required-error ]; then exit 1; fi
    printf '%s' "$REQUIRED_FRAME"
    ;;
esac`)
			t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
			t.Setenv("FIXTURE_MODE", mode)
			t.Setenv("REQUIRED_FRAME", "Id=mcp-gateway-admin.service\nLoadState=loaded\nActiveState=active\n\n"+
				"Id=mcp-gateway-mcp.service\nLoadState=loaded\nActiveState=active\n\n"+
				"Id=mcp-gateway-maintenance.timer\nLoadState=loaded\nActiveState=active\n\n"+
				"Id=mcp-gateway-postboot.service\nLoadState=loaded\nActiveState=active\n")
			resp := c.gatewayDoctor(ctx, "doctor-isolation", DoctorOptions{}, func() bool { return true }, func(context.Context, string) (bool, string) { return true, "fixture ready" })
			got := resp.Result.(map[string]any)
			wantOK := mode != "required-error"
			if resp.OK != wantOK {
				t.Errorf("Doctor OK=%v want %v", resp.OK, wantOK)
			}
			required := 0
			for _, check := range got["checks"].([]DoctorCheck) {
				switch check.Name {
				case "Admin Service", "MCP Service", "Maintenance Timer", "Post-Boot Verification":
					required++
					if check.Passed != wantOK {
						t.Errorf("%s passed=%v want %v", check.Name, check.Passed, wantOK)
					}
				case "Optional Tunnel":
					if wantOK && (check.Passed || !strings.Contains(check.Message, "unable to verify")) {
						t.Errorf("optional timeout falsely certified/skipped: %+v", check)
					}
				}
			}
			if required != 4 {
				t.Errorf("required check count=%d", required)
			}
			wantTunnel := "WARN"
			if !wantOK {
				wantTunnel = "SKIP"
			} // independent, healthy optional evidence
			if tunnel := got["control_path"].(map[string]any)["tunnel"].(map[string]string)["status"]; tunnel != wantTunnel {
				t.Errorf("optional tunnel=%s want %s", tunnel, wantTunnel)
			}
		})
	}
}
