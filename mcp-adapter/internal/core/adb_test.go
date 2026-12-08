package core

import (
	"context"
	"mcp-gateway-adapter/internal/registry"
	"mcp-gateway-adapter/internal/remote"
	"testing"
)

func TestAndroidStatusRequiresExactGrantAndAudit(t *testing.T) {
	c, _, db := seededRemoteCore(t)
	ctx := context.Background()
	target := registry.Target{ID: "phone", Platform: registry.AndroidADBPlatform, ADBSerial: "SERIAL1", User: "shell", PrivilegePolicy: "never", Enabled: true}
	if err := c.store.AddTarget(ctx, target); err != nil {
		t.Fatal(err)
	}
	calls := 0
	probe := func(_ context.Context, serial string) (map[string]any, error) {
		calls++
		if serial != "SERIAL1" {
			t.Fatalf("wrong device: %q", serial)
		}
		return map[string]any{"transport": "adb-usb", "reachable": true}, nil
	}
	check := func(want string) {
		t.Helper()
		r := c.androidStatus(ctx, "req", "client", "phone", probe)
		if want == "" {
			if !r.OK {
				t.Fatalf("status=%+v", r)
			}
		} else if r.OK || r.Error == nil || r.Error.Code != want {
			t.Fatalf("wanted %s got %+v", want, r)
		}
	}
	check("TOOL_NOT_ALLOWED")
	if _, err := db.Exec("INSERT INTO grants(client_id,capability) VALUES ('client','*')"); err != nil {
		t.Fatal(err)
	}
	check("TOOL_NOT_ALLOWED")
	// Even a malformed database record with wildcard scope must not authorize.
	if _, err := db.Exec("INSERT INTO grants(client_id,capability) VALUES ('client','android_status')"); err != nil {
		t.Fatal(err)
	}
	check("TOOL_NOT_ALLOWED")
	if calls != 0 {
		t.Fatalf("unauthorized probe calls=%d", calls)
	}
	if _, err := c.store.AddGrant(ctx, registry.Grant{ClientID: "client", TargetID: "phone", ProjectID: "*", Capability: "android_status", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	check("")
	if calls != 1 {
		t.Fatalf("authorized calls=%d", calls)
	}
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM activity WHERE actor='client' AND target_id='phone' AND action IN ('ANDROID_STATUS_ATTEMPT','ANDROID_STATUS')").Scan(&n); err != nil || n != 2 {
		t.Fatalf("audit=%d err=%v", n, err)
	}
	// Generic tools and shell grants never turn an ADB Target into SSH.
	for _, tool := range []string{"target_status", "read_file", "run_command", "run_task"} {
		decision, err := c.Authorize(ctx, "client", "phone", "", tool, false)
		if err != nil || decision.Allowed {
			t.Fatalf("tool %s unexpectedly authorized", tool)
		}
	}
	if _, err := db.Exec("CREATE TRIGGER reject_adb BEFORE INSERT ON activity WHEN NEW.action='ANDROID_STATUS_ATTEMPT' BEGIN SELECT RAISE(ABORT,'audit unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	check("AUDIT_UNAVAILABLE")
	if calls != 1 {
		t.Fatal("probe executed without required audit")
	}
	if _, err := db.Exec("DROP TRIGGER reject_adb; CREATE TRIGGER reject_adb BEFORE INSERT ON activity WHEN NEW.action='ANDROID_STATUS' BEGIN SELECT RAISE(ABORT,'audit unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	check("AUDIT_UNAVAILABLE")
	if calls != 2 {
		t.Fatal("expected authorized probe but no successful response without final audit")
	}
	if _, err := db.Exec("DROP TRIGGER reject_adb"); err != nil {
		t.Fatal(err)
	}
	r := c.androidStatus(ctx, "req", "client", "phone", func(context.Context, string) (map[string]any, error) {
		return nil, remote.NewError("ADB_DEVICE_NOT_READY", "not ready", -1)
	})
	if r.OK || r.Error.Code != "ADB_DEVICE_NOT_READY" {
		t.Fatalf("failure result=%+v", r)
	}
	if err := db.QueryRow("SELECT COUNT(*) FROM activity WHERE action='ANDROID_STATUS' AND success=0 AND error_code='ADB_DEVICE_NOT_READY'").Scan(&n); err != nil || n != 1 {
		t.Fatalf("failed probe audit=%d err=%v", n, err)
	}
	if err := c.store.SetSetting(ctx, "gateway_enabled", "false"); err != nil {
		t.Fatal(err)
	}
	check("GATEWAY_DISABLED")
	if calls != 2 {
		t.Fatal("kill switch did not block probe")
	}
}

func TestAndroidStatusAdminAuditIdentity(t *testing.T) {
	c, _, db := seededRemoteCore(t)
	ctx := context.Background()
	if err := c.store.AddTarget(ctx, registry.Target{ID: "phone", Platform: registry.AndroidADBPlatform, ADBSerial: "SERIAL1", User: "shell", PrivilegePolicy: "never", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if r := c.AndroidStatusForAdmin(ctx, "req", "", "phone"); r.OK || r.Error.Code != "TOOL_NOT_ALLOWED" {
		t.Fatalf("empty identity accepted: %+v", r)
	}
	r := c.androidStatusAuthorized(ctx, "req", "admin", "operator-alice", "phone", func(context.Context, string) (map[string]any, error) { return map[string]any{"reachable": true}, nil })
	if !r.OK {
		t.Fatalf("admin status=%+v", r)
	}
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM activity WHERE actor='operator-alice' AND target_id='phone' AND action IN ('ANDROID_STATUS_ATTEMPT','ANDROID_STATUS')").Scan(&n); err != nil || n != 2 {
		t.Fatalf("audit=%d err=%v", n, err)
	}
}
