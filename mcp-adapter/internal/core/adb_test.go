package core

import (
	"context"
	"strings"
	"testing"

	"mcp-gateway-adapter/internal/registry"
	"mcp-gateway-adapter/internal/remote"
)

func TestAndroidStatusRequiresExactGrantAndAudit(t *testing.T) {
	c, _, db := seededRemoteCore(t)
	ctx := context.Background()
	target := registry.Target{ID: "phone", Platform: registry.AndroidADBPlatform, ADBEnabled: true, ADBSerial: "adb-SERIAL1-Abc123._adb-tls-connect._tcp", User: "shell", PrivilegePolicy: "never", Enabled: true}
	if err := c.store.AddTarget(ctx, target); err != nil {
		t.Fatal(err)
	}
	calls := 0
	probe := func(_ context.Context, serial string) (map[string]any, error) {
		calls++
		if serial != "adb-SERIAL1-Abc123._adb-tls-connect._tcp" {
			t.Fatalf("wrong device: %q", serial)
		}
		return map[string]any{"transport": "adb-wifi", "reachable": true}, nil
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
	// A contradictory daemon inventory must produce a failed outcome, not
	// a reachable device or a private inventory payload.
	r = c.androidStatus(ctx, "req-ambiguous", "client", "phone", func(context.Context, string) (map[string]any, error) {
		return map[string]any{"model": "PrivateAmbiguousFixture"}, remote.NewError("ADB_IDENTITY_AMBIGUOUS", "PrivateAmbiguousFixture", -1)
	})
	if r.OK || r.Result != nil || r.Error == nil || r.Error.Code != "ADB_IDENTITY_AMBIGUOUS" || strings.Contains(r.Error.Message, "PrivateAmbiguousFixture") {
		t.Fatalf("ambiguous result=%+v", r)
	}
	if err := db.QueryRow("SELECT COUNT(*) FROM activity WHERE action='ANDROID_STATUS' AND success=0 AND error_code='ADB_IDENTITY_AMBIGUOUS'").Scan(&n); err != nil || n != 1 {
		t.Fatalf("ambiguous audit=%d err=%v", n, err)
	}
	if err := db.QueryRow("SELECT COUNT(*) FROM activity WHERE detail LIKE '%PrivateAmbiguousFixture%'").Scan(&n); err != nil || n != 0 {
		t.Fatalf("inventory retained=%d err=%v", n, err)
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
	if err := c.store.AddTarget(ctx, registry.Target{ID: "phone", Platform: registry.AndroidADBPlatform, ADBEnabled: true, ADBSerial: "adb-SERIAL1-Abc123._adb-tls-connect._tcp", User: "shell", PrivilegePolicy: "never", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if r := c.AndroidStatusForAdmin(ctx, "req", "", "phone", ""); r.OK || r.Error.Code != "TOOL_NOT_ALLOWED" {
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

func TestAndroidTermuxADBDisableBlocksProbeWithoutDisablingSSH(t *testing.T) {
	c, _, _ := seededRemoteCore(t)
	ctx := context.Background()
	target := registry.Target{ID: "android", Platform: "android-termux", Host: "192.0.2.20", Port: 8022, User: "worker", PrivilegePolicy: "never", Enabled: true}
	if err := c.store.AddTarget(ctx, target); err != nil {
		t.Fatal(err)
	}
	const selector = "adb-SERIAL1-Abc123._adb-tls-connect._tcp"
	if _, err := c.store.AddGrant(ctx, registry.Grant{ClientID: "client", TargetID: target.ID, ProjectID: "*", Capability: "android_status", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	event := registry.Activity{Actor: "operator", Action: "configure_adb", Success: true}
	calls := 0
	probe := func(context.Context, string) (map[string]any, error) {
		calls++
		return map[string]any{"reachable": true}, nil
	}
	r := c.androidStatus(ctx, "req", "client", target.ID, probe)
	if r.OK || r.Error.Code != "ADB_DISABLED" || calls != 0 {
		t.Fatalf("disabled probe %+v calls=%d", r, calls)
	}
	before, err := c.store.GetTargetRecord(ctx, target.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.store.ConfigureADBAudited(ctx, target.ID, selector, true, before.ConfigRevision(), event); err != nil {
		t.Fatal(err)
	}
	if r := c.androidStatus(ctx, "req", "client", target.ID, probe); !r.OK || calls != 1 {
		t.Fatalf("enabled probe %+v calls=%d", r, calls)
	}
	r = c.androidStatus(ctx, "req", "client", target.ID, func(context.Context, string) (map[string]any, error) {
		current, err := c.store.GetTargetRecord(ctx, target.ID, true)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.store.ConfigureADBAudited(ctx, target.ID, selector, false, current.ConfigRevision(), event); err != nil {
			t.Fatal(err)
		}
		return map[string]any{"reachable": true}, nil
	})
	if r.OK || r.Error.Code != "ADB_DISABLED" {
		t.Fatalf("returned inventory after disable %+v", r)
	}
	got, err := c.store.GetTarget(ctx, target.ID, false)
	if err != nil || got.Host != target.Host || got.Port != target.Port || got.ADBEnabled {
		t.Fatalf("SSH state changed %+v err=%v", got, err)
	}
}

func TestAndroidStatusWithholdsDataAfterAuthorizationChanges(t *testing.T) {
	for _, tc := range []struct{ name, code, statement string }{
		{"grant revoked", "TOOL_NOT_ALLOWED", "DELETE FROM grants WHERE capability='android_status'"},
		{"client disabled", "TOOL_NOT_ALLOWED", "UPDATE ai_clients SET enabled=0 WHERE id='client'"},
		{"gateway disabled", "GATEWAY_DISABLED", "UPDATE settings SET value='false' WHERE key='gateway_enabled'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _, db := seededRemoteCore(t)
			ctx := context.Background()
			target := registry.Target{ID: "phone", Platform: registry.AndroidADBPlatform, ADBEnabled: true, ADBSerial: "adb-Fixture._adb-tls-connect._tcp", User: "shell", PrivilegePolicy: "never", Enabled: true}
			if err := c.store.AddTarget(ctx, target); err != nil {
				t.Fatal(err)
			}
			if _, err := c.store.AddGrant(ctx, registry.Grant{ClientID: "client", TargetID: target.ID, ProjectID: "*", Capability: "android_status", Enabled: true}); err != nil {
				t.Fatal(err)
			}
			r := c.androidStatus(ctx, "req", "client", target.ID, func(context.Context, string) (map[string]any, error) {
				if _, err := db.Exec(tc.statement); err != nil {
					t.Fatal(err)
				}
				return map[string]any{"model": "PrivateFixture"}, nil
			})
			if r.OK || r.Error == nil || r.Error.Code != tc.code || r.Result != nil {
				t.Fatalf("revoked observation returned %+v", r)
			}
			var n int
			if err := db.QueryRow("SELECT COUNT(*) FROM activity WHERE action='ANDROID_STATUS' AND success=0 AND error_code=?", tc.code).Scan(&n); err != nil || n != 1 {
				t.Fatalf("failure audit=%d err=%v", n, err)
			}
		})
	}
}
