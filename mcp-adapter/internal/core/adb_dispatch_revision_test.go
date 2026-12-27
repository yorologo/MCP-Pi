package core

import (
	"context"
	"testing"

	"mcp-gateway-adapter/internal/registry"
)

func TestAndroidStatusDoesNotProbeAfterIntentRevocation(t *testing.T) {
	for _, tc := range []struct{ name, client, mutation string }{
		{"gateway_disabled", "client", "UPDATE settings SET value='false' WHERE key='gateway_enabled'"},
		{"grant_revoked", "client", "UPDATE grants SET enabled=0 WHERE capability='android_status'"},
		{"client_disabled", "client", "UPDATE ai_clients SET enabled=0 WHERE id='client'"},
		{"adb_disabled", "client", "UPDATE targets SET adb_enabled=0 WHERE id='phone'"},
		{"target_disabled", "client", "UPDATE targets SET enabled=0 WHERE id='phone'"},
		{"selector_changed", "client", "UPDATE targets SET adb_serial='adb-Other._adb-tls-connect._tcp' WHERE id='phone'"},
		{"reserved_gateway_disabled", "admin", "UPDATE settings SET value='false' WHERE key='gateway_enabled'"},
		{"reserved_adb_disabled", "admin", "UPDATE targets SET adb_enabled=0 WHERE id='phone'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _, db := seededRemoteCore(t)
			ctx := context.Background()
			target := registry.Target{ID: "phone", Platform: registry.AndroidADBPlatform, ADBEnabled: true, ADBSerial: "adb-Fixture._adb-tls-connect._tcp", User: "shell", PrivilegePolicy: "never", Enabled: true}
			if err := c.store.AddTarget(ctx, target); err != nil {
				t.Fatal(err)
			}
			if _, err := c.store.AddGrant(ctx, registry.Grant{ClientID: "client", TargetID: "phone", ProjectID: "*", Capability: "android_status", Enabled: true}); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec("CREATE TRIGGER revoke_adb_on_intent AFTER INSERT ON activity WHEN NEW.action='ANDROID_STATUS_ATTEMPT' BEGIN " + tc.mutation + "; END"); err != nil {
				t.Fatal(err)
			}
			calls := 0
			got := c.androidStatusAuthorized(ctx, "fixture", tc.client, tc.client, "phone", func(context.Context, string) (map[string]any, error) {
				calls++
				return map[string]any{"reachable": true}, nil
			})
			if got.OK || calls != 0 || got.Error == nil || !got.Error.NotStarted {
				t.Fatalf("revoked diagnostic still probed: calls=%d outcome=%+v", calls, got)
			}
			var intent, terminal int
			if err := db.QueryRow("SELECT count(CASE WHEN action='ANDROID_STATUS_ATTEMPT' THEN 1 END),count(CASE WHEN action='ANDROID_STATUS' AND success=0 AND json_extract(detail,'$.not_started')=1 AND json_extract(detail,'$.request_id')='fixture' THEN 1 END) FROM activity").Scan(&intent, &terminal); err != nil || intent != 1 || terminal != 1 {
				t.Fatalf("audit intent=%d terminal=%d err=%v", intent, terminal, err)
			}

		})
	}
}

func TestAndroidStatusRechecksRevisionAndCancellationAfterProbe(t *testing.T) {
	for _, tc := range []struct{ name, mutation, code string }{
		{"target_revision", "UPDATE targets SET display_name='Changed' WHERE id='phone'", "ADB_CONFIG_CONFLICT"},
		{"platform_revision", "UPDATE targets SET platform='android-termux',host='192.0.2.20',port=8022,user='worker' WHERE id='phone'", "ADB_CONFIG_CONFLICT"},
		{"cancelled", "", "REQUEST_CANCELLED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _, db := seededRemoteCore(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			target := registry.Target{ID: "phone", Platform: registry.AndroidADBPlatform, ADBEnabled: true, ADBSerial: "adb-Fixture._adb-tls-connect._tcp", User: "shell", PrivilegePolicy: "never", Enabled: true}
			if err := c.store.AddTarget(ctx, target); err != nil {
				t.Fatal(err)
			}
			calls := 0
			got := c.androidStatusAuthorized(ctx, "fixture", "admin", "operator", "phone", func(context.Context, string) (map[string]any, error) {
				calls++
				if tc.mutation == "" {
					cancel()
				} else if _, err := db.Exec(tc.mutation); err != nil {
					t.Fatal(err)
				}
				return map[string]any{"model": "PrivateFixture"}, nil
			})
			if got.OK || got.Result != nil || got.Error == nil || got.Error.Code != tc.code || got.Error.NotStarted || calls != 1 {
				t.Fatalf("stale/cancelled result: %+v calls=%d", got, calls)
			}
			var n int
			if err := db.QueryRow("SELECT count(*) FROM activity WHERE action='ANDROID_STATUS' AND success=0 AND error_code=? AND detail NOT LIKE '%PrivateFixture%'", tc.code).Scan(&n); err != nil || n != 1 {
				t.Fatalf("missing terminal audit: %d %v", n, err)
			}
		})
	}
}

func TestAndroidStatusRetainsNotStartedIfTerminalAuditFails(t *testing.T) {
	c, _, db := seededRemoteCore(t)
	ctx := context.Background()
	target := registry.Target{ID: "phone", Platform: registry.AndroidADBPlatform, ADBEnabled: true, ADBSerial: "adb-Fixture._adb-tls-connect._tcp", User: "shell", PrivilegePolicy: "never", Enabled: true}
	if err := c.store.AddTarget(ctx, target); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("CREATE TRIGGER revoke_adb_on_intent AFTER INSERT ON activity WHEN NEW.action='ANDROID_STATUS_ATTEMPT' BEGIN UPDATE targets SET adb_enabled=0 WHERE id='phone'; END; CREATE TRIGGER reject_terminal BEFORE INSERT ON activity WHEN NEW.action='ANDROID_STATUS' BEGIN SELECT RAISE(ABORT,'fixture'); END"); err != nil {
		t.Fatal(err)
	}
	calls := 0
	got := c.androidStatusAuthorized(ctx, "fixture", "admin", "operator", "phone", func(context.Context, string) (map[string]any, error) {
		calls++
		return map[string]any{"reachable": true}, nil
	})
	if got.OK || got.Error == nil || got.Error.Code != "AUDIT_UNAVAILABLE" || !got.Error.NotStarted || calls != 0 {
		t.Fatalf("lost not-started evidence: %+v calls=%d", got, calls)
	}
}

func TestAndroidAdminRejectsReviewedRevisionBeforeInventory(t *testing.T) {
	c, _, db := seededRemoteCore(t)
	ctx := context.Background()
	target := registry.Target{ID: "phone", Platform: registry.AndroidADBPlatform, ADBEnabled: true, ADBSerial: "adb-Fixture._adb-tls-connect._tcp", User: "shell", PrivilegePolicy: "never", Enabled: true}
	if err := c.store.AddTarget(ctx, target); err != nil {
		t.Fatal(err)
	}
	reviewed, err := c.store.GetTargetRecord(ctx, "phone", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE targets SET adb_serial='adb-New._adb-tls-connect._tcp' WHERE id='phone'"); err != nil {
		t.Fatal(err)
	}
	// The exported Admin path must reject before using the actual daemon.
	got := c.AndroidStatusForAdmin(ctx, "fixture", "operator", "phone", reviewed.ConfigRevision())
	if got.OK || got.Error == nil || got.Error.Code != "ADB_CONFIG_CONFLICT" || !got.Error.NotStarted {
		t.Fatalf("stale reviewed selector accepted: %+v", got)
	}
	var n int
	if err := db.QueryRow("SELECT count(*) FROM activity WHERE action='ANDROID_STATUS_ATTEMPT'").Scan(&n); err != nil || n != 0 {
		t.Fatalf("unexpected intent: %d %v", n, err)
	}
}
