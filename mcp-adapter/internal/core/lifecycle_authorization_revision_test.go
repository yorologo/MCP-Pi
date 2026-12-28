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

func TestLifecycleRevocationPreventsPrivilegedDispatch(t *testing.T) {
	previous := scheduleReboot
	t.Cleanup(func() { scheduleReboot = previous })
	for _, tc := range []struct{ tool, cap, action, change string }{
		{"gateway_reboot", "reboot", "REBOOT_ATTEMPT", "UPDATE grants SET enabled=0 WHERE client_id='client'"},
		{"gateway_reboot", "reboot", "REBOOT_ATTEMPT", "UPDATE settings SET value='false' WHERE key='gateway_enabled'"},
		{"gateway_backup", "backup", "REGISTRY_BACKUP_ATTEMPT", "UPDATE grants SET enabled=0 WHERE client_id='client'"},
		{"gateway_backup", "backup", "REGISTRY_BACKUP_ATTEMPT", "UPDATE ai_clients SET enabled=0 WHERE id='client'"},
		{"gateway_maintenance", "maintenance", "MAINTENANCE_ATTEMPT", "UPDATE grants SET enabled=0 WHERE client_id='client'"},
		{"gateway_maintenance", "maintenance", "REGISTRY_BACKUP_ATTEMPT", "UPDATE grants SET enabled=0 WHERE client_id='client'"},
	} {
		t.Run(tc.tool+"/"+tc.action+"/"+tc.change, func(t *testing.T) {
			c, ctx, _, dir := seededApplianceCore(t)
			db := c.store.DB()
			for _, stmt := range []string{
				"INSERT INTO ai_clients(id,display_name,enabled) VALUES ('client','Fixture',1)",
				"INSERT INTO grants(client_id,target_id,project_id,capability,enabled) VALUES ('client',NULL,NULL,'" + tc.cap + "',1)",
				"CREATE TRIGGER revoke_lifecycle AFTER INSERT ON activity WHEN NEW.action='" + tc.action + "' BEGIN " + tc.change + "; END",
			} {
				if _, e := db.Exec(stmt); e != nil {
					t.Fatal(e)
				}
			}
			if tc.tool == "gateway_maintenance" {
				// Stop the broken implementation immediately after its unwanted
				// SQLite backup; never reach rotation, Doctor or retention.
				if _, e := db.Exec("CREATE TRIGGER stop_fixture_after_backup BEFORE INSERT ON activity WHEN NEW.action='REGISTRY_BACKUP' BEGIN SELECT RAISE(ABORT,'fixture stop'); END"); e != nil {
					t.Fatal(e)
				}
			}
			calls := 0
			scheduleReboot = func(context.Context, time.Time) error { calls++; return nil }
			args := map[string]any{}
			if tc.tool == "gateway_reboot" {
				args["confirm"] = true
			}
			got := c.Invoke(ctx, Invocation{ClientID: "client", RequestID: "fixture"}, tc.tool, args)
			files, e := filepath.Glob(filepath.Join(dir, "*.db"))
			if e != nil {
				t.Fatal(e)
			}
			if got["ok"] == true || calls != 0 || len(files) != 0 {
				t.Fatalf("revoked lifecycle operation dispatched: scheduled=%d backups=%d result=%+v", calls, len(files), got)
			}
			if got["error"].(map[string]any)["recovery"].(map[string]any)["operation_state"] != "not_started" {
				t.Fatalf("missing no-start proof: %+v", got)
			}
			terminal := map[string]string{"gateway_reboot": "REBOOT_SCHEDULE", "gateway_backup": "REGISTRY_BACKUP", "gateway_maintenance": "MAINTENANCE_RUN"}[tc.tool]
			var n int
			if err := db.QueryRow("SELECT count(*) FROM activity WHERE action=? AND success=0 AND json_extract(detail,'$.request_id')='fixture' AND json_extract(detail,'$.operation_state')='not_started'", terminal).Scan(&n); err != nil || n != 1 {
				t.Fatalf("terminal proof: %d %v", n, err)
			}
		})
	}
}

func TestLifecycleMaintenancePreservesPartialProgressOnRevocation(t *testing.T) {
	for _, stage := range []string{"REGISTRY_BACKUP", "ACTIVITY_PRUNE", "none"} {
		t.Run(stage, func(t *testing.T) {
			c, ctx, _, dir := seededApplianceCore(t)
			db := c.store.DB()
			for _, sql := range []string{
				"INSERT INTO ai_clients(id,display_name,enabled) VALUES ('client','Fixture',1)",
				"INSERT INTO grants(client_id,target_id,project_id,capability,enabled) VALUES ('client',NULL,NULL,'maintenance',1)",
				"UPDATE settings SET value='100' WHERE key='activity_retention'",
				"WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<2500) INSERT INTO activity(action) SELECT 'seed' FROM n",
			} {
				if _, err := db.Exec(sql); err != nil {
					t.Fatal(err)
				}
			}
			if stage != "none" {
				if _, err := db.Exec("CREATE TRIGGER revoke_lifecycle AFTER INSERT ON activity WHEN NEW.action='" + stage + "' BEGIN UPDATE grants SET enabled=0 WHERE client_id='client'; END"); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 6; i++ {
				p := filepath.Join(dir, fmt.Sprintf("gateway_backup_fixture_%d.db", i))
				if err := os.WriteFile(p, []byte("fixture"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			doctorCalls := 0
			doctor := func(_ context.Context, id string, _ DoctorOptions) Response {
				doctorCalls++
				return successResponse("gateway_doctor", map[string]any{"database_integrity": "ok", "status": "OK"}, id, "", "", time.Now())
			}
			r := c.gatewayMaintenanceAuthorized(ctx, "fixture", "client", "client", doctor)
			if stage == "none" {
				if !r.OK || doctorCalls != 1 {
					t.Fatalf("maintenance-only capability failed: %+v", r)
				}
				return
			}
			if r.OK || r.Error.NotStarted || r.Error.Code != "TOOL_NOT_ALLOWED" {
				t.Fatalf("partial outcome misclassified: %+v", r)
			}
			res := r.Result.(map[string]any)
			if res["maintenance_complete"] != false || res["backup_sha256"] == "" {
				t.Fatalf("backup evidence lost: %+v", res)
			}
			if stage == "REGISTRY_BACKUP" {
				if doctorCalls != 0 || res["pruned_backups_count"] != 0 || res["pruned_activity_count"] != int64(0) {
					t.Fatalf("continued after revocation: %+v", res)
				}
				files, err := filepath.Glob(filepath.Join(dir, "*.db"))
				if err != nil || len(files) != 7 {
					t.Fatalf("rotation dispatched: %v %v", files, err)
				}
			} else if doctorCalls != 1 || res["pruned_activity_count"] != int64(1000) {
				t.Fatalf("retention continued after first committed batch: %+v", res)
			}
		})
	}
}

func TestLifecycleDeniedTerminalAuditPreservesNoStart(t *testing.T) {
	previous := scheduleReboot
	t.Cleanup(func() { scheduleReboot = previous })
	c, ctx, _, _ := seededApplianceCore(t)
	for _, sql := range []string{
		"CREATE TRIGGER disable_after_intent AFTER INSERT ON activity WHEN NEW.action='REBOOT_ATTEMPT' BEGIN UPDATE settings SET value='false' WHERE key='gateway_enabled'; END",
		"CREATE TRIGGER reject_outcome BEFORE INSERT ON activity WHEN NEW.action='REBOOT_SCHEDULE' BEGIN SELECT RAISE(ABORT,'fixture'); END",
	} {
		if _, err := c.store.DB().Exec(sql); err != nil {
			t.Fatal(err)
		}
	}
	scheduleReboot = func(context.Context, time.Time) error { t.Fatal("reboot dispatched"); return nil }
	r := c.GatewayReboot(ctx, "fixture", "trusted-operator", true)
	if r.OK || r.Error.Code != "AUDIT_UNAVAILABLE" || !r.Error.NotStarted || !strings.Contains(r.Error.Message, "not started") {
		t.Fatalf("no-start proof lost: %+v", r)
	}
}
