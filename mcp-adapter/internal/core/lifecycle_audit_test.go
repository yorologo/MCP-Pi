package core

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mcp-gateway-adapter/internal/sqliteutil"
)

func requireLifecycleEvent(t *testing.T, c *Core, action, id, code string, success bool) map[string]any {
	t.Helper()
	var detail, gotCode, actor string
	var flag, count int
	if err := c.store.DB().QueryRow("SELECT count(*) FROM activity WHERE action=?", action).Scan(&count); err != nil || count != 1 {
		t.Fatalf("%s: count=%d err=%v", action, count, err)
	}
	if err := c.store.DB().QueryRow("SELECT detail,coalesce(error_code,''),success,actor FROM activity WHERE action=?", action).Scan(&detail, &gotCode, &flag, &actor); err != nil {
		t.Fatal(err)
	}
	var data map[string]any
	if err := json.Unmarshal([]byte(detail), &data); err != nil {
		t.Fatal(err)
	}
	if data["request_id"] != id || gotCode != code || (flag == 1) != success || actor != "fixture-operator" {
		t.Errorf("%s: detail=%s code=%q flag=%d actor=%q", action, detail, gotCode, flag, actor)
	}
	return data
}

func TestLifecycleBackupCorrelatesEveryOutcome(t *testing.T) {
	for _, name := range []string{"success", "existing", "invalid-parent"} {
		t.Run(name, func(t *testing.T) {
			c, ctx, _, dir := seededApplianceCore(t)
			dest := filepath.Join(dir, "fixture-private-path.db")
			var want string
			if name == "existing" {
				if err := os.MkdirAll(dir, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(dest, []byte("preserve"), 0600); err != nil {
					t.Fatal(err)
				}
				want = "ALREADY_EXISTS"
			} else if name == "invalid-parent" {
				if err := os.WriteFile(dir, []byte("preserve"), 0600); err != nil {
					t.Fatal(err)
				}
				want = "INTERNAL_ERROR"
			}
			r := c.GatewayBackup(ctx, "req-backup-test", "fixture-operator", dest)
			if name == "success" && !r.OK || name != "success" && (r.OK || r.Error.Code != want) {
				t.Fatalf("unexpected response %+v", r)
			}
			requireLifecycleEvent(t, c, "REGISTRY_BACKUP_ATTEMPT", "req-backup-test", "", true)
			d := requireLifecycleEvent(t, c, "REGISTRY_BACKUP", "req-backup-test", want, name == "success")
			if name != "success" && strings.Contains(mustJSON(d), "fixture-private-path") {
				t.Error("failure audit exposed destination")
			}
			if name == "existing" {
				if v, e := os.ReadFile(dest); e != nil || string(v) != "preserve" {
					t.Fatalf("existing backup changed: %s %v", v, e)
				}
			}
		})
	}
}

func TestLifecycleMaintenanceCorrelatesBackupFailure(t *testing.T) {
	c, ctx, _, dir := seededApplianceCore(t)
	if _, err := c.store.DB().Exec("CREATE TRIGGER reject_backup_attempt BEFORE INSERT ON activity WHEN NEW.action='REGISTRY_BACKUP_ATTEMPT' BEGIN SELECT RAISE(ABORT,'fixture error'); END"); err != nil {
		t.Fatal(err)
	}
	r := c.GatewayMaintenance(ctx, "req-maint-test", "fixture-operator")
	if r.OK || r.Error.Code != "BACKUP_FAILED" {
		t.Fatalf("unexpected response %+v", r)
	}
	requireLifecycleEvent(t, c, "MAINTENANCE_ATTEMPT", "req-maint-test", "", true)
	requireLifecycleEvent(t, c, "MAINTENANCE_RUN", "req-maint-test", "BACKUP_FAILED", false)
	files, err := filepath.Glob(filepath.Join(dir, "*.db"))
	if err != nil || len(files) != 0 {
		t.Fatalf("unexpected backups %v %v", files, err)
	}
}

func TestLifecycleBackupRejectsUnauditedAttemptAndCancelledRequest(t *testing.T) {
	for _, cancelled := range []bool{false, true} {
		c, ctx, _, dir := seededApplianceCore(t)
		if cancelled {
			cx, cancel := context.WithCancel(ctx)
			cancel()
			ctx = cx
		} else if _, err := c.store.DB().Exec("CREATE TRIGGER reject_attempt BEFORE INSERT ON activity WHEN NEW.action='REGISTRY_BACKUP_ATTEMPT' BEGIN SELECT RAISE(ABORT,'fixture error'); END"); err != nil {
			t.Fatal(err)
		}
		r := c.GatewayBackup(ctx, "req-denied", "fixture-operator", filepath.Join(dir, "never.db"))
		if r.OK {
			t.Fatalf("backup accepted: %+v", r)
		}
		files, err := filepath.Glob(filepath.Join(dir, "*.db"))
		if err != nil || len(files) != 0 {
			t.Fatalf("unexpected backups %v %v", files, err)
		}
		var n int
		if err := c.store.DB().QueryRow("SELECT count(*) FROM activity WHERE action LIKE 'REGISTRY_BACKUP%'").Scan(&n); err != nil || n != 0 {
			t.Fatalf("unexpected audit %d %v", n, err)
		}
	}
}

func TestLifecycleTerminalAuditAfterCancellation(t *testing.T) {
	c, ctx, _, _ := seededApplianceCore(t)
	started := time.Now()
	detail := map[string]any{"request_id": "req-cancel"}
	if err := c.recordAuditRequired(ctx, "fixture-operator", "REGISTRY_BACKUP_ATTEMPT", "", "", detail, started); err != nil {
		t.Fatal(err)
	}
	cx, cancel := context.WithCancel(ctx)
	cancel()
	r := errorResponse("gateway_backup", "INTERNAL_ERROR", "fixture diagnostic must not persist", "req-cancel", "", "", started)
	if err := c.finishLifecycleAudit(cx, "fixture-operator", "REGISTRY_BACKUP", detail, nil, r, started); err != nil {
		t.Fatal(err)
	}
	requireLifecycleEvent(t, c, "REGISTRY_BACKUP_ATTEMPT", "req-cancel", "", true)
	d := requireLifecycleEvent(t, c, "REGISTRY_BACKUP", "req-cancel", "INTERNAL_ERROR", false)
	if strings.Contains(mustJSON(d), "fixture diagnostic") {
		t.Fatal("raw diagnostic persisted")
	}
}

func TestLifecycleFailedBackupAndUnavailableTerminalAudit(t *testing.T) {
	c, ctx, _, dir := seededApplianceCore(t)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "existing.db")
	if err := os.WriteFile(dest, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.store.DB().Exec("CREATE TRIGGER reject_outcome BEFORE INSERT ON activity WHEN NEW.action='REGISTRY_BACKUP' BEGIN SELECT RAISE(ABORT,'fixture error'); END"); err != nil {
		t.Fatal(err)
	}
	r := c.GatewayBackup(ctx, "req-audit-fail", "fixture-operator", dest)
	if r.OK || r.Error.Code != "AUDIT_UNAVAILABLE" || r.Result.(map[string]any)["operation_error_code"] != "ALREADY_EXISTS" {
		t.Fatalf("unexpected response %+v", r)
	}
	requireLifecycleEvent(t, c, "REGISTRY_BACKUP_ATTEMPT", "req-audit-fail", "", true)
	if text, err := os.ReadFile(dest); err != nil || string(text) != "preserve" {
		t.Fatalf("dest changed %q %v", text, err)
	}
}

func TestLifecycleMaintenancePreservesVerifiedBackupWhenAuditFails(t *testing.T) {
	c, ctx, _, _ := seededApplianceCore(t)
	if _, err := c.store.DB().Exec("CREATE TRIGGER reject_outcome BEFORE INSERT ON activity WHEN NEW.action='REGISTRY_BACKUP' BEGIN SELECT RAISE(ABORT,'fixture error'); END"); err != nil {
		t.Fatal(err)
	}
	r := c.GatewayMaintenance(ctx, "req-nested-audit", "fixture-operator")
	if r.OK || r.Error.Code != "BACKUP_FAILED" {
		t.Fatalf("unexpected response %+v", r)
	}
	data, ok := r.Result.(map[string]any)
	if !ok || data["maintenance_complete"] != false {
		t.Fatalf("missing artifact evidence: %+v", r)
	}
	info, err := sqliteutil.Inspect(ctx, data["backup_created"].(string))
	if err != nil || info.SHA256 != data["backup_sha256"] || info.Integrity != "ok" {
		t.Fatalf("bad artifact %+v %v", info, err)
	}
	d := requireLifecycleEvent(t, c, "MAINTENANCE_RUN", "req-nested-audit", "BACKUP_FAILED", false)
	if d["backup_sha256"] != info.SHA256 || d["backup_error_code"] != "AUDIT_UNAVAILABLE" {
		t.Fatalf("lost nested evidence %+v", d)
	}
	var n int
	if err := c.store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='ACTIVITY_PRUNE'").Scan(&n); err != nil || n != 0 {
		t.Fatalf("retention dispatched %d %v", n, err)
	}
}

func TestLifecycleMaintenanceSuccessUsesGeneratedCorrelation(t *testing.T) {
	c, ctx, _, _ := seededApplianceCore(t)
	r := c.GatewayMaintenance(ctx, "", "fixture-operator")
	if !r.OK || !strings.HasPrefix(r.RequestID, "req-") {
		t.Fatalf("missing generated ID %+v", r)
	}
	requireLifecycleEvent(t, c, "MAINTENANCE_ATTEMPT", r.RequestID, "", true)
	requireLifecycleEvent(t, c, "REGISTRY_BACKUP_ATTEMPT", r.RequestID, "", true)
	requireLifecycleEvent(t, c, "REGISTRY_BACKUP", r.RequestID, "", true)
	requireLifecycleEvent(t, c, "MAINTENANCE_RUN", r.RequestID, "", true)
}

func TestLifecycleMaintenanceUnavailableTerminalAuditRetainsProgress(t *testing.T) {
	for _, partial := range []bool{false, true} {
		c, ctx, _, _ := seededApplianceCore(t)
		if err := c.store.SetSetting(ctx, "activity_retention", "100"); err != nil {
			t.Fatal(err)
		}
		n := 150
		if partial {
			n = 2500
		}
		if _, err := c.store.DB().Exec("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?) INSERT INTO activity(action) SELECT 'seed' FROM n", n); err != nil {
			t.Fatal(err)
		}
		if partial {
			if _, err := c.store.DB().Exec("CREATE TRIGGER reject_second_prune BEFORE INSERT ON activity WHEN NEW.action='ACTIVITY_PRUNE' AND EXISTS (SELECT 1 FROM activity WHERE action='ACTIVITY_PRUNE') BEGIN SELECT RAISE(ABORT,'fixture error'); END"); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := c.store.DB().Exec("CREATE TRIGGER reject_outcome BEFORE INSERT ON activity WHEN NEW.action='MAINTENANCE_RUN' BEGIN SELECT RAISE(ABORT,'fixture error'); END"); err != nil {
			t.Fatal(err)
		}
		r := c.GatewayMaintenance(ctx, "req-final-audit", "fixture-operator")
		if r.OK || r.Error.Code != "AUDIT_UNAVAILABLE" {
			t.Fatalf("unexpected result %+v", r)
		}
		d := r.Result.(map[string]any)
		if d["maintenance_complete"] != false {
			t.Fatalf("misleading completion %+v", d)
		}
		count, ok := d["pruned_activity_count"].(int64)
		if !ok || count <= 0 || partial && (count != 1000 || d["operation_error_code"] != "ACTIVITY_RETENTION_FAILED") {
			t.Fatalf("lost committed progress %+v", d)
		}
		info, err := sqliteutil.Inspect(ctx, d["backup_created"].(string))
		if err != nil || info.Integrity != "ok" || info.SHA256 != d["backup_sha256"] {
			t.Fatalf("lost backup %+v %v", info, err)
		}
	}
}
