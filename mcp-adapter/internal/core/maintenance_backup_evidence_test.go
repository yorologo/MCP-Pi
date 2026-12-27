package core

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestMaintenanceWithholdsRetentionWhenBackupChangesAfterDoctor(t *testing.T) {
	for _, mode := range []string{"missing", "same-size", "replaced", "sidecar"} {
		t.Run(mode, func(t *testing.T) {
			c, ctx, _, dir := seededApplianceCore(t)
			if err := c.store.SetSetting(ctx, "activity_retention", "100"); err != nil {
				t.Fatal(err)
			}
			if _, err := c.store.DB().Exec("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<150) INSERT INTO activity(action) SELECT 'seed' FROM n"); err != nil {
				t.Fatal(err)
			}
			changed := false
			doctor := func(ctx context.Context, id string, opts DoctorOptions) Response {
				result := c.GatewayDoctor(ctx, id, opts)
				if !result.OK {
					t.Fatalf("fixture Doctor: %+v", result)
				}
				files, err := filepath.Glob(filepath.Join(dir, "gateway_backup_*.db"))
				if err != nil || len(files) != 1 {
					t.Fatalf("expected one fixture backup: %v %v", files, err)
				}
				path := files[0]
				switch mode {
				case "missing":
					err = os.Remove(path)
				case "same-size":
					before, e := os.Stat(path)
					if e != nil {
						t.Fatal(e)
					}
					f, e := os.OpenFile(path, os.O_RDWR, 0)
					if e != nil {
						t.Fatal(e)
					}
					var b [1]byte
					if _, e = f.ReadAt(b[:], before.Size()-1); e != nil {
						t.Fatal(e)
					}
					b[0] ^= 0xFF
					_, e = f.WriteAt(b[:], before.Size()-1)
					if e != nil {
						t.Fatal(e)
					}
					if e = f.Close(); e != nil {
						t.Fatal(e)
					}
					err = os.Chtimes(path, before.ModTime(), before.ModTime())
				case "replaced":
					data, e := os.ReadFile(path)
					if e != nil {
						t.Fatal(e)
					}
					if e = os.Rename(path, path+".original"); e != nil {
						t.Fatal(e)
					}
					err = os.WriteFile(path, data, 0600)
				case "sidecar":
					err = os.WriteFile(path+"-wal", []byte("fixture unverified sidecar"), 0600)
				}
				if err != nil {
					t.Fatal(err)
				}
				changed = true
				return result
			}
			result := c.gatewayMaintenance(ctx, "fixture-backup-drift", "fixture-operator", doctor)
			if !changed {
				t.Fatal("fixture did not change backup")
			}
			if result.OK || result.Error == nil || result.Error.Code != "ACTIVITY_RETENTION_FAILED" {
				t.Errorf("backup drift did not stop maintenance: success=%t error=%+v", result.OK, result.Error)
			}
			detail, ok := result.Result.(map[string]any)
			if !ok || detail["backup_receipt_recheck_failed"] != true || detail["pruned_activity_count"] != int64(0) || detail["maintenance_complete"] != false {
				t.Errorf("incomplete retention evidence: %+v", detail)
			}
			audit := requireLifecycleEvent(t, c, "MAINTENANCE_RUN", "fixture-backup-drift", "ACTIVITY_RETENTION_FAILED", false)
			if audit["backup_receipt_recheck_failed"] != true || audit["pruned_activity_count"] != float64(0) {
				t.Errorf("incomplete terminal audit: %+v", audit)
			}
			var n, pruned int
			if err := c.store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='seed'").Scan(&n); err != nil || n != 150 {
				t.Errorf("lost audit seed rows: %d %v", n, err)
			}
			if err := c.store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='ACTIVITY_PRUNE'").Scan(&pruned); err != nil || pruned != 0 {
				t.Errorf("unexpected prune audit: %d %v", pruned, err)
			}
		})
	}
}

func TestGatewayBackupReceiptIsRequestLocalAndAuditBound(t *testing.T) {
	for _, audited := range []bool{true, false} {
		t.Run(fmt.Sprintf("audit=%t", audited), func(t *testing.T) {
			c, ctx, _, dir := seededApplianceCore(t)
			if !audited {
				if _, err := c.store.DB().Exec("CREATE TRIGGER reject_outcome BEFORE INSERT ON activity WHEN NEW.action='REGISTRY_BACKUP' BEGIN SELECT RAISE(ABORT,'fixture error'); END"); err != nil {
					t.Fatal(err)
				}
			}
			path := filepath.Join(dir, "receipt-fixture.db")
			response, guard := c.gatewayBackupWithReceipt(ctx, "receipt-fixture", "fixture-operator", path)
			if !audited {
				if response.OK || guard != nil {
					t.Fatalf("unaudited backup exposed a usable receipt: %+v", response)
				}
				if _, err := os.Stat(path); err != nil {
					t.Fatalf("published backup evidence lost: %v", err)
				}
				return
			}
			if !response.OK || guard == nil || guard.Recheck(ctx) != nil {
				t.Fatalf("successful backup lacks published receipt: %+v", response)
			}
			if err := os.Truncate(path, 1); err != nil {
				t.Fatal(err)
			}
			if err := guard.Recheck(ctx); err == nil {
				t.Fatal("request-local receipt accepted changed published file")
			}
		})
	}
}
