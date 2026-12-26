package core

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func rollbackRotationFixture(t *testing.T, dir, prefix string, count int) []string {
	t.Helper()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	var paths []string
	for i := 0; i < count; i++ {
		p := filepath.Join(dir, fmt.Sprintf("%s%02d.db", prefix, i))
		if err := os.WriteFile(p, []byte("synthetic snapshot"), 0600); err != nil {
			t.Fatal(err)
		}
		stamp := time.Unix(int64(100+i), 0)
		if err := os.Chtimes(p, stamp, stamp); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	return paths
}

func TestMaintenancePreservesInstallerSnapshotsWhenRollbackMetadataUnknown(t *testing.T) {
	for _, name := range []string{"unreadable", "missing-pointer", "invalid-path", "interrupted-promotion", "staged-install"} {
		t.Run(name, func(t *testing.T) {
			c, ctx, db, dir := seededApplianceCore(t)
			old := rollbackRotationFixture(t, dir, "gateway-pre-install-", 5)
			other := rollbackRotationFixture(t, dir, "gateway_backup_", 6)
			dataDir := filepath.Dir(db)
			state := filepath.Join(dataDir, "install-unit-backup")
			if name == "interrupted-promotion" {
				state += ".previous"
			}
			if name == "staged-install" {
				state += ".next.fixture"
			}
			if err := os.Mkdir(state, 0700); err != nil {
				t.Fatal(err)
			}
			pointer := filepath.Join(state, "registry-backup.path")
			if name != "missing-pointer" {
				path := old[0]
				if name == "invalid-path" {
					path = filepath.Join(dataDir, "outside.db")
				}
				if err := os.WriteFile(pointer, []byte(path+"\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if name == "unreadable" {
				if os.Geteuid() == 0 {
					t.Skip("permission fixture requires non-root maintenance identity")
				}
				if err := os.Chmod(state, 0000); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(state, 0700) })
				if _, err := os.ReadFile(pointer); !os.IsPermission(err) {
					t.Fatalf("permission fixture did not deny pointer read: %v", err)
				}
			}
			if err := c.store.SetSetting(ctx, "activity_retention", "100"); err != nil {
				t.Fatal(err)
			}
			if _, err := c.store.DB().ExecContext(ctx, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<150) INSERT INTO activity(action) SELECT 'seed' FROM n`); err != nil {
				t.Fatal(err)
			}
			res := c.GatewayMaintenance(ctx, "rotation-protect", "fixture-operator")
			if res.OK || res.Error == nil || res.Error.Code != "ROLLBACK_METADATA_UNAVAILABLE" {
				t.Errorf("unknown rollback metadata accepted: %+v", res)
			}
			for _, p := range old {
				if _, err := os.Stat(p); err != nil {
					t.Errorf("installer snapshot removed: %s %v", filepath.Base(p), err)
				}
			}
			if _, err := os.Stat(other[0]); !os.IsNotExist(err) {
				t.Errorf("safe normal rotation was not completed: %v", err)
			}
			result, ok := res.Result.(map[string]any)
			if !ok || result["maintenance_complete"] != false || result["rollback_rotation_skipped"] != true {
				t.Errorf("partial progress missing: %+v", res)
			} else {
				if count, ok := result["pruned_activity_count"].(int64); !ok || count <= 0 {
					t.Errorf("ordinary backed-up retention not completed: %+v", result)
				}
				if path, ok := result["backup_created"].(string); !ok {
					t.Errorf("new verified backup missing: %+v", result)
				} else if _, err := os.Stat(path); err != nil {
					t.Errorf("new verified backup absent: %v", err)
				}
			}
			var code string
			var success int
			if err := c.store.DB().QueryRow("SELECT coalesce(error_code,''),success FROM activity WHERE action='MAINTENANCE_RUN' ORDER BY id DESC LIMIT 1").Scan(&code, &success); err != nil || success != 0 || code != "ROLLBACK_METADATA_UNAVAILABLE" {
				t.Errorf("maintenance audit misleading: code=%s success=%d err=%v", code, success, err)
			}
		})
	}
}

func TestRollbackPointerRequiresBoundedUnambiguousRegularMetadata(t *testing.T) {
	for _, tc := range []struct {
		name          string
		valid, active bool
	}{
		{"absent-state", true, false},
		{"fresh-marker", true, false},
		{"valid-pointer", true, true},
		{"conflicting", false, false},
		{"missing-snapshot", false, false},
		{"linked-snapshot", false, false},
		{"linked-pointer", false, false},
		{"fifo-pointer", false, false},
		{"oversized-pointer", false, false},
		{"multi-line-pointer", false, false},
		{"invalid-marker", false, false},
		{"active-and-staged", false, false},
		{"linked-state", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "backups")
			snapshot := rollbackRotationFixture(t, dir, installerBackupPrefix, 1)[0]
			state := filepath.Join(root, "install-unit-backup")
			if tc.name != "absent-state" {
				if err := os.Mkdir(state, 0700); err != nil {
					t.Fatal(err)
				}
			}
			pointer := filepath.Join(state, "registry-backup.path")
			marker := filepath.Join(state, "registry.absent")
			write := func(path, value string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(value), 0600); err != nil {
					t.Fatal(err)
				}
			}
			switch tc.name {
			case "absent-state":
			case "fresh-marker":
				write(marker, "")
			case "invalid-marker":
				write(marker, "not absent")
			case "conflicting":
				write(marker, "")
				write(pointer, snapshot+"\n")
			case "missing-snapshot":
				write(pointer, filepath.Join(dir, installerBackupPrefix+"missing.db")+"\n")
			case "linked-snapshot":
				if err := os.Remove(snapshot); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("/dev/null", snapshot); err != nil {
					t.Fatal(err)
				}
				write(pointer, snapshot+"\n")
			case "linked-pointer":
				external := filepath.Join(root, "pointer")
				write(external, snapshot+"\n")
				if err := os.Symlink(external, pointer); err != nil {
					t.Fatal(err)
				}
			case "fifo-pointer":
				if err := syscall.Mkfifo(pointer, 0600); err != nil {
					t.Fatal(err)
				}
			case "oversized-pointer":
				write(pointer, strings.Repeat("x", rollbackPointerLimit+1))
			case "multi-line-pointer":
				write(pointer, snapshot+"\n"+snapshot+"\n")
			case "active-and-staged":
				write(pointer, snapshot+"\n")
				if err := os.Mkdir(state+".next.fixture", 0700); err != nil {
					t.Fatal(err)
				}
			case "linked-state":
				if err := os.Remove(state); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(dir, state); err != nil {
					t.Fatal(err)
				}
			case "valid-pointer":
				write(pointer, snapshot+"\n")
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			got, err := currentRollbackBackup(ctx, dir, root)
			want := ""
			if tc.active {
				want = snapshot
			}
			if (err == nil) != tc.valid || got != want {
				t.Errorf("rollback pointer=%q err=%v want=%q valid=%v", got, err, want, tc.valid)
			}
			if ctx.Err() != nil {
				t.Errorf("metadata observation ignored its deadline: %v", ctx.Err())
			}
		})
	}
}

func TestMaintenanceRotatesOnlyUnprotectedRegularInstallerBackups(t *testing.T) {
	c, ctx, db, dir := seededApplianceCore(t)
	old := rollbackRotationFixture(t, dir, installerBackupPrefix, 5)
	state := filepath.Join(filepath.Dir(db), "install-unit-backup")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "registry-backup.path"), []byte(old[0]+"\n"), 0640); err != nil {
		t.Fatal(err)
	}
	manual := filepath.Join(dir, "manual.db")
	if err := os.WriteFile(manual, []byte("preserved manual"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, installerBackupPrefix+"link.db")
	if err := os.Symlink(manual, link); err != nil {
		t.Fatal(err)
	}
	res := c.GatewayMaintenance(ctx, "valid-rollback", "fixture-operator")
	if !res.OK {
		t.Fatalf("known rollback maintenance failed: %+v", res)
	}
	result := res.Result.(map[string]any)
	if result["pruned_backups_count"] != 1 || result["rollback_rotation_skipped"] != false {
		t.Errorf("unexpected rotation: %+v", result)
	}
	for _, p := range []string{old[0], old[2], old[3], old[4], manual, link} {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("protected or retained file lost: %s %v", p, err)
		}
	}
	if _, err := os.Stat(old[1]); !os.IsNotExist(err) {
		t.Errorf("obsolete snapshot not pruned: %v", err)
	}
}

func TestManagedRotationRejectsChangedOrCancelledCandidates(t *testing.T) {
	dir := t.TempDir()
	files := rollbackRotationFixture(t, dir, "gateway_backup_", 4)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if count, err := pruneManagedBackups(ctx, files, 1, ""); err == nil || count != 0 {
		t.Errorf("cancelled rotation: %d %v", count, err)
	}
	if err := os.Remove(files[0]); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(files[1], files[0]); err != nil {
		t.Fatal(err)
	}
	if count, err := pruneManagedBackups(context.Background(), files, 1, ""); err == nil || count != 0 {
		t.Errorf("linked candidate accepted: %d %v", count, err)
	}
	for _, p := range files {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("candidate removed before verification: %v", err)
		}
	}
}
