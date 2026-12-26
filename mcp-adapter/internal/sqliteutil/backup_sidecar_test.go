package sqliteutil

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A live WAL can change the schema and rows without changing the hashed main file.
func TestRestoreRejectsUncheckpointedBackup(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	source := filepath.Join(dir, "backup.db")
	db, err := OpenRaw(ctx, source, true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; PRAGMA user_version=5; CREATE TABLE sample(v TEXT); INSERT INTO sample VALUES('original'); PRAGMA wal_checkpoint(TRUNCATE);"); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("PRAGMA user_version=6; UPDATE sample SET v='unhashed WAL';"); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(before) != sha256.Sum256(after) {
		t.Fatal("fixture checkpointed unexpectedly")
	}
	observed, err := Inspect(ctx, source)
	if err != nil || observed.SchemaVersion != 6 || observed.SHA256 != fmt.Sprintf("%x", sha256.Sum256(before)) {
		t.Fatalf("live fixture: %+v %v", observed, err)
	}
	dest, err := OpenRaw(ctx, filepath.Join(dir, "target.db"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer dest.Close()
	if _, err = dest.Exec("CREATE TABLE sample(v TEXT); INSERT INTO sample VALUES('preserve')"); err != nil {
		t.Fatal(err)
	}
	restoreErr := Restore(ctx, dest, source)
	var value string
	if err = dest.QueryRow("SELECT v FROM sample").Scan(&value); err != nil {
		t.Fatal(err)
	}
	if restoreErr == nil || value != "preserve" {
		t.Fatalf("restore accepted unhashed WAL: err=%v destination=%q main SHA=%s live schema=%d", restoreErr, value, observed.SHA256, observed.SchemaVersion)
	}
}

func TestInspectBackupStandaloneBoundaries(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	live, err := OpenRaw(ctx, filepath.Join(dir, "live.db"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	if _, err = live.Exec("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; PRAGMA user_version=6; CREATE TABLE sample(v TEXT); INSERT INTO sample VALUES('committed WAL')"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "backup.db")
	proof, err := Backup(ctx, live, path)
	if err != nil {
		t.Fatal(err)
	}
	check, err := InspectBackup(ctx, path)
	if err != nil || proof != check {
		t.Fatalf("standalone backup %+v %+v %v", proof, check, err)
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		for _, kind := range []string{"empty", "dangling_link"} {
			t.Run(suffix+"/"+kind, func(t *testing.T) {
				side := path + suffix
				if kind == "empty" {
					err = os.WriteFile(side, nil, 0600)
				} else {
					err = os.Symlink(filepath.Join(dir, "missing"), side)
				}
				if err != nil {
					t.Fatal(err)
				}
				defer os.Remove(side)
				if _, err := InspectBackup(ctx, path); err == nil {
					t.Fatal("sidecar accepted")
				}
				if _, err := os.Lstat(side); err != nil {
					t.Fatal("sidecar mutated", err)
				}
			})
		}
	}
	for _, kind := range []string{"symlink", "hardlink"} {
		t.Run(kind, func(t *testing.T) {
			alias := filepath.Join(dir, kind+".db")
			if kind == "symlink" {
				err = os.Symlink(path, alias)
			} else {
				err = os.Link(path, alias)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer os.Remove(alias)
			if _, err := InspectBackup(ctx, alias); err == nil {
				t.Fatal("linked backup accepted")
			}
		})
	}
	aliasDir := filepath.Join(dir, "dir_alias")
	if err = os.Symlink(dir, aliasDir); err != nil {
		t.Fatal(err)
	}
	if check, err = InspectBackup(ctx, filepath.Join(aliasDir, "backup.db")); err != nil || check != proof {
		t.Fatalf("directory alias: %+v %v", check, err)
	}
	dest, err := OpenRaw(ctx, filepath.Join(dir, "restored.db"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer dest.Close()
	if err = Restore(ctx, dest, path); err != nil {
		t.Fatal(err)
	}
	var value string
	if err = dest.QueryRow("SELECT v FROM sample").Scan(&value); err != nil || value != "committed WAL" {
		t.Fatalf("backup dropped committed WAL: %q %v", value, err)
	}
	if check, err = InspectBackup(ctx, path); err != nil || check != proof {
		t.Fatalf("restore modified backup evidence: %+v %v", check, err)
	}
}

func TestVerifyBackupReceiptDetectsChangedEvidence(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []string{"changed-bytes", "wrong-size", "wrong-hash", "sidecar", "replaced", "hardlink", "broad-mode"} {
		t.Run(mode, func(t *testing.T) {
			live := filepath.Join(t.TempDir(), "live.db")
			db, err := OpenRaw(ctx, live, true)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if _, err = db.Exec("CREATE TABLE fixture(value TEXT); INSERT INTO fixture VALUES('verified')"); err != nil {
				t.Fatal(err)
			}
			backup := filepath.Join(t.TempDir(), "backup.db")
			info, err := Backup(ctx, db, backup)
			if err != nil {
				t.Fatal(err)
			}
			guard, err := VerifyBackupReceipt(ctx, backup, info.SHA256, info.SizeBytes)
			if err != nil {
				t.Fatal(err)
			}
			if err = guard.Recheck(ctx); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "changed-bytes":
				data, e := os.ReadFile(backup)
				if e != nil {
					t.Fatal(e)
				}
				data[len(data)-1] ^= 1
				if e = os.WriteFile(backup, data, 0600); e != nil {
					t.Fatal(e)
				}
			case "wrong-size":
				if _, e := VerifyBackupReceipt(ctx, backup, info.SHA256, info.SizeBytes+1); e == nil {
					t.Fatal("wrong length accepted")
				}
				return
			case "wrong-hash":
				if _, e := VerifyBackupReceipt(ctx, backup, strings.Repeat("0", 64), info.SizeBytes); e == nil {
					t.Fatal("wrong digest accepted")
				}
				return
			case "sidecar":
				if e := os.WriteFile(backup+"-wal", []byte("fixture"), 0600); e != nil {
					t.Fatal(e)
				}
			case "replaced":
				data, e := os.ReadFile(backup)
				if e != nil {
					t.Fatal(e)
				}
				if e = os.Rename(backup, backup+".original"); e != nil {
					t.Fatal(e)
				}
				if e = os.WriteFile(backup, data, 0600); e != nil {
					t.Fatal(e)
				}
			case "hardlink":
				if e := os.Link(backup, backup+".link"); e != nil {
					t.Fatal(e)
				}
			case "broad-mode":
				if e := os.Chmod(backup, 0644); e != nil {
					t.Fatal(e)
				}
			}
			if err = guard.Recheck(ctx); err == nil {
				t.Fatal("changed receipt accepted")
			}
			if mode != "replaced" {
				if _, err = VerifyBackupReceipt(ctx, backup, info.SHA256, info.SizeBytes); err == nil {
					t.Fatal("changed receipt freshly accepted")
				}
			}
		})
	}
}
