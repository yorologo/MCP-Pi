package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"mcp-gateway-adapter/internal/sqliteutil"
)

func TestCLIRejectsBackupSidecarBeforeMutation(t *testing.T) {
	ctx := context.Background()
	source := createSeededCLIDatabase(t)
	dir := t.TempDir()
	backup := filepath.Join(dir, "backup.db")
	if rc := cmdBackup([]string{"-db", source, backup}); rc != 0 {
		t.Fatal(rc)
	}
	db, err := sqliteutil.OpenRaw(ctx, backup, false)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; PRAGMA wal_checkpoint(TRUNCATE); UPDATE settings SET value='true' WHERE key='shell_enabled'"); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "not-created.db")
	checks := 0
	if rc := cmdRestoreWithQuiescence([]string{"-db", dest, backup}, func(context.Context) error { checks++; return nil }); rc == 0 || checks != 0 {
		t.Fatalf("accepted sidecar rc=%d quiescence=%d", rc, checks)
	}
	if _, err = os.Lstat(dest); !os.IsNotExist(err) {
		t.Fatalf("destination touched: %v", err)
	}
}
