package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"mcp-gateway-adapter/internal/registry"
)

func TestCLIRegistryMutationRefusesWithoutQuiescence(t *testing.T) {
	blocked := func(context.Context) error { return errors.New("fixture: systemd evidence unavailable") }
	dir := t.TempDir()
	target := filepath.Join(dir, "new.db")
	if rc := cmdMigrateWithQuiescence([]string{"-db", target}, blocked); rc == 0 {
		t.Fatal("migration accepted without proof")
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("migration created Registry: %v", err)
	}
	source := createSeededCLIDatabase(t)
	backup := filepath.Join(dir, "source.db")
	if rc := cmdBackup([]string{"-db", source, backup}); rc != 0 {
		t.Fatalf("backup rc=%d", rc)
	}
	if rc := cmdRestoreWithQuiescence([]string{"-db", target, backup}, blocked); rc == 0 {
		t.Fatal("restore accepted without proof")
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("restore created Registry: %v", err)
	}
}

func TestCLIRestoreRechecksAfterBackupBeforeMutation(t *testing.T) {
	source := createSeededCLIDatabase(t)
	backup := filepath.Join(t.TempDir(), "source.db")
	if rc := cmdBackup([]string{"-db", source, backup}); rc != 0 {
		t.Fatalf("backup rc=%d", rc)
	}
	target := filepath.Join(t.TempDir(), "target.db")
	ctx := context.Background()
	if err := registry.MigratePath(ctx, target); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	check := func(context.Context) error {
		calls++
		if calls == 2 {
			return errors.New("fixture: service restarted during backup")
		}
		return nil
	}
	if rc := cmdRestoreWithQuiescence([]string{"-db", target, backup}, check); rc == 0 || calls != 2 {
		t.Fatalf("restore rc=%d checks=%d", rc, calls)
	}
	after, err := os.ReadFile(target)
	if err != nil || string(before) != string(after) {
		t.Fatalf("restore modified destination: %v", err)
	}
	files, err := filepath.Glob(filepath.Join(filepath.Dir(target), "backups", "pre_restore_*.db"))
	if err != nil || len(files) != 1 {
		t.Fatalf("recoverable snapshot missing: %v %v", files, err)
	}
}
