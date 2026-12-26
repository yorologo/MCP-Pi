package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mcp-gateway-adapter/internal/admin"
	"mcp-gateway-adapter/internal/registry"
	"mcp-gateway-adapter/internal/sqliteutil"
)

func createSeededCLIDatabase(t *testing.T) string {
	t.Helper()
	tempDir := t.TempDir()
	dbPath := filepath.Join(tempDir, "gateway.db")

	ctx := context.Background()
	if err := registry.MigratePath(ctx, dbPath); err != nil {
		t.Fatalf("failed to initialize registry: %v", err)
	}
	store, err := registry.OpenStore(ctx, dbPath)
	if err != nil {
		t.Fatalf("failed to open registry store: %v", err)
	}

	_, _ = store.DB().ExecContext(ctx, `
		INSERT INTO targets(id, display_name, platform, host, port, user, privilege_policy, enabled)
		VALUES ('test-target', 'Test Target', 'linux', '127.0.0.1', 22, 'testuser', 'never', 1)
	`)
	_, _ = store.DB().ExecContext(ctx, `
		INSERT INTO projects(id, target_id, display_name, root, read_enabled, write_enabled, enabled)
		VALUES ('test-proj', 'test-target', 'Test Project', '/srv/test', 1, 0, 1)
	`)
	_, _ = store.DB().ExecContext(ctx, `
		INSERT INTO ai_clients(id, display_name, enabled)
		VALUES ('test-client', 'Test Client', 1)
	`)

	return dbPath
}

func TestCLIStatus(t *testing.T) {
	dbPath := createSeededCLIDatabase(t)
	rc := cmdStatus([]string{"-db", dbPath})
	if rc != 0 {
		t.Fatalf("cmdStatus returned %d, expected 0", rc)
	}
}

func TestCLIDoctor(t *testing.T) {
	dbPath := createSeededCLIDatabase(t)
	rc := cmdDoctor([]string{"-db", dbPath, "-verbose"})
	if rc != 0 {
		t.Fatalf("cmdDoctor returned %d, expected 0", rc)
	}
}

func TestCLIMaintenance(t *testing.T) {
	dbPath := createSeededCLIDatabase(t)
	rc := cmdMaintenance([]string{"-db", dbPath})
	if rc != 0 {
		t.Fatalf("cmdMaintenance returned %d, expected 0", rc)
	}
}

func TestCLIBackupAndRestore(t *testing.T) {
	dbPath := createSeededCLIDatabase(t)
	backupDst := filepath.Join(t.TempDir(), "manual_backup.db")

	rc := cmdBackup([]string{"-timeout", "3m", "-db", dbPath, backupDst})
	if rc != 0 {
		t.Fatalf("cmdBackup returned %d, expected 0", rc)
	}

	targetRestoreDB := filepath.Join(t.TempDir(), "restored.db")
	rc = cmdRestore([]string{"-db", targetRestoreDB, backupDst})
	if rc != 0 {
		t.Fatalf("cmdRestore returned %d, expected 0", rc)
	}

	// Verify restored db can be queried
	ctx := context.Background()
	store, err := registry.OpenStore(ctx, targetRestoreDB)
	if err != nil {
		t.Fatalf("failed to open restored store: %v", err)
	}
	target, err := store.GetTarget(ctx, "test-target", true)
	if err != nil || target.ID == "" {
		t.Fatalf("restored db missing test-target: %v", err)
	}
}

func TestCLIBenchmark(t *testing.T) {
	dbPath := createSeededCLIDatabase(t)
	rc := cmdBenchmark([]string{"-db", dbPath, "-n", "20"})
	if rc != 0 {
		t.Fatalf("cmdBenchmark returned %d, expected 0", rc)
	}
}

func TestCLIBenchmarkRejectsNonPositiveIterations(t *testing.T) {
	dbPath := createSeededCLIDatabase(t)
	for _, value := range []string{"0", "-1"} {
		if rc := cmdBenchmark([]string{"-db", dbPath, "-n", value}); rc != 2 {
			t.Fatalf("benchmark -n %s returned %d want 2", value, rc)
		}
	}
}

func TestResolveAdminPortFailsClosedOnInvalidConfiguration(t *testing.T) {
	t.Setenv("MCP_ADMIN_PORT", "")
	if got, err := resolveAdminPort(0); err != nil || got != 80 {
		t.Fatalf("default admin port=(%d,%v) want (80,nil)", got, err)
	}
	if got, err := resolveAdminPort(8080); err != nil || got != 8080 {
		t.Fatalf("flag admin port=(%d,%v) want (8080,nil)", got, err)
	}

	for _, value := range []string{"abc", "0", "70000"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("MCP_ADMIN_PORT", value)
			if _, err := resolveAdminPort(0); err == nil {
				t.Fatalf("MCP_ADMIN_PORT=%q unexpectedly accepted", value)
			}
		})
	}
	if _, err := resolveAdminPort(-1); err == nil {
		t.Fatal("negative -port unexpectedly accepted")
	}
	if _, err := resolveAdminPort(70000); err == nil {
		t.Fatal("out-of-range -port unexpectedly accepted")
	}
}

func TestCLISetupExistingAdminIsIdempotent(t *testing.T) {
	dbPath := createSeededCLIDatabase(t)
	ctx := context.Background()
	store, err := registry.OpenStore(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetAdminPassword(ctx, "testadmin", "existing-hash"); err != nil {
		t.Fatal(err)
	}
	_ = store.Close()

	home := t.TempDir()
	t.Setenv("MCP_GATEWAY_HOME", home)
	tokenPath := admin.BootstrapTokenPath("")
	if err := os.MkdirAll(filepath.Dir(tokenPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokenPath, []byte("stale-bootstrap-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	rc := cmdSetup([]string{"-db", dbPath, "--admin-user", "testadmin"})
	if rc != 0 {
		t.Fatalf("cmdSetup returned %d, expected 0", rc)
	}
	if _, err := os.Stat(tokenPath); !os.IsNotExist(err) {
		t.Fatalf("CLI setup did not invalidate bootstrap token: %v", err)
	}
}

func TestCLISetupPasswordStdinResetsExistingAdmin(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		name := "intact"
		if corrupt {
			name = "truncated_verifier"
		}
		t.Run(name, func(t *testing.T) {
			dbPath := createSeededCLIDatabase(t)
			ctx := context.Background()
			store, err := registry.OpenStore(ctx, dbPath)
			if err != nil {
				t.Fatal(err)
			}
			oldHash, err := admin.GeneratePasswordHash("old-password")
			if err != nil {
				t.Fatal(err)
			}
			if corrupt {
				// Preserve the account while modelling a truncated stored verifier.
				oldHash = oldHash[:len(oldHash)-126]
			}
			if err := store.SetAdminPassword(ctx, "admin", oldHash); err != nil {
				t.Fatal(err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}

			home := t.TempDir()
			t.Setenv("MCP_GATEWAY_HOME", home)
			stdin, err := os.CreateTemp(t.TempDir(), "password-stdin")
			if err != nil {
				t.Fatal(err)
			}
			defer stdin.Close()
			if _, err := stdin.WriteString("new-password\n"); err != nil {
				t.Fatal(err)
			}
			if _, err := stdin.Seek(0, 0); err != nil {
				t.Fatal(err)
			}
			originalStdin := os.Stdin
			os.Stdin = stdin
			defer func() { os.Stdin = originalStdin }()

			if rc := cmdSetup([]string{"-db", dbPath, "--admin-user", "admin", "--password-stdin"}); rc != 0 {
				t.Fatalf("setup --password-stdin returned %d want 0", rc)
			}
			store, err = registry.OpenStore(ctx, dbPath)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			user, err := store.GetAdminUser(ctx, "admin")
			if err != nil || user == nil {
				t.Fatalf("get admin after reset: user=%+v err=%v", user, err)
			}
			if !admin.CheckPasswordHash(user.PasswordHash, "new-password") {
				t.Fatal("setup --password-stdin did not replace the existing Admin password")
			}
		})
	}
}

func TestCLIStatusDoesNotMigrateOutdatedRegistry(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "v4.db")
	db, err := sqliteutil.OpenRaw(ctx, dbPath, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "PRAGMA user_version = 4"); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	if rc := cmdStatus([]string{"-db", dbPath}); rc == 0 {
		t.Fatal("status must reject an outdated Registry instead of migrating it")
	}
	info, err := sqliteutil.Inspect(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.SchemaVersion != 4 {
		t.Fatalf("status changed schema to %d want 4", info.SchemaVersion)
	}
}

func TestCLIRestorePreservesSupportedLegacySourceSchema(t *testing.T) {
	ctx := context.Background()
	for _, version := range registry.UpgradeFromSchemaVersions() {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			source := filepath.Join(t.TempDir(), fmt.Sprintf("backup-v%d.db", version))
			db, err := sqliteutil.OpenRaw(ctx, source, true)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.ExecContext(ctx, fmt.Sprintf(
				"PRAGMA user_version = %d; CREATE TABLE marker(v TEXT); INSERT INTO marker(v) VALUES ('preserve');",
				version,
			)); err != nil {
				t.Fatal(err)
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}

			target := filepath.Join(t.TempDir(), "restored.db")
			if rc := cmdRestore([]string{"-db", target, source}); rc != 0 {
				t.Fatalf("restore returned %d want 0", rc)
			}
			info, err := sqliteutil.Inspect(ctx, target)
			if err != nil {
				t.Fatal(err)
			}
			if info.SchemaVersion != version {
				t.Fatalf("restore migrated schema to %d want %d", info.SchemaVersion, version)
			}
		})
	}
}

func TestCLIRestoreRejectsUnsupportedSchemaBeforeMutation(t *testing.T) {
	ctx := context.Background()
	source := filepath.Join(t.TempDir(), "backup-unsupported.db")
	db, err := sqliteutil.OpenRaw(ctx, source, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "PRAGMA user_version = 99; CREATE TABLE marker(v TEXT);"); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	target := filepath.Join(t.TempDir(), "restored.db")
	if rc := cmdRestore([]string{"-db", target, source}); rc == 0 {
		t.Fatal("restore unexpectedly accepted unsupported schema")
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("unsupported restore mutated destination: %v", err)
	}
}

func TestCLISetupRejectsRemovedSkipPasswordPath(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "gateway.db")
	if rc := cmdSetup([]string{"-db", dbPath, "--skip-password"}); rc != 2 {
		t.Fatalf("setup --skip-password returned %d want usage error 2", rc)
	}
}

func TestCLIMigrateIsExplicitSchemaBoundary(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "fresh.db")
	if rc := cmdMigrate([]string{"-db", dbPath}); rc != 0 {
		t.Fatalf("migrate returned %d want 0", rc)
	}
	info, err := sqliteutil.Inspect(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.SchemaVersion != registry.SchemaVersion {
		t.Fatalf("migrate created schema %d want %d", info.SchemaVersion, registry.SchemaVersion)
	}
	if info.Integrity != "ok" {
		t.Fatalf("migrate created Registry with integrity=%s", info.Integrity)
	}
}

func TestCLISetupRequiresCurrentRegistry(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "missing.db")
	if rc := cmdSetup([]string{"-db", dbPath, "--admin-user", "admin"}); rc == 0 {
		t.Fatal("setup unexpectedly created or migrated a missing Registry")
	}
	if _, err := filepath.Abs(dbPath); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
		t.Fatalf("setup mutated missing Registry path; stat err=%v", err)
	}
}

func TestCLIMaintenanceRejectsInvalidBudgetBeforeDatabaseAccess(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.db")
	for _, args := range [][]string{{"-timeout", "0s"}, {"-timeout", "-1s"}, {"-timeout", "181s"}, {"-timeout", "invalid"}, {"unexpected"}} {
		args = append([]string{"-db", missing}, args...)
		if rc := cmdMaintenance(args); rc != 2 {
			t.Fatalf("args=%v rc=%d", args, rc)
		}
		if _, err := os.Stat(missing); !os.IsNotExist(err) {
			t.Fatalf("unexpected database access: %v", err)
		}
	}
}

func TestCLIBackupRejectsInvalidBudgetBeforeDatabaseAccess(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.db")
	destination := filepath.Join(dir, "backup.db")
	for _, args := range [][]string{
		{"-timeout", "0s"}, {"-timeout", "-1s"}, {"-timeout", "181s"},
		{"-timeout", "invalid"}, {destination, "unexpected"},
	} {
		args = append([]string{"-db", missing}, args...)
		if rc := cmdBackup(args); rc != 2 {
			t.Fatalf("args=%v rc=%d", args, rc)
		}
		for _, path := range []string{missing, destination} {
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("unexpected file access: %s: %v", path, err)
			}
		}
	}
}

func TestCLISetupCheckReportsActualEnabledAdminWithoutMutation(t *testing.T) {
	dbPath := createSeededCLIDatabase(t)
	ctx := context.Background()
	store, err := registry.OpenStore(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	args := []string{"-check", "-db", dbPath}
	if rc := cmdSetup(args); rc != 3 {
		t.Fatalf("empty admin rc=%d", rc)
	}
	if err := store.SetAdminPassword(ctx, "custom-admin", "original-hash"); err != nil {
		t.Fatal(err)
	}
	if rc := cmdSetup(args); rc != 0 {
		t.Fatalf("enabled custom admin rc=%d", rc)
	}
	if _, err := store.DB().ExecContext(ctx, "UPDATE admin_users SET enabled=0"); err != nil {
		t.Fatal(err)
	}
	if rc := cmdSetup(args); rc != 3 {
		t.Fatalf("disabled admin rc=%d", rc)
	}
	user, err := store.GetAdminUser(ctx, "custom-admin")
	if err != nil || user == nil || user.Enabled {
		t.Fatalf("check changed admin state: %v", err)
	}
	missing := filepath.Join(t.TempDir(), "missing.db")
	if rc := cmdSetup([]string{"-check", "-db", missing}); rc != 1 {
		t.Fatalf("missing registry rc=%d", rc)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("unexpected registry creation: %v", err)
	}
}

func TestMaintenanceResourceReport(t *testing.T) {
	for _, tc := range []struct {
		name string
		free any
		want string
	}{
		{"unknown", nil, "[WARN] Rootfs Free Space  : Unknown"},
		{"zero", 0.0, "[INFO] Rootfs Free Space  : 0 GiB"},
		{"normal", 1.25, "[INFO] Rootfs Free Space  : 1.25 GiB"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			printMaintenanceResources(&out, map[string]any{"disk_free_gb": tc.free, "memory_available_mb": nil})
			if !strings.Contains(out.String(), tc.want+"\n") || !strings.Contains(out.String(), "[WARN] Available Memory   : Unknown") {
				t.Fatalf("output=%q", out.String())
			}
		})
	}
}

func TestCLIExplicitResetRepairsMalformedAdminFlag(t *testing.T) {
	dbPath := createSeededCLIDatabase(t)
	ctx := context.Background()
	store, err := registry.OpenStore(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	oldHash, err := admin.GeneratePasswordHash("old-password")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetAdminPassword(ctx, "admin", oldHash); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().Exec("UPDATE admin_users SET enabled=CAST('1' AS BLOB) WHERE username='admin'"); err != nil {
		t.Fatal(err)
	}
	store.Close()
	t.Setenv("MCP_GATEWAY_HOME", t.TempDir())
	if rc := cmdSetup([]string{"-db", dbPath, "--check"}); rc != 1 {
		t.Errorf("malformed enrollment check=%d", rc)
	}
	if rc := cmdSetup([]string{"-db", dbPath, "--admin-user", "admin"}); rc != 1 {
		t.Errorf("implicit recovery rc=%d", rc)
	}
	stdin, err := os.CreateTemp(t.TempDir(), "password-stdin")
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	if _, err := stdin.WriteString("new-password\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := stdin.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	original := os.Stdin
	os.Stdin = stdin
	defer func() { os.Stdin = original }()
	if rc := cmdSetup([]string{"-db", dbPath, "--admin-user", "admin", "--password-stdin"}); rc != 0 {
		t.Fatalf("explicit recovery rc=%d", rc)
	}
	store, err = registry.OpenStore(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	user, err := store.GetAdminUser(ctx, "admin")
	if err != nil || user == nil || !user.Enabled || !admin.CheckPasswordHash(user.PasswordHash, "new-password") {
		t.Errorf("explicit recovery failed: %v", err)
	}
	var class string
	if err := store.DB().QueryRow("SELECT typeof(enabled) FROM admin_users WHERE username='admin'").Scan(&class); err != nil || class != "integer" {
		t.Errorf("recovery did not write canonical flag: %s %v", class, err)
	}
}
