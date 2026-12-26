package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"mcp-gateway-adapter/internal/registry"
	"mcp-gateway-adapter/internal/sqliteutil"
)

func TestInstallerSnapshotMatchesStoppedRegistry(t *testing.T) {
	block := installerExcerpt(t, `echo "[4/9] Preparing verified rollback set (no migration while services are active)..."`, "\nrm -rf \"$PREVIOUS_DIR\"")
	ctx := context.Background()
	for _, tc := range []string{"late-commit", "final-backup-fails", "registry-disappears", "fresh", "registry-appears", "runtime-restarted"} {
		t.Run(tc, func(t *testing.T) {
			dir := t.TempDir()
			for _, sub := range []string{"data/backups", "rollback", "stage/bin"} {
				if err := os.MkdirAll(filepath.Join(dir, sub), 0700); err != nil {
					t.Fatal(err)
				}
			}
			dbPath := filepath.Join(dir, "data/gateway.db")
			if tc != "fresh" && tc != "registry-appears" {
				if err := registry.MigratePath(ctx, dbPath); err != nil {
					t.Fatal(err)
				}
				db, err := sqliteutil.OpenRaw(ctx, dbPath, false)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := db.Exec("CREATE TABLE rollback_fixture(v TEXT); INSERT INTO rollback_fixture VALUES ('early')"); err != nil {
					t.Fatal(err)
				}
				if err := db.Close(); err != nil {
					t.Fatal(err)
				}
			}
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("sh", "-eu", "-c", `
DATA_DIR="$FIXTURE_DIR/data"
DB_PATH="$DATA_DIR/gateway.db"
ROLLBACK_STAGE="$FIXTURE_DIR/rollback"
STAGE="$FIXTURE_DIR/stage"
SOURCE_DIR="$FIXTURE_DIR"
fail() { echo "$*" >&2; exit 1; }
save_system_files() { :; }
publish_rollback_registry_metadata() { :; }
json_number_array_file() { printf '4 5 6 7'; }
as_service() {
    shift
    if [ "$1" = backup ]; then
        if [ -f "$FIXTURE_DIR/stopped" ] && [ "$FIXTURE_CASE" = final-backup-fails ]; then return 1; fi
        MCP_TEST_ROLLBACK_CLI=1 "$TEST_BINARY" -test.run '^TestInstallerRollbackCLIHelper$' -- "$@"
    else
        return 2
    fi
}
stop_runtime() {
    touch "$FIXTURE_DIR/stopped"
    case "$FIXTURE_CASE" in
    late-commit|final-backup-fails|runtime-restarted)
        MCP_TEST_ROLLBACK_CLI=1 "$TEST_BINARY" -test.run '^TestInstallerRollbackCLIHelper$' -- fixture-write "$DB_PATH" ;;
    registry-disappears) mv "$DB_PATH" "$DB_PATH.moved" ;;
    registry-appears) touch "$DB_PATH" ;;
    esac
}
require_runtime_quiescent() {
    if [ "$FIXTURE_CASE" = runtime-restarted ] && [ -f "$FIXTURE_DIR/proof" ]; then return 1; fi
    touch "$FIXTURE_DIR/proof"
}
`+block+"\necho ACTIVATION_BOUNDARY")
			cmd.Env = append(os.Environ(), "FIXTURE_DIR="+dir, "FIXTURE_CASE="+tc, "TEST_BINARY="+exe)
			out, runErr := cmd.CombinedOutput()
			rollback := filepath.Join(dir, "rollback")
			activated := strings.Contains(string(out), "ACTIVATION_BOUNDARY")
			shouldProceed := tc == "late-commit" || tc == "fresh"
			if (runErr == nil) != shouldProceed || activated != shouldProceed {
				t.Errorf("activation=%v err=%v want=%v output=%s", activated, runErr, shouldProceed, out)
			}
			if tc == "fresh" {
				if _, err := os.Stat(filepath.Join(rollback, "registry.absent")); err != nil {
					t.Fatal(err)
				}
				return
			}
			if tc == "registry-appears" {
				return
			}
			// A successful snapshot must include the commit made during stop;
			// a failed final copy must retain the original preflight artifact.
			pointer, err := os.ReadFile(filepath.Join(rollback, "registry-backup.path"))
			if err != nil {
				t.Fatal(err)
			}
			snapshot := strings.TrimSpace(string(pointer))
			db, err := sqliteutil.OpenRaw(ctx, snapshot, false)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			var n int
			if err := db.QueryRow("SELECT COUNT(*) FROM rollback_fixture WHERE v='late'").Scan(&n); err != nil {
				t.Fatal(err)
			}
			if tc == "late-commit" && n != 1 {
				t.Fatalf("rollback snapshot lost the committed write during stop: count=%d", n)
			}
			if tc != "late-commit" && n != 0 {
				t.Fatalf("failed activation replaced preflight evidence")
			}
			preflight, err := filepath.Glob(filepath.Join(dir, "data/backups/*-preflight.db"))
			if err != nil || len(preflight) != 1 {
				t.Fatalf("preflight recovery snapshot missing: %v %v", preflight, err)
			}
			final, err := filepath.Glob(filepath.Join(dir, "data/backups/*-stopped.db"))
			if err != nil {
				t.Fatal(err)
			}
			if tc == "late-commit" {
				if len(final) != 1 || snapshot != final[0] {
					t.Fatalf("wrong rollback pointer: %q final=%v", snapshot, final)
				}
				initial, err := sqliteutil.OpenRaw(ctx, preflight[0], false)
				if err != nil {
					t.Fatal(err)
				}
				defer initial.Close()
				if err := initial.QueryRow("SELECT COUNT(*) FROM rollback_fixture WHERE v='late'").Scan(&n); err != nil || n != 0 {
					t.Fatalf("preflight snapshot unexpectedly changed: count=%d err=%v", n, err)
				}
			} else if snapshot != preflight[0] {
				t.Fatalf("failure must preserve preflight pointer: %q", snapshot)
			}
			if tc == "final-backup-fails" || tc == "runtime-restarted" {
				current, err := sqliteutil.OpenRaw(ctx, dbPath, false)
				if err != nil {
					t.Fatal(err)
				}
				defer current.Close()
				if err := current.QueryRow("SELECT COUNT(*) FROM rollback_fixture WHERE v='late'").Scan(&n); err != nil || n != 1 {
					t.Fatalf("current Registry lost late commit: count=%d err=%v", n, err)
				}
			}
		})
	}
}
