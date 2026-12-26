package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"mcp-gateway-adapter/internal/registry"
	"mcp-gateway-adapter/internal/sqliteutil"
)

// Exercise the actual CLI status and restore implementations in a child
// process while the surrounding installer runs only on a synthetic runtime.
func TestInstallerRollbackCLIHelper(t *testing.T) {
	if os.Getenv("MCP_TEST_ROLLBACK_CLI") != "1" {
		return
	}
	for i, arg := range os.Args {
		if arg == "--" && i+1 < len(os.Args) {
			switch os.Args[i+1] {
			case "status":
				os.Exit(cmdStatus(os.Args[i+2:]))
			case "backup":
				os.Exit(cmdBackup(os.Args[i+2:]))
			case "fixture-write":
				db, err := sqliteutil.OpenRaw(context.Background(), os.Args[i+2], false)
				if err != nil {
					os.Exit(1)
				}
				_, err = db.Exec("INSERT INTO rollback_fixture(v) VALUES ('late')")
				closeErr := db.Close()
				if err != nil || closeErr != nil {
					os.Exit(1)
				}
				os.Exit(0)
			case "restore":
				os.Exit(cmdRestoreWithQuiescence(os.Args[i+2:], func(context.Context) error { return nil }))
			}
		}
	}
	os.Exit(2)
}

func TestInstallerRollbackChecksSnapshotBeforeStopping(t *testing.T) {
	function := installerExcerpt(t, "standalone_rollback_snapshot() (", "\nif [ \"$MODE\" = check ]")
	ctx := context.Background()
	for _, tc := range []string{"valid", "corrupt", "other-supported-schema", "unsupported-schema", "missing-registry-contract", "active-wal", "hardlink", "sidecar-after-stop", "pointer-after-stop", "marker-after-stop", "absent"} {
		t.Run(tc, func(t *testing.T) {
			dir := t.TempDir()
			for _, name := range []string{"current/bin", "previous/bin", "rollback"} {
				if err := os.MkdirAll(filepath.Join(dir, name), 0700); err != nil {
					t.Fatal(err)
				}
			}
			for _, name := range []string{"current/bin/mcp-gateway-adapter", "previous/bin/mcp-gateway-adapter", "previous/bin/mcp-gateway"} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("fixture"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			dest := filepath.Join(dir, "current.db")
			if err := registry.MigratePath(ctx, dest); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(dest)
			if err != nil {
				t.Fatal(err)
			}
			snapshot := filepath.Join(dir, "snapshot.db")
			switch tc {
			case "absent":
				err = os.WriteFile(filepath.Join(dir, "rollback/registry.absent"), nil, 0600)
			case "valid", "active-wal", "hardlink", "sidecar-after-stop", "pointer-after-stop", "marker-after-stop":
				err = registry.MigratePath(ctx, snapshot)
				if err == nil && tc == "active-wal" {
					db, openErr := sqliteutil.OpenRaw(ctx, snapshot, false)
					if openErr != nil {
						t.Fatal(openErr)
					}
					defer db.Close()
					_, err = db.Exec("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; PRAGMA wal_checkpoint(TRUNCATE); UPDATE settings SET value='true' WHERE key='shell_enabled'")
				} else if err == nil && tc == "hardlink" {
					err = os.Link(snapshot, filepath.Join(dir, "alias.db"))
				}
			case "corrupt":
				err = os.WriteFile(snapshot, []byte("not sqlite"), 0600)
			default:
				version := registry.SchemaVersion
				if tc == "other-supported-schema" {
					version = registry.UpgradeFromSchemaVersions()[0]
					if version == registry.SchemaVersion {
						t.Fatal("fixture requires a supported older schema")
					}
				} else if tc == "unsupported-schema" {
					version = 99
				}
				db, openErr := sqliteutil.OpenRaw(ctx, snapshot, true)
				if openErr != nil {
					t.Fatal(openErr)
				}
				_, err = db.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version=%d; CREATE TABLE marker(v TEXT)", version))
				if closeErr := db.Close(); closeErr != nil {
					t.Fatal(closeErr)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc != "absent" {
				if err := os.WriteFile(filepath.Join(dir, "rollback/registry-backup.path"), []byte(snapshot+"\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("sh", "-eu", "-c", function+`
SERVICE_HOME="$FIXTURE_DIR"
INSTALL_DIR="$FIXTURE_DIR/current"
PREVIOUS_DIR="$FIXTURE_DIR/previous"
UNIT_BACKUP="$FIXTURE_DIR/rollback"
DB_PATH="$FIXTURE_DIR/current.db"
fail() { echo "$*" >&2; exit 1; }
warn() { echo "$*" >&2; }
stop_runtime() {
    echo stop >> "$FIXTURE_DIR/events"
    case "$FIXTURE_SCENARIO" in
        sidecar-after-stop) touch "$FIXTURE_DIR/snapshot.db-wal";;
        pointer-after-stop) printf '%s\n' "$DB_PATH" > "$UNIT_BACKUP/registry-backup.path";;
        marker-after-stop) touch "$UNIT_BACKUP/registry.absent";;
    esac
}
require_runtime_quiescent() { :; }
restore_system_files() { :; }
restart_runtime() { echo restart >> "$FIXTURE_DIR/events"; }
as_service() {
    binary=$1
    shift
    if [ "$1" = doctor ]; then return 0; fi
    if [ "$1" = status ]; then
        [ "$binary" = "$PREVIOUS_DIR/bin/mcp-gateway-adapter" ] || return 2
        echo preflight >> "$FIXTURE_DIR/events"
    fi
    MCP_TEST_ROLLBACK_CLI=1 "$TEST_BINARY" -test.run '^TestInstallerRollbackCLIHelper$' -- "$@"
}
rollback_runtime
`)
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			cmd.Env = append(os.Environ(), "FIXTURE_DIR="+dir, "TEST_BINARY="+exe, "FIXTURE_SCENARIO="+tc)
			out, runErr := cmd.CombinedOutput()
			events, _ := os.ReadFile(filepath.Join(dir, "events"))
			valid := tc == "valid" || tc == "absent"
			if valid {
				if runErr != nil || !strings.Contains(string(out), "ROLLBACK_VERIFIED") || !strings.Contains(string(events), "stop\nrestart\n") {
					t.Fatalf("valid rollback failed: %v events=%q output=%s", runErr, events, out)
				}
				if tc == "valid" {
					if string(events) != "preflight\nstop\nrestart\n" {
						t.Fatalf("snapshot must be checked before stop: %q", events)
					}
					info, err := sqliteutil.Inspect(ctx, dest)
					if err != nil || info.Integrity != "ok" || info.SchemaVersion != registry.SchemaVersion {
						t.Fatalf("restored Registry invalid: %+v %v", info, err)
					}
				} else {
					if string(events) != "stop\nrestart\n" {
						t.Fatalf("absent marker must not invoke snapshot check: %q", events)
					}
					if _, err := os.Stat(dest); !os.IsNotExist(err) {
						t.Fatalf("absent Registry was not restored: %v", err)
					}
				}
				return
			}
			after, readErr := os.ReadFile(dest)
			stoppedSafely := !strings.Contains(string(events), "stop\n")
			if strings.HasSuffix(tc, "-after-stop") {
				stoppedSafely = string(events) == "preflight\nstop\nrestart\n"
			}
			if runErr == nil || !stoppedSafely || readErr != nil || !bytes.Equal(before, after) {
				t.Errorf("invalid snapshot must fail before stopping or changing Registry: run=%v events=%q unchanged=%v output=%s", runErr, events, readErr == nil && bytes.Equal(before, after), out)
			}
			for _, path := range []string{"current/bin/mcp-gateway-adapter", "previous/bin/mcp-gateway-adapter", "rollback/registry-backup.path"} {
				if _, err := os.Stat(filepath.Join(dir, path)); err != nil {
					t.Errorf("lost recovery evidence %s: %v", path, err)
				}
			}
		})
	}
}
