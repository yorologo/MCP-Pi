package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallerQuiescenceRequiresActiveStateEvenWhenUnitMissing(t *testing.T) {
	function := installerExcerpt(t, "require_runtime_quiescent() {", "\nrestart_runtime()")
	for _, tc := range []struct {
		name, load, active string
		want               bool
	}{
		{"loaded-inactive", "loaded", "inactive", true},
		{"absent-inactive", "not-found", "inactive", true},
		{"absent-active", "not-found", "active", false},
		{"absent-empty", "not-found", "", false},
		{"invalid-load", "unknown", "inactive", false},
		{"masked-inactive", "masked", "inactive", true},
		{"loaded-empty", "loaded", "", false},
		{"load-query-failed", "query-failure", "inactive", false},
		{"active-query-failed", "loaded", "query-failure", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command("sh", "-eu", "-c", function+`
RUNTIME_UNITS="fixture.service"
systemctl() {
 case "$4" in
 LoadState) [ "$FIXTURE_LOAD" != query-failure ] || return 1; printf '%s\n' "$FIXTURE_LOAD" ;;
 ActiveState) [ "$FIXTURE_ACTIVE" != query-failure ] || return 1; printf '%s\n' "$FIXTURE_ACTIVE" ;;
 *) return 2 ;;
 esac
}
sleep() { :; }
require_runtime_quiescent
`)
			cmd.Env = append(os.Environ(), "FIXTURE_LOAD="+tc.load, "FIXTURE_ACTIVE="+tc.active)
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.want {
				t.Errorf("quiescence=%v want=%v: %s", err == nil, tc.want, out)
			}
		})
	}
}

func TestFailedFirstInstallPreservesRegistryUntilQuiescence(t *testing.T) {
	function := installerExcerpt(t, "install_exit() {", "\ntrap install_exit 0")
	for _, tc := range []struct {
		name, quiescent string
		wantRestore     bool
	}{
		{"running", "1", false}, {"query-failed", "2", false}, {"quiescent", "0", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			// Only synthetic files; the function's remove operations cannot reach real paths.
			runtime := filepath.Join(dir, "runtime")
			db := filepath.Join(dir, "registry.db")
			if err := os.Mkdir(runtime, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(db, []byte("preserve"), 0600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("sh", "-eu", "-c", function+`
ACTIVATED=1
CONTROL_PLANE_STOPPED=1
ROLLBACK_SET_PROMOTED=1
INSTALL_DIR="$FIXTURE_DIR/runtime"
PREVIOUS_DIR="$FIXTURE_DIR/previous"
UNIT_BACKUP="$FIXTURE_DIR/rollback"
UNIT_BACKUP_OLD="$FIXTURE_DIR/rollback.old"
ROLLBACK_STAGE="$FIXTURE_DIR/stage"
STAGE="$FIXTURE_DIR/stage-runtime"
stop_runtime() { echo stop; }
require_runtime_quiescent() { echo proof; return "$FIXTURE_QUIESCENT"; }
restore_registry_for_rollback() { echo restore; rm -f "$FIXTURE_DIR/registry.db"; }
restore_system_files() { echo units; }
warn() { echo "$*" >&2; }
fail() { echo "$*" >&2; exit 1; }
trap install_exit 0
exit 17
`)
			cmd.Env = append(os.Environ(), "FIXTURE_DIR="+dir, "FIXTURE_QUIESCENT="+tc.quiescent)
			out, err := cmd.CombinedOutput()
			if exitErr, ok := err.(*exec.ExitError); !ok || exitErr.ExitCode() != 17 {
				t.Fatalf("installer failed-exit did not preserve original status: %v", err)
			}
			observedRestore := strings.Contains(string(out), "\nrestore\n")
			_, dbErr := os.Stat(db)
			_, runtimeErr := os.Stat(runtime)
			if observedRestore != tc.wantRestore || (dbErr == nil) == tc.wantRestore || (runtimeErr == nil) == tc.wantRestore {
				t.Errorf("restore=%v db=%v runtime=%v wantRestore=%v output=%s", observedRestore, dbErr, runtimeErr, tc.wantRestore, out)
			}
		})
	}
}
