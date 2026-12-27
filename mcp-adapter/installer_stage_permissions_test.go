package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"mcp-gateway-adapter/internal/registry"
	"mcp-gateway-adapter/internal/sqliteutil"
)

// The candidate adapter is invoked as the service account BEFORE the final
// activation chmod. Root's ability to execute it does not prove traversal by
// the less privileged service account (particularly with umask 077).
func TestInstallerStagedAdapterPermissionsBeforeBackup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX executable traversal")
	}
	stageBlock := installerExcerpt(t, `echo "[2/9] Staging Go-only release tree..."`, "\necho \"[3/9]")
	copyAdapter := installerExcerpt(t, "copy_adapter() {", "\njson_string_file()")
	backupFunction := installerExcerpt(t, "verified_install_registry_backup() {", "\nFRESH_REGISTRY=0")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, mask := range []string{"077", "027", "022", "000"} {
		t.Run(mask, func(t *testing.T) {
			dir := t.TempDir()
			source := filepath.Join(dir, "source")
			stage := filepath.Join(dir, "stage")
			rollback := filepath.Join(dir, "rollback")
			for _, sub := range []string{filepath.Join(source, "bin"), filepath.Join(source, "config"), stage, rollback} {
				if err := os.MkdirAll(sub, 0700); err != nil {
					t.Fatal(err)
				}
			}
			for _, rel := range []string{"bin/mcp-gateway", "bin/mcp-gateway-client-stdio", "compatibility.json", "manifest.json", "install.sh"} {
				if err := os.WriteFile(filepath.Join(source, filepath.FromSlash(rel)), []byte("fixture"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			db := filepath.Join(dir, "registry.db")
			snapshot := filepath.Join(rollback, "snapshot.db")
			if err := registry.MigratePath(context.Background(), db); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("sh", "-eu", "-c", `
umask "$FIXTURE_MASK"
fail() { echo "$*" >&2; exit 1; }
validate_adapter() { test -x "$1"; }
json_number_array_file() { printf '4 5 6 7'; }
as_service() {
    # The fixture runs without root; enforce actual POSIX other-user
    # traversal/execute bits before entering the same real CLI backup.
    # Parent paths outside this disposable stage are intentionally private.
    for p in "$STAGE" "$STAGE/bin" "$1"; do
        mode=$(stat -c %a "$p")
        [ "$mode" = 755 ] || { echo "stage is not service-traversable and owner-writable only: $p mode=$mode" >&2; return 126; }
    done
    adapter=$1; shift
    MCP_TEST_ROLLBACK_CLI=1 "$adapter" -test.run '^TestInstallerRollbackCLIHelper$' -- "$@"
}
`+copyAdapter+"\n"+stageBlock+"\n"+backupFunction+`
verified_install_registry_backup "$FIXTURE_SNAPSHOT"
# Do not make private rollback state or caller umask public.
[ "$(stat -c %a "$ROLLBACK_STAGE")" = 700 ]
[ "$(umask | sed 's/^0*//')" = "$(printf '%s' "$FIXTURE_MASK" | sed 's/^0*//')" ]
echo STAGED_BACKUP_VERIFIED
`)
			cmd.Env = append(os.Environ(), "SOURCE_DIR="+source, "STAGE="+stage, "ROLLBACK_STAGE="+rollback, "DB_PATH="+db, "FIXTURE_SNAPSHOT="+snapshot, "MCP_GATEWAY_ADAPTER_BINARY="+exe, "FIXTURE_MASK="+mask)
			out, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), "STAGED_BACKUP_VERIFIED") {
				t.Fatalf("real staged backup under umask %s: %v\n%s", mask, err, out)
			}
			for _, name := range []string{stage, filepath.Join(stage, "bin"), filepath.Join(stage, "bin", "mcp-gateway-adapter")} {
				info, err := os.Stat(name)
				if err != nil || info.Mode().Perm() != 0755 {
					t.Fatalf("runtime stage path %s mode=%v err=%v", name, info, err)
				}
			}
			info, err := os.Stat(snapshot)
			if err != nil || info.Mode().Perm() != 0600 {
				t.Fatalf("private snapshot mode=%v err=%v", info, err)
			}
			receipt, err := sqliteutil.InspectBackup(context.Background(), snapshot)
			if err != nil || receipt.SHA256 == "" {
				t.Fatalf("verified SQLite backup: %+v %v", receipt, err)
			}
		})
	}
}
