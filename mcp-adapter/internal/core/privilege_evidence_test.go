package core

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"mcp-gateway-adapter/internal/remote"
)

func TestInvokeRunCommandRejectsContradictoryPrivilegeEvidence(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX local SSH fixture")
	}
	c, _, ctx := seededExecutionCore(t)
	// The shim never executes a requested command; the marker represents
	// whether the Core tried to dispatch after contradictory identity data.
	dir := t.TempDir()
	shim := filepath.Join(dir, "ssh")
	marker := filepath.Join(dir, "dispatched")
	script := "#!/bin/sh\nfor last; do :; done\ncase \"$last\" in\n*realpath*) printf '/data/local/proj\\n';;\n*probe_status=ok*) cat <<'FRAME'\nprobe_status=ok\nboot_id_b64=\nidentity_user_b64=dGVzdGVy\nuid=0\neuid=0\ncurrent_level=standard\nmaximum_level=standard\nbackend=\nbackend_ready=0\nbackend_reason_b64=\ntransport_already_elevated=0\nshell_can_elevate=0\nindependent_elevator=\nfeature_sudo=0\nfeature_termux=0\nfeature_shizuku=0\nfeature_magisk=0\nprobe_complete=1\nFRAME\n;;\n*) printf touched > '" + marker + "'; printf simulated;;\nesac\n"
	if err := os.WriteFile(shim, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	c = NewWithRemote(c.store, c.config, &remote.SSHTransport{SSHBinary: shim, IdentityFile: "/tmp/fixture-key", DefaultTimeout: time.Second, MaxOutputBytes: 262144})
	got := c.Invoke(ctx, Invocation{ClientID: "test-client", RequestID: "fixture-privilege-evidence"}, "run_command", map[string]any{"target": "termux-main", "project": "MCP_Local", "command": "fixture-command"})
	if got["ok"] == true {
		t.Errorf("contradictory root identity dispatched: %#v", got)
	} else if code, _ := invokeError(t, got); code != "PRIVILEGE_STATUS_UNAVAILABLE" {
		t.Errorf("wrong denial: %#v", got)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Errorf("dispatch marker exists: %v", err)
	}
	var intents, denials int
	if err := c.store.DB().QueryRow("SELECT count(CASE WHEN action='RUN_COMMAND_ATTEMPT' THEN 1 END),count(CASE WHEN action='DENY' AND error_code='PRIVILEGE_STATUS_UNAVAILABLE' THEN 1 END) FROM activity").Scan(&intents, &denials); err != nil || intents != 0 || denials != 1 {
		t.Errorf("intents=%d denials=%d err=%v", intents, denials, err)
	}
}
