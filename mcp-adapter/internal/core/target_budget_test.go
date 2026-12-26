package core

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"mcp-gateway-adapter/internal/remote"
)

func TestInvokeTargetStatusRetainsBaseFactsWhenBackendBudgetExpires(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX SSH fixture")
	}
	c, _, db := seededRemoteCore(t)
	if _, err := db.Exec("UPDATE targets SET privilege_user='alternate' WHERE id='t'"); err != nil {
		t.Fatal(err)
	}
	shim := filepath.Join(t.TempDir(), "ssh")
	script := "#!/bin/sh\nfor last; do :; done\ncase \"$last\" in\nhostname) printf 'fixture-target\\n';;\n*probe_status=ok*) cat <<'FRAME'\nprobe_status=ok\nboot_id_b64=\nidentity_user_b64=dGVzdGVy\nuid=1000\neuid=1000\ncurrent_level=standard\nmaximum_level=standard\nbackend=\nbackend_ready=0\nbackend_reason_b64=\ntransport_already_elevated=0\nshell_can_elevate=0\nindependent_elevator=\nfeature_sudo=0\nfeature_termux=0\nfeature_shizuku=0\nfeature_magisk=0\narch_b64=YWFyY2g2NA==\nprobe_complete=1\nFRAME\n;;\n*) sleep 2; printf '0\\n';;\nesac\n"
	if err := os.WriteFile(shim, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	c = NewWithRemote(c.store, c.config, &remote.SSHTransport{SSHBinary: shim, IdentityFile: "/tmp/fixture-key", DefaultTimeout: time.Second, MaxOutputBytes: 262144})
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	got := c.Invoke(ctx, Invocation{ClientID: "client", RequestID: "budget-fixture"}, "target_status", map[string]any{"target": "t"})
	if got["ok"] != true {
		t.Fatalf("reachability lost: %#v", got)
	}
	result := got["result"].(map[string]any)
	facts := result["facts"].(map[string]any)
	priv := facts["privilege"].(map[string]any)
	if result["reachable"] != true || result["remote_hostname"] != "fixture-target" || facts["probe_status"] != "ok" || facts["arch"] != "aarch64" || priv["backend_ready"] != false || priv["backend_reason"] != "Privilege backend verification budget exhausted" {
		t.Errorf("partial observations misrepresented: %#v", got)
	}
}
