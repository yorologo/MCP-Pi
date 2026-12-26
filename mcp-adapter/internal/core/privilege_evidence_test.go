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
	script := "#!/bin/sh\nfor last; do :; done\ncase \"$last\" in\n*realpath*) printf '/data/local/proj\\000';;\n*probe_status=ok*) cat <<'FRAME'\nprobe_status=ok\nboot_id_b64=\nidentity_user_b64=dGVzdGVy\nuid=0\neuid=0\ncurrent_level=standard\nmaximum_level=standard\nbackend=\nbackend_ready=0\nbackend_reason_b64=\ntransport_already_elevated=0\nshell_can_elevate=0\nindependent_elevator=\nfeature_sudo=0\nfeature_termux=0\nfeature_shizuku=0\nfeature_magisk=0\nprobe_complete=1\nFRAME\n;;\n*) printf touched > '" + marker + "'; printf simulated;;\nesac\n"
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

// The selected alternate login is a distinct identity, even when the original
// SSH connection is already root. A shim represents both accounts; no
// requested command is executed outside this fixture.
func TestInvokeRequiredPrivilegeVerifiesSelectedSSHIdentity(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX local SSH fixture")
	}
	for _, tc := range []struct {
		name, alternate, uid, request, wantUser string
		allow                                   bool
	}{
		{"alternate-standard", "alternate", "1000", "required", "", false},
		{"alternate-failed", "alternate", "failure", "required", "", false},
		{"alternate-root", "alternate", "0", "required", "alternate", true},
		{"direct-root", "", "failure", "required", "u0_a123", true},
		{"ordinary-root", "alternate", "failure", "standard", "u0_a123", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _, ctx := seededExecutionCore(t)
			seedOneUseApproval(t, c, ctx)
			if _, err := c.store.DB().Exec("UPDATE targets SET privilege_user=? WHERE id='target-elevated'", tc.alternate); err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			shim, marker := filepath.Join(dir, "ssh"), filepath.Join(dir, "dispatched")
			script := "#!/bin/sh\nfor arg; do case \"$arg\" in User=*) user=${arg#User=};; esac; last=$arg; done\ncase \"$last\" in\n*realpath*) printf '/data/local/proj\\000';;\n*probe_status=ok*) cat <<'FRAME'\nprobe_status=ok\nboot_id_b64=\nidentity_user_b64=cm9vdA==\nuid=0\neuid=0\ncurrent_level=root\nmaximum_level=root\nbackend=direct\nbackend_ready=1\nbackend_reason_b64=\ntransport_already_elevated=1\nshell_can_elevate=0\nindependent_elevator=\nfeature_sudo=0\nfeature_termux=0\nfeature_shizuku=0\nfeature_magisk=0\nprobe_complete=1\nFRAME\n;;\n'id -u') if [ \"$user\" != alternate ]; then exit 9; fi; "
			if tc.uid == "failure" {
				script += "exit 7"
			} else {
				script += "printf '" + tc.uid + "\\n'"
			}
			script += ";;\n*) printf '%s' \"$user\" > '" + marker + "'; printf simulated;;\nesac\n"
			if err := os.WriteFile(shim, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			c = NewWithRemote(c.store, c.config, &remote.SSHTransport{SSHBinary: shim, IdentityFile: "/tmp/fixture-key", DefaultTimeout: time.Second, MaxOutputBytes: 262144})
			check, err := c.CheckRunCommandAccess(ctx, "test-client", "target-elevated", "MCP_Local", tc.request)
			if err != nil || check.Allowed != tc.allow || (!tc.allow && check.Code != "PRIVILEGE_SETUP_REQUIRED") {
				t.Errorf("access check %+v err=%v", check, err)
			}
			if approval, err := c.store.GetPrivilegeApproval(ctx, "target-elevated"); err != nil || approval == nil {
				t.Fatalf("diagnostic consumed approval: %+v %v", approval, err)
			}
			got := c.Invoke(ctx, Invocation{ClientID: "test-client", RequestID: "selected-identity"}, "run_command", map[string]any{"target": "target-elevated", "project": "MCP_Local", "command": "fixture-command", "privilege": tc.request})
			if (got["ok"] == true) != tc.allow {
				t.Fatalf("unexpected dispatch outcome: %#v", got)
			} else if !tc.allow {
				if code, _ := invokeError(t, got); code != "PRIVILEGE_SETUP_REQUIRED" || got["error"].(map[string]any)["recovery"].(map[string]any)["operation_state"] != "not_started" {
					t.Errorf("wrong denial: %#v", got)
				}
			}
			data, readErr := os.ReadFile(marker)
			if tc.allow {
				priv := got["result"].(map[string]any)["privilege"].(map[string]any)
				wantBackendUser := ""
				if tc.wantUser == "alternate" {
					wantBackendUser = tc.wantUser
				}
				if priv["backend_user"] != wantBackendUser || priv["level"] != "root" {
					t.Errorf("incorrect execution identity result: %#v", priv)
				}
				if readErr != nil || string(data) != tc.wantUser {
					t.Errorf("selected identity %q err=%v want %q", data, readErr, tc.wantUser)
				}
			} else if !os.IsNotExist(readErr) {
				t.Errorf("unverified alternate was dispatched: %q err=%v", data, readErr)
			}
			if approval, err := c.store.GetPrivilegeApproval(ctx, "target-elevated"); err != nil || (approval == nil) != tc.allow {
				t.Errorf("approval state=%+v err=%v allow=%t", approval, err, tc.allow)
			}
			var intents, denies int
			wantIntents, wantDenies := 0, 1
			if tc.allow {
				wantIntents, wantDenies = 1, 0
			}
			if err := c.store.DB().QueryRow("SELECT count(CASE WHEN action='RUN_COMMAND_ATTEMPT' THEN 1 END),count(CASE WHEN action='DENY' AND error_code='PRIVILEGE_SETUP_REQUIRED' THEN 1 END) FROM activity").Scan(&intents, &denies); err != nil || intents != wantIntents || denies != wantDenies {
				t.Errorf("intents=%d denies=%d err=%v", intents, denies, err)
			}
		})
	}
}
