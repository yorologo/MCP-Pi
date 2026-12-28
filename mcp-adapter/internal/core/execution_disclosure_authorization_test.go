package core

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"mcp-gateway-adapter/internal/remote"
)

func TestExecutionWithholdsOutputAfterRevocation(t *testing.T) {
	for _, tool := range []string{"run_command", "run_task"} {
		for _, tc := range []struct {
			name, change string
			audit        bool
			exit         int
			failure      bool
		}{
			{"grant_during_execution", "UPDATE grants SET enabled=0 WHERE client_id='test-client'", false, 0, false},
			{"client_during_terminal_audit", "UPDATE ai_clients SET enabled=0 WHERE id='test-client'", true, 0, false},
			{"gateway_after_nonzero", "UPDATE settings SET value='false' WHERE key='gateway_enabled'", false, 7, false},
			{"project_after_remote_error", "UPDATE projects SET enabled=0 WHERE target_id='termux-main'", false, 0, true},
		} {
			t.Run(tool+"/"+tc.name, func(t *testing.T) {
				c, f, ctx := seededExecutionCore(t)
				f.runResult = remote.CommandResult{ExitCode: tc.exit, Stdout: "private-fixture-output", Stderr: "private-fixture-stderr"}
				if tc.failure {
					f.runErr = remote.NewError("SSH_FAILED", "private-fixture-error", 1)
				}
				if tc.audit {
					action := strings.ToUpper(tool)
					if _, err := c.store.DB().Exec("CREATE TRIGGER revoke_delivery AFTER INSERT ON activity WHEN NEW.action='" + action + "' BEGIN " + tc.change + "; END"); err != nil {
						t.Fatal(err)
					}
				} else {
					f.afterRun = func() {
						if _, err := c.store.DB().Exec(tc.change); err != nil {
							t.Fatal(err)
						}
					}
				}
				args := map[string]any{"target": "termux-main", "project": "MCP_Local"}
				if tool == "run_command" {
					args["command"] = "echo fixture"
				} else {
					args["task"] = "build"
				}
				got := c.Invoke(ctx, Invocation{ClientID: "test-client", RequestID: "fixture"}, tool, args)
				if f.runCalls != 1 || got["ok"] == true || got["result"] != nil || strings.Contains(fmt.Sprint(got), "private-fixture-") {
					t.Fatalf("stale execution result disclosed: calls=%d ok=%v result_present=%v raw_error_present=%v", f.runCalls, got["ok"], got["result"] != nil, strings.Contains(fmt.Sprint(got), "private-fixture-"))
				}
				if got["error"].(map[string]any)["recovery"].(map[string]any)["operation_state"] != "unknown" {
					t.Fatalf("already dispatched operation misreported: %+v", got)
				}
				var success bool
				var detail string
				if err := c.store.DB().QueryRow("SELECT success,detail FROM activity WHERE action=?", strings.ToUpper(tool)).Scan(&success, &detail); err != nil || success != (tc.exit == 0 && !tc.failure) || strings.Contains(detail, "private-fixture-") || (!tc.failure && !strings.Contains(detail, fmt.Sprintf("\"exit_code\":%d", tc.exit))) {
					t.Fatalf("actual terminal evidence lost: success=%v detail=%s err=%v", success, detail, err)
				}
				var n int
				if err := c.store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='EXECUTION_DISCLOSURE_DENIED' AND actor='test-client' AND success=0 AND json_extract(detail,'$.request_id')='fixture' AND json_extract(detail,'$.terminal_audit_persisted')=1").Scan(&n); err != nil || n != 1 {
					t.Fatalf("missing separate correlated denial: %d %v", n, err)
				}
			})
		}
	}
}

func TestExecutionDisclosureRetainsDenialAcrossTerminalAudit(t *testing.T) {
	for _, auditFails := range []bool{false, true} {
		c, f, ctx := seededExecutionCore(t)
		f.afterRun = func() {
			if _, err := c.store.DB().Exec("UPDATE grants SET enabled=0"); err != nil {
				t.Fatal(err)
			}
		}
		sql := "CREATE TRIGGER terminal_fixture AFTER INSERT ON activity WHEN NEW.action='RUN_COMMAND' BEGIN UPDATE grants SET enabled=1; END"
		if auditFails {
			sql = "CREATE TRIGGER terminal_fixture BEFORE INSERT ON activity WHEN NEW.action='RUN_COMMAND' BEGIN SELECT RAISE(ABORT,'fixture'); END"
		}
		if _, err := c.store.DB().Exec(sql); err != nil {
			t.Fatal(err)
		}
		r := c.RunCommand(ctx, "fixture", "test-client", "termux-main", "MCP_Local", "echo fixture", CommandRequest{})
		if r.OK || r.Result != nil || r.Error.NotStarted || f.runCalls != 1 {
			t.Fatalf("disclosure reopened by audit: %+v", r)
		}
		var persisted bool
		if err := c.store.DB().QueryRow("SELECT json_extract(detail,'$.terminal_audit_persisted') FROM activity WHERE action='EXECUTION_DISCLOSURE_DENIED'").Scan(&persisted); err != nil || persisted == auditFails {
			t.Fatalf("audit evidence: %v %v", persisted, err)
		}
	}
}

func TestExecutionDisclosureChecksReusableApprovalWithoutRemoteReplay(t *testing.T) {
	c, f, ctx := seededExecutionCore(t)
	for _, sql := range []string{
		"UPDATE targets SET privilege_policy='ask_once_per_boot' WHERE id='target-elevated'",
		"INSERT INTO grants(client_id,target_id,project_id,capability,enabled) VALUES ('test-client','target-elevated','MCP_Local','target_admin',1)",
	} {
		if _, err := c.store.DB().Exec(sql); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.store.SetPrivilegeApproval(ctx, "target-elevated", "ask_once_per_boot", "test-client", "MCP_Local", "boot-test-1"); err != nil {
		t.Fatal(err)
	}
	f.afterRun = func() {
		if _, err := c.store.DB().Exec("DELETE FROM privilege_approvals WHERE target_id='target-elevated'"); err != nil {
			t.Fatal(err)
		}
	}
	r := c.RunCommand(ctx, "fixture", "test-client", "target-elevated", "MCP_Local", "echo fixture", CommandRequest{Privilege: "required"})
	if r.OK || r.Error.Code != "PRIVILEGE_APPROVAL_REQUIRED" || r.Error.NotStarted || r.Result != nil || f.runCalls != 1 {
		t.Fatalf("reusable lease revocation not enforced: %+v calls=%d", r, f.runCalls)
	}
}

func TestExecutionDisclosureRechecksSelectedTaskAndCancellation(t *testing.T) {
	for _, cancelled := range []bool{false, true} {
		c, f, parent := seededExecutionCore(t)
		ctx, cancel := context.WithCancel(parent)
		f.afterRun = func() {
			if cancelled {
				cancel()
				return
			}
			if _, err := c.store.DB().Exec("UPDATE project_tasks SET argv_json='[\"echo\",\"changed\"]' WHERE task_name='build'"); err != nil {
				t.Fatal(err)
			}
		}
		r := c.RunTask(ctx, "fixture", "test-client", "termux-main", "MCP_Local", "build")
		cancel()
		want := "EXECUTION_CONFIG_CONFLICT"
		if cancelled {
			want = "REQUEST_CANCELLED"
		}
		if r.OK || r.Error.Code != want || r.Error.NotStarted || r.Result != nil || f.runCalls != 1 {
			t.Fatalf("stale task output: %+v", r)
		}
	}
}

func TestExecutionDisclosureAcceptsOnlyExactRecoveredEndpoint(t *testing.T) {
	for _, tc := range []struct {
		name    string
		receipt bool
		update  string
		allowed bool
	}{
		{"verified move", true, "UPDATE targets SET host='verified-host',port=8023 WHERE id='termux-main'", true},
		{"no receipt", false, "UPDATE targets SET host='verified-host',port=8023 WHERE id='termux-main'", false},
		{"different endpoint", true, "UPDATE targets SET host='different-host',port=8023 WHERE id='termux-main'", false},
		{"different account", true, "UPDATE targets SET host='verified-host',port=8023,user='changed' WHERE id='termux-main'", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, f, ctx := seededExecutionCore(t)
			if tc.receipt {
				f.runResult.RecoveredEndpoint = &remote.RecoveredEndpoint{Host: "verified-host", Port: 8023}
			}
			f.afterRun = func() {
				if _, err := c.store.DB().Exec(tc.update); err != nil {
					t.Fatal(err)
				}
			}
			r := c.RunCommand(ctx, "fixture", "test-client", "termux-main", "MCP_Local", "fixture", CommandRequest{})
			if r.OK != tc.allowed || f.runCalls != 1 || (!tc.allowed && (r.Result != nil || r.Error.NotStarted)) {
				t.Fatalf("endpoint evidence misclassified: %+v", r)
			}
		})
	}
}
