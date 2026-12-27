package core

import (
	"context"
	"testing"
	"time"

	"mcp-gateway-adapter/internal/registry"
)

type executionRevisionTransport struct {
	*executionFakeRemote
	afterResolve func()
}

func (f *executionRevisionTransport) ResolveCanonicalPath(ctx context.Context, target registry.Target, path string, timeout time.Duration) (string, error) {
	result, err := f.executionFakeRemote.ResolveCanonicalPath(ctx, target, path, timeout)
	if f.afterResolve != nil {
		f.afterResolve()
	}
	return result, err
}

func TestInvokeExecutionRejectsStalePreflight(t *testing.T) {
	for _, tc := range []struct {
		name, tool, stmt string
		afterProbe       bool
	}{
		{"task_disabled", "run_task", "UPDATE project_tasks SET enabled=0 WHERE task_name='build'", false},
		{"task_argv", "run_task", "UPDATE project_tasks SET argv_json='[\"echo\",\"changed\"]' WHERE task_name='build'", true},
		{"task_deleted", "run_task", "DELETE FROM project_tasks WHERE task_name='build'", false},
		{"project_disabled", "run_task", "UPDATE projects SET enabled=0 WHERE target_id='termux-main'", true},
		{"task_grant_revoked", "run_task", "UPDATE grants SET enabled=0 WHERE capability='tasks'", true},
		{"shell_disabled", "run_command", "UPDATE settings SET value='false' WHERE key='shell_enabled'", false},
		{"gateway_disabled", "run_command", "UPDATE settings SET value='false' WHERE key='gateway_enabled'", true},
		{"client_disabled", "run_command", "UPDATE ai_clients SET enabled=0 WHERE id='test-client'", true},
		{"command_grant_revoked", "run_command", "UPDATE grants SET enabled=0 WHERE capability='target_shell'", true},
		{"target_endpoint", "run_command", "UPDATE targets SET host='192.0.2.2' WHERE id='termux-main'", false},
		{"project_root", "run_command", "UPDATE projects SET root='/changed' WHERE target_id='termux-main'", true},
		{"target_disabled", "run_command", "UPDATE targets SET enabled=0 WHERE id='termux-main'", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, f, ctx := seededExecutionCore(t)
			transport := &executionRevisionTransport{executionFakeRemote: f}
			change := func() {
				if _, err := c.store.DB().Exec(tc.stmt); err != nil {
					t.Fatal(err)
				}
			}
			if tc.afterProbe {
				f.afterPrivilegeProbe = change
			} else {
				transport.afterResolve = change
			}
			c.remote = transport
			args := map[string]any{"target": "termux-main", "project": "MCP_Local"}
			if tc.tool == "run_task" {
				args["task"] = "build"
			} else {
				args["command"] = "echo fixture"
			}
			got := c.Invoke(ctx, Invocation{ClientID: "test-client", RequestID: "fixture"}, tc.tool, args)
			if got["ok"] == true || f.runCalls != 0 {
				t.Fatalf("stale execution dispatched: calls=%d response=%+v", f.runCalls, got)
			}
			if !tc.afterProbe && f.privilegeCalls != 0 {
				t.Fatalf("privilege preflight continued after revocation: %d", f.privilegeCalls)
			}
			if got["result"] != nil {
				t.Fatalf("unexpected result: %+v", got)
			}
			e := got["error"].(map[string]any)
			if e["recovery"].(map[string]any)["operation_state"] != "not_started" {
				t.Fatalf("not_started missing: %+v", got)
			}
			var n int
			if err := c.store.DB().QueryRow("SELECT count(*) FROM activity WHERE action IN ('RUN_COMMAND_ATTEMPT','RUN_TASK_ATTEMPT')").Scan(&n); err != nil || n != 0 {
				t.Fatalf("unexpected intent: %d %v", n, err)
			}
		})
	}
}

// Simulate a committed concurrent revocation at the precise audit boundary.
// The intent/one-use approval commit is durable, but no command was sent.
func TestExecutionRejectsRevocationDuringIntent(t *testing.T) {
	for _, guarded := range []bool{false, true} {
		t.Run(map[bool]string{false: "ordinary", true: "guarded"}[guarded], func(t *testing.T) {
			c, f, ctx := seededExecutionCore(t)
			target := "termux-main"
			req := CommandRequest{}
			mutation := "UPDATE grants SET enabled=0 WHERE target_id='termux-main' AND capability='target_shell';"
			if guarded {
				target = "target-elevated"
				req.Privilege = "required"
				seedOneUseApproval(t, c, ctx)
				mutation = "UPDATE grants SET enabled=0 WHERE target_id='target-elevated' AND capability='target_admin';"
			}
			if _, err := c.store.DB().Exec("CREATE TRIGGER revoke_on_intent AFTER INSERT ON activity WHEN NEW.action='RUN_COMMAND_ATTEMPT' BEGIN " + mutation + " END"); err != nil {
				t.Fatal(err)
			}
			got := c.RunCommand(ctx, "fixture", "test-client", target, "MCP_Local", "echo fixture", req)
			if got.OK || got.Error == nil || !got.Error.NotStarted || f.runCalls != 0 {
				t.Fatalf("stale dispatch after intent: %+v calls=%d", got, f.runCalls)
			}
			var intents, terminal int
			if err := c.store.DB().QueryRow("SELECT count(CASE WHEN action='RUN_COMMAND_ATTEMPT' THEN 1 END),count(CASE WHEN action='RUN_COMMAND' AND success=0 AND json_extract(detail,'$.not_started')=1 THEN 1 END) FROM activity").Scan(&intents, &terminal); err != nil || intents != 1 || terminal != 1 {
				t.Fatalf("intent/terminal=%d/%d err=%v", intents, terminal, err)
			}
			if guarded {
				if approval, err := c.store.GetPrivilegeApproval(ctx, target); err != nil || approval != nil {
					t.Fatalf("committed approval silently restored: %+v %v", approval, err)
				}
			}
		})
	}
}

func TestExecutionUnaffectedByOtherTargetChanges(t *testing.T) {
	c, f, ctx := seededExecutionCore(t)
	f.afterPrivilegeProbe = func() {
		if _, err := c.store.DB().Exec("UPDATE targets SET host='192.0.2.20' WHERE id='target-elevated'"); err != nil {
			t.Fatal(err)
		}
	}
	got := c.Invoke(ctx, Invocation{ClientID: "test-client", RequestID: "fixture"}, "run_task", map[string]any{"target": "termux-main", "project": "MCP_Local", "task": "build"})
	if got["ok"] != true || f.runCalls != 1 {
		t.Fatalf("unrelated change blocked execution: %+v calls=%d", got, f.runCalls)
	}
}

func TestExecutionRejectsRevocationBeforeIntentWithoutConsumingApproval(t *testing.T) {
	c, f, ctx := seededExecutionCore(t)
	seedOneUseApproval(t, c, ctx)
	f.afterPrivilegeProbe = func() {
		if _, err := c.store.DB().Exec("UPDATE grants SET enabled=0 WHERE capability='target_shell' AND target_id='target-elevated'"); err != nil {
			t.Fatal(err)
		}
	}
	got := c.RunCommand(ctx, "fixture", "test-client", "target-elevated", "MCP_Local", "echo fixture", CommandRequest{Privilege: "required"})
	if got.OK || got.Error == nil || !got.Error.NotStarted || f.runCalls != 0 {
		t.Fatalf("revoked ordinary grant accepted: %+v", got)
	}
	if approval, err := c.store.GetPrivilegeApproval(ctx, "target-elevated"); err != nil || approval == nil {
		t.Fatalf("approval spent before intent: %+v %v", approval, err)
	}
}

func TestTaskRejectsChangeDuringIntent(t *testing.T) {
	c, f, ctx := seededExecutionCore(t)
	if _, err := c.store.DB().Exec("CREATE TRIGGER replace_on_intent AFTER INSERT ON activity WHEN NEW.action='RUN_TASK_ATTEMPT' BEGIN UPDATE project_tasks SET argv_json='[\"echo\",\"changed\"]' WHERE task_name='build'; END"); err != nil {
		t.Fatal(err)
	}
	got := c.RunTask(ctx, "fixture", "test-client", "termux-main", "MCP_Local", "build")
	if got.OK || got.Error == nil || got.Error.Code != "EXECUTION_CONFIG_CONFLICT" || !got.Error.NotStarted || f.runCalls != 0 {
		t.Fatalf("stale task dispatched: %+v calls=%d", got, f.runCalls)
	}
	var terminal int
	if err := c.store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='RUN_TASK' AND success=0 AND json_extract(detail,'$.not_started')=1").Scan(&terminal); err != nil || terminal != 1 {
		t.Fatalf("missing terminal evidence: %d %v", terminal, err)
	}
}

func TestExecutionRejectsBootApprovalRevokedDuringIntent(t *testing.T) {
	c, f, ctx := seededExecutionCore(t)
	if _, err := c.store.DB().Exec("UPDATE targets SET privilege_policy='ask_once_per_boot' WHERE id='target-elevated'"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.store.AddGrant(ctx, registry.Grant{ClientID: "test-client", TargetID: "target-elevated", ProjectID: "MCP_Local", Capability: "target_admin", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := c.store.SetPrivilegeApproval(ctx, "target-elevated", "ask_once_per_boot", "test-client", "MCP_Local", "boot-test-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.store.DB().Exec("CREATE TRIGGER revoke_boot_on_intent AFTER INSERT ON activity WHEN NEW.action='RUN_COMMAND_ATTEMPT' BEGIN DELETE FROM privilege_approvals WHERE target_id='target-elevated'; END"); err != nil {
		t.Fatal(err)
	}
	got := c.RunCommand(ctx, "fixture", "test-client", "target-elevated", "MCP_Local", "echo fixture", CommandRequest{Privilege: "required"})
	if got.OK || got.Error == nil || got.Error.Code != "PRIVILEGE_APPROVAL_REQUIRED" || !got.Error.NotStarted || f.runCalls != 0 {
		t.Fatalf("revoked reusable approval allowed execution: %+v calls=%d", got, f.runCalls)
	}
}

func TestExecutionNotStartedEvidenceSurvivesFailedTerminalAudit(t *testing.T) {
	c, f, ctx := seededExecutionCore(t)
	if _, err := c.store.DB().Exec("CREATE TRIGGER revoke_on_intent AFTER INSERT ON activity WHEN NEW.action='RUN_COMMAND_ATTEMPT' BEGIN UPDATE grants SET enabled=0 WHERE target_id='termux-main' AND capability='target_shell'; END; CREATE TRIGGER reject_terminal BEFORE INSERT ON activity WHEN NEW.action='RUN_COMMAND' BEGIN SELECT RAISE(ABORT,'fixture'); END"); err != nil {
		t.Fatal(err)
	}
	got := c.RunCommand(ctx, "fixture", "test-client", "termux-main", "MCP_Local", "echo fixture", CommandRequest{})
	if got.OK || got.Error == nil || got.Error.Code != "AUDIT_UNAVAILABLE" || !got.Error.NotStarted || f.runCalls != 0 {
		t.Fatalf("lost dispatch evidence: %+v calls=%d", got, f.runCalls)
	}
}

func TestReservedExecutionStillRechecksKillSwitch(t *testing.T) {
	for _, tc := range []struct{ tool, key string }{
		{"run_command", "shell_enabled"}, {"run_task", "gateway_enabled"},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			c, f, ctx := seededExecutionCore(t)
			transport := &executionRevisionTransport{executionFakeRemote: f, afterResolve: func() {
				if _, err := c.store.DB().Exec("UPDATE settings SET value='false' WHERE key=?", tc.key); err != nil {
					t.Fatal(err)
				}
			}}
			c.remote = transport
			args := map[string]any{"target": "termux-main", "project": "MCP_Local"}
			if tc.tool == "run_task" {
				args["task"] = "build"
			} else {
				args["command"] = "echo fixture"
			}
			got := c.Invoke(ctx, Invocation{ClientID: "local", RequestID: "fixture"}, tc.tool, args)
			if got["ok"] == true || f.runCalls != 0 || f.privilegeCalls != 0 {
				t.Fatalf("reserved actor bypassed updated switch: %+v run=%d privilege=%d", got, f.runCalls, f.privilegeCalls)
			}
		})
	}
}
