package core

import (
	"context"
	"strings"
	"testing"
	"time"

	"mcp-gateway-adapter/internal/registry"
)

func seedOneUseApproval(t *testing.T, c *Core, ctx context.Context) {
	t.Helper()
	if _, err := c.store.AddGrant(ctx, registry.Grant{ClientID: "test-client", TargetID: "target-elevated", ProjectID: "MCP_Local", Capability: "target_admin", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := c.store.SetPrivilegeApproval(ctx, "target-elevated", "ask_always", "test-client", "MCP_Local", ""); err != nil {
		t.Fatal(err)
	}
}

func TestOneUseApprovalSurvivesFailedIntentAndBackendPreflight(t *testing.T) {
	for _, tc := range []struct {
		name, backend, action, code string
		task                        bool
	}{
		{"command-audit-fail", "shizuku", "RUN_COMMAND_ATTEMPT", "AUDIT_UNAVAILABLE", false},
		{"task-audit-fail", "direct", "RUN_TASK_ATTEMPT", "AUDIT_UNAVAILABLE", true},
		{"missing-privileged-user", "privileged-ssh", "", "PRIVILEGE_SETUP_REQUIRED", false},
		{"unsupported-backend", "fixture-unsupported", "", "PRIVILEGE_SETUP_REQUIRED", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, f, ctx := seededExecutionCore(t)
			seedOneUseApproval(t, c, ctx)
			level := "standard"
			if tc.task {
				level = "root"
				if _, err := c.store.DB().Exec("INSERT INTO project_tasks(target_id,project_id,task_name,argv_json,timeout,enabled) VALUES('target-elevated','MCP_Local','fixture','[\"id\"]',1,1)"); err != nil {
					t.Fatal(err)
				}
			}
			f.facts = map[string]any{"probe_status": "ok", "privilege": map[string]any{"current_level": level, "maximum_level": "root", "backend": tc.backend, "backend_ready": true}}
			if tc.action != "" {
				if _, err := c.store.DB().Exec("CREATE TRIGGER reject_intent BEFORE INSERT ON activity WHEN NEW.action='" + tc.action + "' BEGIN SELECT RAISE(ABORT,'fixture error'); END"); err != nil {
					t.Fatal(err)
				}
			}
			var r Response
			if tc.task {
				r = c.RunTask(ctx, "fixture", "test-client", "target-elevated", "MCP_Local", "fixture")
			} else {
				r = c.RunCommand(ctx, "fixture", "test-client", "target-elevated", "MCP_Local", "id", CommandRequest{Privilege: "required"})
			}
			if r.OK || r.Error == nil || r.Error.Code != tc.code || f.runCalls != 0 {
				t.Fatalf("unexpected outcome %+v runs=%d", r, f.runCalls)
			}
			if approval, err := c.store.GetPrivilegeApproval(ctx, "target-elevated"); err != nil || approval == nil {
				t.Errorf("approval lost on non-dispatch: %+v %v", approval, err)
			}
			var n int
			if err := c.store.DB().QueryRow("SELECT count(*) FROM activity WHERE action IN ('RUN_TASK_ATTEMPT','RUN_COMMAND_ATTEMPT')").Scan(&n); err != nil || n != 0 {
				t.Errorf("unexpected execution attempt %d %v", n, err)
			}
			if tc.action != "" {
				if _, err := c.store.DB().Exec("DROP TRIGGER reject_intent"); err != nil {
					t.Fatal(err)
				}
			}
			if !tc.task {
				f.facts["privilege"].(map[string]any)["backend"] = "shizuku"
			}
			execute := func(id string) Response {
				if tc.task {
					return c.RunTask(ctx, id, "test-client", "target-elevated", "MCP_Local", "fixture")
				}
				return c.RunCommand(ctx, id, "test-client", "target-elevated", "MCP_Local", "id", CommandRequest{Privilege: "required"})
			}
			if retry := execute("retry"); !retry.OK || f.runCalls != 1 {
				t.Fatalf("approval not usable after repairing preflight: %+v runs=%d", retry, f.runCalls)
			}
			if second := execute("second"); second.OK || second.Error.Code != "PRIVILEGE_APPROVAL_REQUIRED" || !second.Error.NotStarted || f.runCalls != 1 {
				t.Fatalf("approval reused: %+v runs=%d", second, f.runCalls)
			}
			if approval, err := c.store.GetPrivilegeApproval(ctx, "target-elevated"); err != nil || approval != nil {
				t.Fatalf("successful dispatch did not consume approval: %+v %v", approval, err)
			}
			if err := c.store.DB().QueryRow("SELECT count(*) FROM activity WHERE action IN ('RUN_TASK_ATTEMPT','RUN_COMMAND_ATTEMPT') AND json_extract(detail,'$.request_id')='retry' AND json_extract(detail,'$.approval_policy')='ask_always' AND json_extract(detail,'$.approval_consumed')=1").Scan(&n); err != nil || n != 1 {
				t.Fatalf("missing correlated intent %d %v", n, err)
			}
		})
	}
}

func TestOneUseApprovalSurvivesHTTPBudgetExhaustedByPrivilegeProbe(t *testing.T) {
	c, f, ctx := seededExecutionCore(t)
	seedOneUseApproval(t, c, ctx)
	f.afterPrivilegeProbe = func() { time.Sleep(450 * time.Millisecond) }
	// Initially fits timeout 1 + terminal audit 2; after the probe it does not.
	ctx = WithHTTPBudget(ctx, time.Now().Add(3400*time.Millisecond))
	r := c.RunCommand(ctx, "fixture", "test-client", "target-elevated", "MCP_Local", "id", CommandRequest{Privilege: "required", Timeout: 1})
	if r.OK || r.Error == nil || r.Error.Code != "EXECUTION_BUDGET_EXCEEDED" || !r.Error.NotStarted || f.runCalls != 0 || f.privilegeCalls != 1 {
		t.Fatalf("unexpected budget result %+v", r)
	}
	if approval, err := c.store.GetPrivilegeApproval(ctx, "target-elevated"); err != nil || approval == nil {
		t.Errorf("approval lost before dispatch %+v %v", approval, err)
	}
}

func TestPrivilegeAdmissionWriterWaitCannotConsumeAfterBudget(t *testing.T) {
	c, _, ctx := seededExecutionCore(t)
	seedOneUseApproval(t, c, ctx)
	// Reserve the sole fixture connection so admission cannot start its
	// transaction until after the execution margin has expired.
	c.store.DB().SetMaxOpenConns(1)
	conn, err := c.store.DB().Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	bounded := WithHTTPBudget(ctx, time.Now().Add(3100*time.Millisecond))
	state := executionPrivilegeState{Guarded: true, PolicyName: "ask_always"}
	failure := c.admitExecution(bounded, "test-client", "RUN_COMMAND_ATTEMPT", "target-elevated", "MCP_Local", state, map[string]any{"request_id": "fixture"}, 1, time.Now())
	if failure == nil {
		t.Fatal("admitted beyond reserved time")
	}
	r := c.executionAdmissionFailure(bounded, failure, "run_command", "fixture", "test-client", "target-elevated", "MCP_Local", 1, time.Now())
	if r.OK || r.Error.Code != "EXECUTION_BUDGET_EXCEEDED" || !r.Error.NotStarted {
		t.Fatalf("unexpected error %+v", r)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if approval, e := c.store.GetPrivilegeApproval(ctx, "target-elevated"); e != nil || approval == nil {
		t.Fatalf("approval consumed %+v %v", approval, e)
	}
	var n int
	if err := c.store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='RUN_COMMAND_ATTEMPT'").Scan(&n); err != nil || n != 0 {
		t.Fatalf("intent committed %d %v", n, err)
	}
}

func TestApprovalRevocationAndRegistryFailureDoNotDispatch(t *testing.T) {
	for _, tc := range []struct{ name, sql, code string }{
		{"revoked", "DELETE FROM privilege_approvals WHERE target_id='target-elevated'", "PRIVILEGE_APPROVAL_REQUIRED"},
		{"unreadable", "ALTER TABLE privilege_approvals RENAME TO fixture_unavailable_approvals", "PRIVILEGE_STATUS_UNAVAILABLE"},
		{"delete rejection", "CREATE TRIGGER reject_consume BEFORE DELETE ON privilege_approvals BEGIN SELECT RAISE(ABORT,'fixture private failure'); END", "PRIVILEGE_STATUS_UNAVAILABLE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, f, ctx := seededExecutionCore(t)
			seedOneUseApproval(t, c, ctx)
			f.afterPrivilegeProbe = func() {
				if _, err := c.store.DB().Exec(tc.sql); err != nil {
					t.Fatal(err)
				}
			}
			r := c.RunCommand(ctx, "fixture", "test-client", "target-elevated", "MCP_Local", "id", CommandRequest{Privilege: "required"})
			if r.OK || r.Error.Code != tc.code || !r.Error.NotStarted || f.runCalls != 0 || strings.Contains(r.Error.Message, "fixture") {
				t.Fatalf("unexpected admission %+v runs=%d", r, f.runCalls)
			}
			var count int
			if err := c.store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='RUN_COMMAND_ATTEMPT'").Scan(&count); err != nil || count != 0 {
				t.Fatalf("unexpected intent %d %v", count, err)
			}
			if tc.name == "delete rejection" {
				if approval, err := c.store.GetPrivilegeApproval(ctx, "target-elevated"); err != nil || approval == nil {
					t.Fatalf("failed consume removed approval %+v %v", approval, err)
				}
			}
		})
	}
}

func TestEffectiveAccessDistinguishesUnavailableApprovalRegistry(t *testing.T) {
	c, f, ctx := seededExecutionCore(t)
	seedOneUseApproval(t, c, ctx)
	if _, err := c.store.DB().Exec("ALTER TABLE privilege_approvals RENAME TO fixture_unavailable_approvals"); err != nil {
		t.Fatal(err)
	}
	check, err := c.CheckRunCommandAccess(ctx, "test-client", "target-elevated", "MCP_Local", "required")
	if err != nil || check.Allowed || check.Code != "PRIVILEGE_STATUS_UNAVAILABLE" || strings.Contains(check.Reason, "fixture") || f.runCalls != 0 {
		t.Fatalf("incorrect effective access %+v %v", check, err)
	}
	var n int
	if err := c.store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='RUN_COMMAND_ATTEMPT'").Scan(&n); err != nil || n != 0 {
		t.Fatalf("diagnostic persisted intent %d %v", n, err)
	}
}
