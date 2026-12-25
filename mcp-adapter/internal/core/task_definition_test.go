package core

import (
	"strings"
	"testing"
	"time"
)

func TestInvokeRejectsDamagedTaskBeforeTransport(t *testing.T) {
	for _, tc := range []struct {
		name, argv string
		timeout    int
		code       string
	}{
		{"empty array", "[]", 30, "INVALID_TASK_DEFINITION"},
		{"null array", "null", 30, "INVALID_TASK_DEFINITION"},
		{"empty argument", `["echo",""]`, 30, "INVALID_TASK_DEFINITION"},
		{"null argument", `["echo",null]`, 30, "INVALID_TASK_DEFINITION"},
		{"NUL argument", `["echo","private-fixture\u0000"]`, 30, "INVALID_TASK_DEFINITION"},
		{"zero timeout", `["echo","private-fixture"]`, 0, "INVALID_TASK_DEFINITION"},
		{"negative timeout", `["echo"]`, -1, "INVALID_TASK_DEFINITION"},
		{"above maximum timeout", `["echo"]`, 3601, "INVALID_TASK_DEFINITION"},
		{"unpaired high surrogate", `["echo","\ud800"]`, 30, "CORE_INIT_ERROR"},
		{"unpaired low surrogate", `["echo","\udc00"]`, 30, "CORE_INIT_ERROR"},
		{"invalid UTF8 JSON", "[\"echo\",\"" + string([]byte{0xff}) + "\"]", 30, "CORE_INIT_ERROR"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, f, ctx := seededExecutionCore(t)
			if _, err := c.store.DB().ExecContext(ctx, `UPDATE project_tasks SET argv_json=?,timeout=? WHERE task_name='build'; INSERT INTO grants(client_id,target_id,project_id,capability,enabled) VALUES ('test-client','termux-main','MCP_Local','tasks',1)`, tc.argv, tc.timeout); err != nil {
				t.Fatal(err)
			}
			got := c.Invoke(ctx, Invocation{ClientID: "test-client", RequestID: "task-fixture"}, "run_task", map[string]any{"target": "termux-main", "project": "MCP_Local", "task": "build"})
			if got["ok"] == true {
				t.Errorf("damaged definition executed: calls=%d", f.runCalls)
			} else {
				code, message := invokeError(t, got)
				recovery := got["error"].(map[string]any)["recovery"].(map[string]any)
				action := "check_task_configuration"
				if tc.code == "CORE_INIT_ERROR" {
					action = "check_readiness"
				}
				if code != tc.code || recovery["action"] != action || recovery["operation_state"] != "not_started" || strings.Contains(message, "private-fixture") || got["request_id"] != "task-fixture" {
					t.Errorf("incorrect diagnostic: %#v", got)
				}
			}
			if f.runCalls != 0 || f.privilegeCalls != 0 || f.lastCanonicalCandidate != "" {
				t.Errorf("invalid definition reached transport: run=%d probe=%d path=%q", f.runCalls, f.privilegeCalls, f.lastCanonicalCandidate)
			}
			var intents int
			if err := c.store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='RUN_TASK_ATTEMPT'").Scan(&intents); err != nil || intents != 0 {
				t.Errorf("intent count=%d err=%v", intents, err)
			}
		})
	}
}

func TestInvokeDamagedTaskDoesNotBlockIndependentTask(t *testing.T) {
	c, f, ctx := seededExecutionCore(t)
	if _, err := c.store.DB().Exec(`INSERT INTO grants(client_id,target_id,project_id,capability,enabled) VALUES ('test-client','termux-main','MCP_Local','tasks',1);
    INSERT INTO project_tasks(target_id,project_id,task_name,argv_json,timeout,enabled) VALUES ('termux-main','MCP_Local','damaged','["echo",null]',0,1), ('termux-main','MCP_Local','disabled','["echo"]',30,0)`); err != nil {
		t.Fatal(err)
	}
	invoke := func(name string) map[string]any {
		return c.Invoke(ctx, Invocation{ClientID: "test-client"}, "run_task", map[string]any{"target": "termux-main", "project": "MCP_Local", "task": name})
	}
	for _, name := range []string{"disabled", "absent"} {
		got := invoke(name)
		code, _ := invokeError(t, got)
		if code != "TASK_NOT_FOUND" || f.runCalls != 0 || f.privilegeCalls != 0 {
			t.Fatalf("%s reached transport: %#v", name, got)
		}
	}
	got := invoke("build")
	if got["ok"] != true || f.runCalls != 1 || f.lastCommand != "'go' 'build' './...'" || f.lastTimeout != 45*time.Second {
		t.Fatalf("valid task failed: %#v", got)
	}
	got = invoke("damaged")
	if code, _ := invokeError(t, got); code != "INVALID_TASK_DEFINITION" || f.runCalls != 1 || f.privilegeCalls != 1 {
		t.Fatalf("damaged task dispatched: %#v", got)
	}
	var denials int
	if err := c.store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='DENY' AND success=0 AND error_code='INVALID_TASK_DEFINITION'").Scan(&denials); err != nil || denials != 1 {
		t.Fatalf("invalid definition not recorded: %d %v", denials, err)
	}
	if _, err := c.store.DB().Exec("UPDATE project_tasks SET argv_json='[broken' WHERE task_name='damaged'"); err != nil {
		t.Fatal(err)
	}
	// Undecodable JSON retains the established fail-closed project scope.
	got = invoke("build")
	if code, _ := invokeError(t, got); code != "CORE_INIT_ERROR" || f.runCalls != 1 {
		t.Fatalf("corrupt project dispatched: %#v", got)
	}
	r := c.RunTask(ctx, "direct-fixture", "test-client", "termux-main", "MCP_Local", "build")
	if r.OK || r.Error.Code != "CORE_INIT_ERROR" || !r.Error.NotStarted || f.runCalls != 1 {
		t.Fatalf("direct corrupt project misreported: %+v", r)
	}
}
