package core

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"mcp-gateway-adapter/internal/policy"
)

func invokeError(t *testing.T, response map[string]any) (string, string) {
	t.Helper()
	raw, ok := response["error"].(map[string]any)
	if !ok {
		t.Fatalf("response has no error: %#v", response)
	}
	code, _ := raw["code"].(string)
	message, _ := raw["message"].(string)
	return code, message
}

func TestInvokeFailsClosedForUnknownAnonymousAndNoGrant(t *testing.T) {
	c, _, db := seededRemoteCore(t)
	ctx := context.Background()

	unknown := c.Invoke(ctx, Invocation{ClientID: "local"}, "no_such_tool", nil)
	code, message := invokeError(t, unknown)
	if code != "TOOL_NOT_ALLOWED" || message != "Tool 'no_such_tool' is not in the allowlisted gateway tools" {
		t.Fatalf("unknown=%#v", unknown)
	}

	anonymous := c.Invoke(ctx, Invocation{ClientID: "NONE"}, "read_file", map[string]any{
		"target": "t", "project": "p", "relative_path": "a.txt",
	})
	code, message = invokeError(t, anonymous)
	if code != "TOOL_NOT_ALLOWED" || !strings.HasPrefix(message, "ANONYMOUS_CLIENT_DENIED:") {
		t.Fatalf("anonymous=%#v", anonymous)
	}

	if _, err := db.Exec("INSERT INTO ai_clients(id,display_name,enabled) VALUES ('nogrant','No Grant',1)"); err != nil {
		t.Fatal(err)
	}
	noGrant := c.Invoke(ctx, Invocation{ClientID: "nogrant"}, "read_file", map[string]any{
		"target": "t", "project": "p", "relative_path": "a.txt",
	})
	code, message = invokeError(t, noGrant)
	if code != "TOOL_NOT_ALLOWED" || !strings.HasPrefix(message, "TOOL_NOT_ALLOWED: Client 'nogrant' has no active grants") {
		t.Fatalf("noGrant=%#v", noGrant)
	}
}

func TestInvokeAuthorizationPrecedesArgumentValidation(t *testing.T) {
	c, _, db := seededRemoteCore(t)
	ctx := context.Background()
	if _, err := db.Exec("INSERT INTO ai_clients(id,display_name,enabled) VALUES ('nogrant','No Grant',1)"); err != nil {
		t.Fatal(err)
	}

	noGrant := c.Invoke(ctx, Invocation{ClientID: "nogrant"}, "file_stat", map[string]any{
		"target": "t", "project": "p",
	})
	code, _ := invokeError(t, noGrant)
	if code != "TOOL_NOT_ALLOWED" {
		t.Fatalf("authorization must precede args: %#v", noGrant)
	}

	authorized := c.Invoke(ctx, Invocation{ClientID: "client"}, "file_stat", map[string]any{
		"target": "t", "project": "p",
	})
	code, message := invokeError(t, authorized)
	if code != "INVALID_ARGUMENTS" ||
		message != "Missing or invalid required arguments: 'target', 'project', and 'relative_path' are required" {
		t.Fatalf("authorized invalid args=%#v", authorized)
	}
	if _, exists := authorized["duration_ms"]; exists {
		t.Fatalf("bridge-level INVALID_ARGUMENTS must not include duration_ms: %#v", authorized)
	}
}

func TestInvokePreservesBridgeAndOperationalKillSwitchPrecedence(t *testing.T) {
	c, _, _ := seededRemoteCore(t)
	ctx := context.Background()
	if err := c.store.SetSetting(ctx, "gateway_enabled", "false"); err != nil {
		t.Fatal(err)
	}

	nonLocal := c.Invoke(ctx, Invocation{ClientID: "client"}, "read_file", map[string]any{
		"target": "t", "project": "p", "relative_path": "a.txt",
	})
	code, message := invokeError(t, nonLocal)
	if code != "TOOL_NOT_ALLOWED" || message != "GATEWAY_DISABLED: Global kill switch is active" {
		t.Fatalf("nonlocal disabled=%#v", nonLocal)
	}

	local := c.Invoke(ctx, Invocation{ClientID: "local"}, "read_file", map[string]any{
		"target": "t", "project": "p", "relative_path": "a.txt",
	})
	code, message = invokeError(t, local)
	if code != "GATEWAY_DISABLED" || message != "Gateway operations are disabled by administrator kill switch" {
		t.Fatalf("local disabled=%#v", local)
	}

	health := c.Invoke(ctx, Invocation{ClientID: "local"}, "health", nil)
	if health["ok"] != true {
		t.Fatalf("health should remain available: %#v", health)
	}
	result := health["result"].(map[string]any)
	if result["gateway_status"] != "disabled" {
		t.Fatalf("health status=%#v", result)
	}

	targets := c.Invoke(ctx, Invocation{ClientID: "local"}, "list_targets", nil)
	if targets["ok"] != true {
		t.Fatalf("list_targets should preserve current trusted behavior: %#v", targets)
	}
}

func TestInvokeTargetStatusDispatchAndArgumentValidation(t *testing.T) {
	c, _, _ := seededRemoteCore(t)
	ctx := context.Background()

	got := c.Invoke(ctx, Invocation{ClientID: "client"}, "target_status", map[string]any{"target": "t"})
	if got["ok"] != true {
		t.Fatalf("target_status invoke=%#v", got)
	}
	result, ok := got["result"].(map[string]any)
	if !ok || result["reachable"] != true || result["remote_hostname"] != "remote-box" {
		t.Fatalf("target_status result=%#v", got["result"])
	}

	missing := c.Invoke(ctx, Invocation{ClientID: "client"}, "target_status", map[string]any{})
	code, message := invokeError(t, missing)
	if code != "INVALID_ARGUMENTS" || message != "Missing or invalid required argument 'target'" {
		t.Fatalf("target_status invalid args=%#v", missing)
	}
}

func TestInvokeSearchRecordsBestEffortAudit(t *testing.T) {
	c, _, db := seededRemoteCore(t)
	ctx := context.Background()

	response := c.Invoke(ctx, Invocation{ClientID: "client", RequestID: "req-search"}, "search", map[string]any{
		"target": "t", "project": "p", "pattern": "needle", "relative_path": "sub",
	})
	if response["ok"] != true {
		t.Fatalf("search=%#v", response)
	}

	var actor, action, targetID, projectID, detail string
	var success int
	if err := db.QueryRow(
		"SELECT actor,action,target_id,project_id,success,detail FROM activity WHERE action='SEARCH' ORDER BY id DESC LIMIT 1",
	).Scan(&actor, &action, &targetID, &projectID, &success, &detail); err != nil {
		t.Fatal(err)
	}
	if actor != "client" || action != "SEARCH" || targetID != "t" || projectID != "p" || success != 1 {
		t.Fatalf("audit actor=%q action=%q target=%q project=%q success=%d", actor, action, targetID, projectID, success)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(detail), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["pattern"] != nil || decoded["count"] != float64(2) || decoded["request_id"] != "req-search" {
		t.Fatalf("audit detail=%#v", decoded)
	}
}

func TestInvokeAll21ToolsCatalogHandled(t *testing.T) {
	c, _, _ := seededRemoteCore(t)
	ctx := context.Background()
	tmpDest := filepath.Join(t.TempDir(), "dest.txt")

	// Every single tool in the 21-tool catalog must be recognized and dispatched by Invoke (never TOOL_NOT_IMPLEMENTED)
	for toolName := range policy.ToolCapabilities {
		resp := c.Invoke(ctx, Invocation{ClientID: "local"}, toolName, map[string]any{
			"target": "t", "project": "p", "relative_path": "a.txt", "path": "a.txt",
			"content": "test", "command": "echo 1", "task": "check", "pattern": "x",
			"source_path": "a.txt", "dest_path": tmpDest, "confirm": true,
		})
		if rawErr, ok := resp["error"].(map[string]any); ok {
			if code, _ := rawErr["code"].(string); code == "TOOL_NOT_IMPLEMENTED" {
				t.Fatalf("tool %s returned TOOL_NOT_IMPLEMENTED: %#v", toolName, resp)
			}
		}
	}
}

func TestInvokeUnimplementedToolFailsClosed(t *testing.T) {
	c, _, _ := seededRemoteCore(t)
	policy.ToolCapabilities["dummy_unimplemented_tool"] = []string{"*"}
	defer delete(policy.ToolCapabilities, "dummy_unimplemented_tool")

	response := c.Invoke(context.Background(), Invocation{ClientID: "local"}, "dummy_unimplemented_tool", map[string]any{})
	code, _ := invokeError(t, response)
	if code != "TOOL_NOT_IMPLEMENTED" {
		t.Fatalf("unported tool=%#v", response)
	}
}

func TestInvokeIsolatesUnrelatedProjectTaskCorruption(t *testing.T) {
	c, fake, db := seededRemoteCore(t)
	ctx := context.Background()
	if _, err := db.Exec(`INSERT INTO projects(id,target_id,display_name,root,read_enabled,write_enabled,enabled) VALUES ('broken','t','Broken','/srv/broken',1,0,1);
        INSERT INTO project_tasks(target_id,project_id,task_name,argv_json,timeout,enabled) VALUES ('t','broken','damaged','{',30,1);`); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		tool string
		args map[string]any
	}{
		{"target_status", map[string]any{"target": "t"}},
		{"read_file", map[string]any{"target": "t", "project": "p", "relative_path": "a.txt"}},
	} {
		for _, actor := range []string{"client", "local"} {
			if got := c.Invoke(ctx, Invocation{ClientID: actor}, tc.tool, tc.args); got["ok"] != true {
				t.Errorf("healthy %s (%s) failed: %#v", tc.tool, actor, got)
			}
		}
	}
	if fake.lastReadLimit == 0 {
		t.Error("healthy project never reached transport")
	}
	fake.lastReadLimit = 0
	// The Project record is valid even when an unrelated Task cannot
	// be decoded. A scoped file read does not depend on that definition.
	brokenRead := c.Invoke(ctx, Invocation{ClientID: "client"}, "read_file", map[string]any{"target": "t", "project": "broken", "relative_path": "a.txt"})
	if brokenRead["ok"] != true || fake.lastReadLimit == 0 {
		t.Fatalf("independent read blocked: %#v", brokenRead)
	}
	fake.lastReadLimit = 0
	missingRead := c.Invoke(ctx, Invocation{ClientID: "client"}, "read_file", map[string]any{"target": "t", "project": "missing", "relative_path": "a.txt"})
	if missingRead["ok"] == true || fake.lastReadLimit != 0 {
		t.Fatalf("invalid scope reached transport: %#v", missingRead)
	}
	if _, err := c.store.GetTarget(ctx, "t", false); err == nil {
		t.Fatal("full inventory concealed corrupt task")
	}
	if _, err := db.Exec("UPDATE projects SET enabled=0 WHERE target_id='t' AND id='p'"); err != nil {
		t.Fatal(err)
	}
	denied := c.Invoke(ctx, Invocation{ClientID: "client"}, "read_file", map[string]any{"target": "t", "project": "p", "relative_path": "a.txt"})
	if code, message := invokeError(t, denied); code != "TOOL_NOT_ALLOWED" || !strings.HasPrefix(message, "PROJECT_DISABLED:") || fake.lastReadLimit != 0 {
		t.Fatalf("disabled project: %#v", denied)
	}
	if _, err := db.Exec("UPDATE projects SET enabled=1 WHERE target_id='t' AND id='p'; UPDATE grants SET enabled=0 WHERE client_id='client'"); err != nil {
		t.Fatal(err)
	}
	denied = c.Invoke(ctx, Invocation{ClientID: "client"}, "read_file", map[string]any{"target": "t", "project": "p", "relative_path": "a.txt"})
	if code, _ := invokeError(t, denied); code != "TOOL_NOT_ALLOWED" || fake.lastReadLimit != 0 {
		t.Fatalf("missing grant: %#v", denied)
	}
	if _, err := db.Exec("UPDATE grants SET enabled=1 WHERE client_id='client'"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE targets SET enabled=0 WHERE id='t'"); err != nil {
		t.Fatal(err)
	}
	got := c.Invoke(ctx, Invocation{ClientID: "client"}, "read_file", map[string]any{"target": "t", "project": "p", "relative_path": "a.txt"})
	code, message := invokeError(t, got)
	if code != "TOOL_NOT_ALLOWED" || !strings.HasPrefix(message, "TARGET_DISABLED:") || fake.lastReadLimit != 0 {
		t.Fatalf("disabled scope: %#v", got)
	}
}

func TestInvokeAuthorizationDistinguishesRegistryFailureAndCancellation(t *testing.T) {
	for _, tc := range []struct {
		name, sql    string
		cancel       bool
		code, action string
	}{
		{"client-registry-failure", "ALTER TABLE ai_clients RENAME TO unavailable_clients", false, "CORE_INIT_ERROR", "check_readiness"},
		{"target-registry-failure", "ALTER TABLE targets RENAME TO unavailable_targets", false, "CORE_INIT_ERROR", "check_readiness"},
		{"project-registry-failure", "ALTER TABLE projects RENAME TO unavailable_projects", false, "CORE_INIT_ERROR", "check_readiness"},
		{"task-json-corrupt", "INSERT INTO project_tasks(target_id,project_id,task_name,argv_json,timeout,enabled) VALUES ('t','p','bad','{',30,1)", false, "CORE_INIT_ERROR", "check_readiness"},
		{"cancelled-client", "", true, "REQUEST_CANCELLED", "review_cancellation"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, remote, db := seededRemoteCore(t)
			if tc.sql != "" {
				if _, err := db.Exec(tc.sql); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.cancel {
				cancel()
			}
			tool := "read_file"
			args := map[string]any{"target": "t", "project": "p", "relative_path": "a.txt"}
			if tc.name == "task-json-corrupt" {
				// A task-dependent request must still fail closed on corrupt
				// Task storage; independent file reads have their own test.
				if _, err := db.Exec("INSERT INTO grants(client_id,target_id,project_id,capability,enabled) VALUES ('client','t','p','tasks',1)"); err != nil {
					t.Fatal(err)
				}
				tool = "run_task"
				args = map[string]any{"target": "t", "project": "p", "task": "bad"}
			}
			got := c.Invoke(ctx, Invocation{ClientID: "client", RequestID: "req-fixture"}, tool, args)
			code, msg := invokeError(t, got)
			recovery := got["error"].(map[string]any)["recovery"].(map[string]any)
			if code != tc.code || recovery["action"] != tc.action || recovery["operation_state"] != "not_started" || got["request_id"] != "req-fixture" || remote.lastReadLimit != 0 || remote.lastCanonicalCandidate != "" || strings.Contains(msg, "unavailable_clients") || strings.Contains(msg, "no such table") {
				t.Errorf("incorrect error or dispatch: %#v read=%d", got, remote.lastReadLimit)
			}
			if len(c.invocationSlots) != 0 {
				t.Fatal("authorization failure leaked admission slot")
			}
		})
	}
}
