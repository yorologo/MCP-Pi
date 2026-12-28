package core

import (
	"context"
	"fmt"
	"testing"

	"mcp-gateway-adapter/internal/policy"
)

func TestIndependentProjectOperationsDoNotHydrateDamagedTasks(t *testing.T) {
	for _, damage := range []string{"argv", "flag"} {
		t.Run(damage, func(t *testing.T) {
			c, f, db := seededMutationCore(t)
			if _, e := db.Exec("INSERT INTO grants(client_id,target_id,project_id,capability,enabled) VALUES ('client','mock-target','mock-proj','read',1)"); e != nil {
				t.Fatal(e)
			}
			if _, e := db.Exec("INSERT INTO project_tasks(target_id,project_id,task_name,argv_json,timeout,enabled) VALUES ('mock-target','mock-proj','unused','[\"echo\"]',30,0)"); e != nil {
				t.Fatal(e)
			}
			stmt := "UPDATE project_tasks SET argv_json='[broken' WHERE task_name='unused'"
			if damage == "flag" {
				stmt = "UPDATE project_tasks SET enabled=CAST('0' AS BLOB) WHERE task_name='unused'"
			}
			if _, e := db.Exec(stmt); e != nil {
				t.Fatal(e)
			}
			for _, tool := range []string{"list_directory", "file_stat", "read_file", "git_status", "search", "write_file", "append_file", "delete_file", "copy_file", "move_file", "mkdir"} {
				t.Run(tool, func(t *testing.T) {
					path := "existing.txt"
					if tool == "write_file" {
						path = "new.txt"
					} else if tool == "list_directory" || tool == "search" {
						path = "."
					} else if tool == "mkdir" {
						path = "newdir"
					}
					got := c.Invoke(context.Background(), Invocation{ClientID: "client", RequestID: "fixture"}, tool, map[string]any{"target": "mock-target", "project": "mock-proj", "relative_path": path, "content": "fixture", "create": true, "source_path": "existing.txt", "dest_path": "new.txt", "pattern": "needle"})
					if got["ok"] != true {
						t.Fatalf("independent tool blocked by unused Task: %+v", got)
					}
				})
			}
			if f.writeCalls != 1 {
				t.Errorf("expected one actual fixture write; got %d", f.writeCalls)
			}
		})
	}
}

func TestIndependentTrustedCommandDoesNotHydrateDamagedTasks(t *testing.T) {
	c, f, ctx := seededExecutionCore(t)
	if _, e := c.store.DB().Exec("INSERT INTO project_tasks(target_id,project_id,task_name,argv_json,timeout,enabled) VALUES ('termux-main','MCP_Local','unused','[broken',30,0)"); e != nil {
		t.Fatal(e)
	}
	got := c.Invoke(ctx, Invocation{ClientID: "test-client", RequestID: "fixture"}, "run_command", map[string]any{"target": "termux-main", "project": "MCP_Local", "command": "echo fixture"})
	if got["ok"] != true || f.runCalls != 1 {
		t.Fatalf("independent shell blocked: %+v calls=%d", got, f.runCalls)
	}
}

func BenchmarkIndependentProjectAuthorizationWithTaskInventory(b *testing.B) {
	c, _, ctx := seededExecutionCore(b)
	db := c.store.DB()
	if _, e := db.Exec("INSERT INTO grants(client_id,target_id,project_id,capability,enabled) VALUES ('test-client','termux-main','MCP_Local','read',1)"); e != nil {
		b.Fatal(e)
	}
	for i := 0; i < 250; i++ {
		if _, e := db.Exec("INSERT INTO project_tasks(target_id,project_id,task_name,argv_json,timeout,enabled) VALUES ('termux-main','MCP_Local',?,'[\"echo\",\"fixture\"]',30,1)", fmt.Sprintf("fixture-%03d", i)); e != nil {
			b.Fatal(e)
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		d, e := c.Authorize(ctx, "test-client", "termux-main", "MCP_Local", "read_file", false)
		if e != nil || !d.Allowed {
			b.Fatalf("authorization=%+v err=%v", d, e)
		}
	}
}

func TestIndependentToolAccessAndRequiredGatesWithDamagedTask(t *testing.T) {
	for _, tc := range []struct{ name, sql, tool string }{
		{"revoked_grant", "UPDATE grants SET enabled=0 WHERE capability='read'", "read_file"},
		{"malformed_grant", "UPDATE grants SET enabled=CAST('1' AS BLOB) WHERE capability='read'", "read_file"},
		{"disabled_project_read", "UPDATE projects SET read_enabled=0 WHERE id='mock-proj'", "read_file"},
		{"invalid_project_read", "UPDATE projects SET read_enabled=CAST('1' AS BLOB) WHERE id='mock-proj'", "read_file"},
		{"disabled_project", "UPDATE projects SET enabled=0 WHERE id='mock-proj'", "read_file"},
		{"disabled_target", "UPDATE targets SET enabled=0 WHERE id='mock-target'", "read_file"},
		{"disabled_gateway", "UPDATE settings SET value='false' WHERE key='gateway_enabled'", "read_file"},
		{"disabled_writes", "UPDATE settings SET value='false' WHERE key='writes_enabled'", "write_file"},
		{"disabled_project_write", "UPDATE projects SET write_enabled=0 WHERE id='mock-proj'", "write_file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, f, db := seededMutationCore(t)
			for _, stmt := range []string{
				"INSERT INTO grants(client_id,target_id,project_id,capability,enabled) VALUES ('client','mock-target','mock-proj','read',1)",
				"INSERT INTO project_tasks(target_id,project_id,task_name,argv_json,timeout,enabled) VALUES ('mock-target','mock-proj','unused','[broken',30,0)",
			} {
				if _, e := db.Exec(stmt); e != nil {
					t.Fatal(e)
				}
			}
			ctx := context.Background()
			check, e := c.CheckToolAccess(ctx, "client", "mock-target", "mock-proj", tc.tool, "")
			if e != nil || !check.Allowed {
				t.Fatalf("independent effective access incorrectly blocked: %+v %v", check, e)
			}
			if _, e := db.Exec(tc.sql); e != nil {
				t.Fatal(e)
			}
			check, e = c.CheckToolAccess(ctx, "client", "mock-target", "mock-proj", tc.tool, "")
			if e == nil && check.Allowed {
				t.Fatalf("required gate bypassed: %+v", check)
			}
			got := c.Invoke(ctx, Invocation{ClientID: "client"}, tc.tool, map[string]any{"target": "mock-target", "project": "mock-proj", "relative_path": "new.txt", "content": "fixture", "create": true})
			if got["ok"] == true || f.writeCalls != 0 {
				t.Fatalf("required gate bypassed: %+v", got)
			}
		})
	}
}

func TestIndependentScopeRetainsTaskExecutionContract(t *testing.T) {
	c, f, ctx := seededExecutionCore(t)
	d, scope, e := policy.AuthorizeClientWithScope(ctx, c.store, "test-client", "termux-main", "MCP_Local", "run_command")
	if e != nil || !d.Allowed || scope.Project.ID != "MCP_Local" || len(scope.Project.Tasks) != 0 {
		t.Fatalf("command hydrates tasks: %+v %+v %v", d, scope, e)
	}
	d, scope, e = policy.AuthorizeClientWithScope(ctx, c.store, "test-client", "termux-main", "MCP_Local", "run_task")
	if e != nil || !d.Allowed || !scope.Project.Tasks["build"].Enabled {
		t.Fatalf("task lost definition: %+v %+v %v", d, scope, e)
	}
	if _, e := c.store.DB().Exec("UPDATE project_tasks SET argv_json='[broken' WHERE task_name='build'"); e != nil {
		t.Fatal(e)
	}
	d, _, e = policy.AuthorizeClientWithScope(ctx, c.store, "test-client", "termux-main", "MCP_Local", "run_task")
	if e == nil || d.Allowed {
		t.Fatalf("damaged task falsely authorized: %+v %v", d, e)
	}
	got := c.Invoke(ctx, Invocation{ClientID: "test-client"}, "run_task", map[string]any{"target": "termux-main", "project": "MCP_Local", "task": "build"})
	if got["ok"] == true || f.runCalls != 0 {
		t.Fatalf("damaged task dispatched: %+v", got)
	}
	if _, e := c.store.GetProject(ctx, "termux-main", "MCP_Local", true); e == nil {
		t.Fatal("full detail falsely healthy")
	}
	got = c.Invoke(ctx, Invocation{ClientID: "admin"}, "run_command", map[string]any{"target": "termux-main", "project": "MCP_Local", "command": "echo fixture"})
	if got["ok"] != true || f.runCalls != 1 {
		t.Fatalf("reserved independent command blocked: %+v", got)
	}
	if _, e := c.store.DB().Exec("UPDATE settings SET value='false' WHERE key='shell_enabled'"); e != nil {
		t.Fatal(e)
	}
	got = c.Invoke(ctx, Invocation{ClientID: "admin"}, "run_command", map[string]any{"target": "termux-main", "project": "MCP_Local", "command": "echo fixture"})
	if got["ok"] == true || f.runCalls != 1 {
		t.Fatalf("reserved shell gate bypassed: %+v", got)
	}
}
