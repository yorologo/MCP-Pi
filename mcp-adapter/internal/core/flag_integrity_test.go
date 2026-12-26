package core

import (
	"context"
	"testing"
)

func TestMalformedStoredFlagsBlockActualInvocation(t *testing.T) {
	for _, tc := range []struct{ table, sql string }{
		{"grant", "UPDATE grants SET enabled=CAST('1' AS BLOB) WHERE capability='write'"},
		{"project-write", "UPDATE projects SET write_enabled=CAST('1' AS BLOB) WHERE id='mock-proj'"},
		{"target", "UPDATE targets SET enabled=CAST('1' AS BLOB) WHERE id='mock-target'"},
	} {
		t.Run(tc.table, func(t *testing.T) {
			c, f, db := seededMutationCore(t)
			if _, err := db.Exec(tc.sql); err != nil {
				t.Fatal(err)
			}
			got := c.Invoke(context.Background(), Invocation{ClientID: "client", RequestID: "fixture"}, "write_file", map[string]any{"target": "mock-target", "project": "mock-proj", "path": "new.txt", "content": "fixture", "create": true})
			if got["ok"] == true || f.writeCalls != 0 {
				t.Errorf("malformed flag allowed write: ok=%v calls=%d", got["ok"], f.writeCalls)
			}
		})
	}
	c, f, ctx := seededExecutionCore(t)
	if _, err := c.store.DB().Exec("UPDATE project_tasks SET enabled=CAST('1' AS BLOB) WHERE task_name='build'; INSERT INTO grants(client_id,target_id,project_id,capability,enabled) VALUES ('test-client','termux-main','MCP_Local','tasks',1)"); err != nil {
		t.Fatal(err)
	}
	got := c.Invoke(ctx, Invocation{ClientID: "test-client", RequestID: "fixture"}, "run_task", map[string]any{"target": "termux-main", "project": "MCP_Local", "task": "build"})
	if got["ok"] == true || f.runCalls != 0 {
		t.Errorf("malformed task flag allowed dispatch: ok=%v calls=%d", got["ok"], f.runCalls)
	}
}
