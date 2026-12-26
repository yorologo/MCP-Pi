package core

import (
	"context"
	"testing"
)

func expectInvalidShape(t *testing.T, got map[string]any, name string) {
	t.Helper()
	detail, ok := got["error"].(map[string]any)
	recovery, _ := detail["recovery"].(map[string]any)
	if got["ok"] != false || !ok || detail["code"] != "INVALID_ARGUMENTS" || recovery["operation_state"] != "not_started" || got["request_id"] != name {
		t.Errorf("malformed argument reached dispatch or wrong envelope: ok=%v error=%v request=%v", got["ok"], detail, got["request_id"])
	}
}

func TestInvokeMutationOptionalArgumentShapes(t *testing.T) {
	for _, tc := range []struct {
		name, tool string
		extras     map[string]any
	}{
		{"dry-run-null", "write_file", map[string]any{"create": true, "dry_run": nil}},
		{"dry-run-empty", "write_file", map[string]any{"create": true, "dry_run": []any{}}},
		{"dry-run-text", "write_file", map[string]any{"create": true, "dry_run": "false"}},
		{"create-text", "write_file", map[string]any{"create": "false"}},
		{"hash-object", "write_file", map[string]any{"create": true, "expected_sha256": map[string]any{}}},
		{"primary-malformed", "write_file", map[string]any{"create": true, "relative_path": 123}},
		{"path-conflict", "write_file", map[string]any{"create": true, "relative_path": "other.txt"}},
		{"parents-text", "mkdir", map[string]any{"parents": "false"}},
		{"parents-null", "mkdir", map[string]any{"parents": nil}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, f, db := seededMutationCore(t)
			args := map[string]any{"target": "mock-target", "project": "mock-proj", "path": "new.txt", "content": "fixture"}
			for k, v := range tc.extras {
				args[k] = v
			}
			got := c.Invoke(context.Background(), Invocation{ClientID: "client", RequestID: tc.name}, tc.tool, args)
			expectInvalidShape(t, got, tc.name)
			var count int
			if err := db.QueryRow("SELECT COUNT(*) FROM activity WHERE action IN ('WRITE_ATTEMPT','WRITE','DRY_RUN','MKDIR')").Scan(&count); err != nil {
				t.Fatal(err)
			}
			if f.writeCalls != 0 || f.lastCanonicalCandidate != "" || count != 0 {
				t.Errorf("remote evidence or mutation audit created: writes=%d canonical=%q activity=%d", f.writeCalls, f.lastCanonicalCandidate, count)
			}
		})
	}
}
func TestInvokeReadAndExecutionOptionalArgumentShapes(t *testing.T) {
	for _, tc := range []struct {
		name, key string
		value     any
	}{
		{"search-path-number", "relative_path", 12},
		{"search-path-null", "relative_path", nil},
		{"search-alias-object", "path", map[string]any{}},
		{"search-regex-text", "is_regex", "false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, f, _ := seededRemoteCore(t)
			args := map[string]any{"target": "t", "project": "p", "pattern": "needle", tc.key: tc.value}
			got := c.Invoke(context.Background(), Invocation{ClientID: "client", RequestID: tc.name}, "search", args)
			expectInvalidShape(t, got, tc.name)
			if f.lastCanonicalCandidate != "" {
				t.Errorf("search touched remote path %q", f.lastCanonicalCandidate)
			}
		})
	}
	for _, tc := range []struct {
		name, key string
		value     any
	}{
		{"cwd-number", "cwd", 7},
		{"stdin-object", "stdin", map[string]any{}},
		{"privilege-bool", "privilege", true},
		{"env-list", "env", []any{}},
		{"env-nonstring", "env", map[string]any{"FIXTURE": true}},
		{"env-null", "env", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, f, ctx := seededExecutionCore(t)
			got := c.Invoke(ctx, Invocation{ClientID: "test-client", RequestID: tc.name}, "run_command", map[string]any{"target": "termux-main", "project": "MCP_Local", "command": "fixture", tc.key: tc.value})
			expectInvalidShape(t, got, tc.name)
			if f.runCalls != 0 || f.privilegeCalls != 0 || f.lastCanonicalCandidate != "" {
				t.Errorf("execution reached fake remote: calls=%d probes=%d path=%q", f.runCalls, f.privilegeCalls, f.lastCanonicalCandidate)
			}
		})
	}
}

func TestInvokeOptionalArgumentValidControls(t *testing.T) {
	c, f, _ := seededMutationCore(t)
	args := map[string]any{"target": "mock-target", "project": "mock-proj", "path": "new.txt", "relative_path": "new.txt", "content": "fixture", "create": true, "dry_run": true}
	inv := Invocation{ClientID: "client", RequestID: "valid-preview"}
	if got := c.Invoke(context.Background(), inv, "write_file", args); got["ok"] != true || got["result"].(map[string]any)["dry_run"] != true || f.writeCalls != 0 {
		t.Fatalf("valid dry run changed semantics: %v", got)
	}
	args["dry_run"] = false
	if got := c.Invoke(context.Background(), inv, "write_file", args); got["ok"] != true || f.writeCalls != 1 {
		t.Fatalf("explicit non-preview did not dispatch: %v", got)
	}
	read, _, _ := seededRemoteCore(t)
	for _, args := range []map[string]any{
		{"target": "t", "project": "p", "pattern": "needle"},
		{"target": "t", "project": "p", "pattern": "needle", "path": "sub", "is_regex": false},
		{"target": "t", "project": "p", "pattern": "needle", "relative_path": "sub", "path": "sub", "is_regex": true},
	} {
		if got := read.Invoke(context.Background(), Invocation{ClientID: "client"}, "search", args); got["ok"] != true {
			t.Fatalf("valid search rejected: %v", got)
		}
	}
	exec, fixture, ctx := seededExecutionCore(t)
	got := exec.Invoke(ctx, Invocation{ClientID: "test-client"}, "run_command", map[string]any{"target": "termux-main", "project": "MCP_Local", "command": "fixture", "stdin": "", "cwd": ".", "privilege": "standard", "env": map[string]any{"FIXTURE": "false"}})
	if got["ok"] != true || fixture.runCalls != 1 || fixture.lastEnv["FIXTURE"] != "false" {
		t.Fatalf("valid execution args rejected or changed: %v", got)
	}
}
func TestInvokeDoctorRejectsMalformedOptionalBooleans(t *testing.T) {
	c, _, _ := seededRemoteCore(t)
	for _, key := range []string{"check_targets", "verbose"} {
		got := c.Invoke(context.Background(), Invocation{ClientID: "local", RequestID: key}, "gateway_doctor", map[string]any{key: "false"})
		expectInvalidShape(t, got, key)
	}
}
