package core

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"mcp-gateway-adapter/internal/registry"
)

func TestInvokeWindowsTaskUsesNativeArgvCommand(t *testing.T) {
	c, f, ctx := seededExecutionCore(t)
	if _, err := c.store.DB().Exec(`UPDATE targets SET platform='windows' WHERE id='termux-main';
 UPDATE projects SET root='C:\fixture root' WHERE target_id='termux-main';
 INSERT INTO grants(client_id,target_id,project_id,capability,enabled) VALUES ('test-client','termux-main','MCP_Local','tasks',1)`); err != nil {
		t.Fatal(err)
	}
	if err := c.store.UpdateTask(ctx, "termux-main", "MCP_Local", "build", registry.Task{Argv: []string{`C:\program files\fixture.exe`, "two words", `literal & %PATH% ! ^ |`, `quote"tail\`}, Timeout: 45, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	got := c.Invoke(ctx, Invocation{ClientID: "test-client", RequestID: "fixture-task"}, "run_task", map[string]any{"target": "termux-main", "project": "MCP_Local", "task": "build"})
	if got["ok"] != true || f.runCalls != 1 {
		t.Fatalf("task failed: %#v", got)
	}
	if !strings.HasPrefix(f.lastCommand, "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand ") || f.lastCWD != "" {
		t.Fatalf("not native argv dispatch: command=%q cwd=%q", f.lastCommand, f.lastCWD)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.Fields(f.lastCommand)[5])
	if err != nil || len(raw)%2 != 0 {
		t.Fatal("bad encoding")
	}
	u := make([]uint16, len(raw)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(raw[2*i:])
	}
	script := string(utf16.Decode(u))
	if !strings.Contains(script, "ProcessStartInfo") || !strings.Contains(script, "UseShellExecute=$false") || !strings.Contains(script, `C:\fixture root`) || strings.Contains(script, "cmd.exe /d") {
		t.Errorf("unexpected script: %s", script)
	}
}

type escapedTaskRootRemote struct{ *executionFakeRemote }

func (f *escapedTaskRootRemote) ResolveCanonicalPath(_ context.Context, _ registry.Target, _ string, _ time.Duration) (string, error) {
	return "/outside/fixture", nil
}

func TestRunTaskRejectsEscapedProjectRoot(t *testing.T) {
	c, f, ctx := seededExecutionCore(t)
	c = NewWithRemote(c.store, c.config, &escapedTaskRootRemote{f})
	r := c.RunTask(ctx, "req-fixture", "test-client", "termux-main", "MCP_Local", "build")
	if r.OK || r.Error.Code != "PATH_OUTSIDE_ALLOWED_ROOT" || !r.Error.NotStarted || f.runCalls != 0 || f.privilegeCalls != 0 {
		t.Fatalf("escaped root dispatched: %+v run=%d privilege=%d", r, f.runCalls, f.privilegeCalls)
	}
	if strings.Contains(r.Error.Message, "/outside") {
		t.Error("external canonical path leaked")
	}
	var intents, denials int
	if err := c.store.DB().QueryRow("SELECT count(CASE WHEN action='RUN_TASK_ATTEMPT' THEN 1 END),count(CASE WHEN action='DENY' AND error_code='PATH_OUTSIDE_ALLOWED_ROOT' AND success=0 THEN 1 END) FROM activity").Scan(&intents, &denials); err != nil || intents != 0 || denials != 1 {
		t.Errorf("audit intent=%d deny=%d err=%v", intents, denials, err)
	}

}

func TestWindowsScriptTaskRejectedBeforePrivilegeOrDispatch(t *testing.T) {
	c, f, ctx := seededExecutionCore(t)
	if _, err := c.store.DB().Exec(`UPDATE targets SET platform='windows' WHERE id='termux-main'; UPDATE projects SET root='C:\fixture' WHERE target_id='termux-main'`); err != nil {
		t.Fatal(err)
	}
	if err := c.store.UpdateTask(ctx, "termux-main", "MCP_Local", "build", registry.Task{Argv: []string{"build.cmd", "test"}, Timeout: 45, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	r := c.RunTask(ctx, "fixture-script", "test-client", "termux-main", "MCP_Local", "build")
	if r.OK || r.Error.Code != "INVALID_TASK_DEFINITION" || !r.Error.NotStarted || f.runCalls != 0 || f.privilegeCalls != 0 {
		t.Fatalf("unsupported script dispatched: %+v", r)
	}
	var intents, denials int
	if err := c.store.DB().QueryRow("SELECT count(CASE WHEN action='RUN_TASK_ATTEMPT' THEN 1 END),count(CASE WHEN action='DENY' AND error_code='INVALID_TASK_DEFINITION' AND success=0 THEN 1 END) FROM activity").Scan(&intents, &denials); err != nil || intents != 0 || denials != 1 {
		t.Errorf("audit intent=%d deny=%d err=%v", intents, denials, err)
	}
}
