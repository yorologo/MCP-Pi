package core

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mcp-gateway-adapter/internal/policy"
	"mcp-gateway-adapter/internal/registry"
	"mcp-gateway-adapter/internal/remote"
)

type executionFakeRemote struct {
	fakeRemote
	lastCommand            string
	lastTimeout            time.Duration
	lastOutputLimit        int
	runCalls               int
	afterRun               func()
	afterPrivilegeProbe    func()
	lastCWD                string
	lastEnv                map[string]string
	facts                  map[string]any
	factsErr               error
	factsCalls             int
	privilegeCalls         int
	verifyPrivilegeBackend bool
	runErr                 error
	runResult              remote.CommandResult
}

func (f *executionFakeRemote) RunCommand(_ context.Context, _ registry.Target, command string, options remote.CommandOptions) (remote.CommandResult, error) {
	f.lastCommand = command
	f.lastTimeout = options.Timeout
	f.lastOutputLimit = options.MaxOutputBytes
	f.runCalls++
	if f.afterRun != nil {
		f.afterRun()
	}
	f.lastCWD = options.CWD
	f.lastEnv = options.Env
	if f.runErr != nil {
		return remote.CommandResult{}, f.runErr
	}
	return f.runResult, nil
}

func (f *executionFakeRemote) ProbeFacts(_ context.Context, _ registry.Target, _ bool, verifyPrivilegeBackend bool, _ time.Duration) (map[string]any, error) {
	f.factsCalls++
	f.verifyPrivilegeBackend = verifyPrivilegeBackend
	if f.factsErr != nil {
		return nil, f.factsErr
	}
	if f.facts != nil {
		return f.facts, nil
	}
	return map[string]any{
		"probe_status": "ok",
		"boot_id":      "boot-test-1",
		"privilege": map[string]any{
			"current_level":              "standard",
			"maximum_level":              "root",
			"backend":                    "shizuku",
			"backend_ready":              true,
			"transport_already_elevated": false,
			"shell_can_elevate":          false,
			"independent_elevator":       nil,
		},
	}, nil
}

func (f *executionFakeRemote) ProbePrivilege(_ context.Context, _ registry.Target, _ bool, verifyPrivilegeBackend bool, _ time.Duration) (map[string]any, error) {
	f.privilegeCalls++
	f.verifyPrivilegeBackend = verifyPrivilegeBackend
	if f.afterPrivilegeProbe != nil {
		f.afterPrivilegeProbe()
	}
	if f.factsErr != nil {
		return nil, f.factsErr
	}
	if f.facts != nil {
		return f.facts, nil
	}
	return map[string]any{
		"probe_status": "ok",
		"boot_id":      "boot-test-1",
		"privilege": map[string]any{
			"current_level":              "standard",
			"maximum_level":              "root",
			"backend":                    "shizuku",
			"backend_ready":              true,
			"transport_already_elevated": false,
			"shell_can_elevate":          false,
			"independent_elevator":       nil,
		},
	}, nil
}

func (f *executionFakeRemote) ResolveCanonicalPath(_ context.Context, _ registry.Target, candidatePath string, _ time.Duration) (string, error) {
	f.lastCanonicalCandidate = candidatePath
	return candidatePath, nil
}

func (f *executionFakeRemote) ListDirectory(_ context.Context, _ registry.Target, _ string, _ int, _ time.Duration) ([]remote.DirectoryEntry, error) {
	return nil, nil
}

func (f *executionFakeRemote) FileStat(_ context.Context, _ registry.Target, _ string, _ time.Duration) (remote.FileStat, error) {
	return remote.FileStat{Exists: true}, nil
}

func (f *executionFakeRemote) ReadFile(_ context.Context, _ registry.Target, _ string, _ int64, _ time.Duration) (string, error) {
	return "", nil
}

func (f *executionFakeRemote) GitStatus(_ context.Context, _ registry.Target, _ string, _ time.Duration) (string, error) {
	return "", nil
}

func (f *executionFakeRemote) Search(_ context.Context, _ registry.Target, _, _, _ string, _ bool, _ int, _ time.Duration) ([]remote.SearchMatch, error) {
	return nil, nil
}

func (f *executionFakeRemote) ProbePath(_ context.Context, _ registry.Target, candidate string, _ time.Duration) (remote.PathProbe, error) {
	return remote.PathProbe{Exists: true, CanonicalPath: candidate}, nil
}

func (f *executionFakeRemote) ResolveSafeDestination(_ context.Context, _ registry.Target, root, candidate string, _ bool, _ time.Duration) (remote.SafeDestination, error) {
	return remote.SafeDestination{DestinationPath: candidate, CanonicalPath: candidate}, nil
}

func (f *executionFakeRemote) WriteFileAtomic(_ context.Context, _ registry.Target, _ string, _ []byte, _ bool, _ string, _ int, _ time.Duration) (remote.AtomicWriteResult, error) {
	return remote.AtomicWriteResult{Created: true}, nil
}

func seededExecutionCore(t testing.TB) (*Core, *executionFakeRemote, context.Context) {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "registry.db")
	if err := registry.MigratePath(ctx, dbPath); err != nil {
		t.Fatal(err)
	}
	db, err := registry.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}

	stmts := []string{
		`INSERT OR REPLACE INTO settings(key, value) VALUES ('gateway_enabled', 'true'), ('shell_enabled', 'true')`,
		`INSERT INTO targets(id, display_name, platform, host, port, user, privilege_policy, enabled)
		 VALUES ('termux-main', 'Termux', 'android', '127.0.0.1', 8022, 'u0_a123', 'never', 1)`,
		`INSERT INTO targets(id, display_name, platform, host, port, user, privilege_policy, enabled)
		 VALUES ('target-elevated', 'Elevated Target', 'android', '127.0.0.1', 8022, 'u0_a123', 'ask_always', 1)`,
		`INSERT INTO projects(id, target_id, display_name, root, read_enabled, write_enabled, enabled)
		 VALUES ('MCP_Local', 'termux-main', 'Local Proj', '/data/local/proj', 1, 1, 1)`,
		`INSERT INTO projects(id, target_id, display_name, root, read_enabled, write_enabled, enabled)
		 VALUES ('MCP_Local', 'target-elevated', 'Elevated Proj', '/data/local/proj', 1, 1, 1)`,
		`INSERT INTO project_tasks(target_id, project_id, task_name, argv_json, timeout, enabled)
		 VALUES ('termux-main', 'MCP_Local', 'build', '["go","build","./..."]', 45, 1)`,
		`INSERT INTO ai_clients(id, display_name, enabled) VALUES ('test-client', 'Test Client', 1)`,
		`INSERT INTO grants(client_id, target_id, project_id, capability, enabled)
		 VALUES ('test-client', 'termux-main', 'MCP_Local', 'target_shell', 1)`,
		`INSERT INTO grants(client_id, target_id, project_id, capability, enabled)
		 VALUES ('test-client', 'target-elevated', 'MCP_Local', 'target_shell', 1)`,
		`INSERT INTO grants(client_id, target_id, project_id, capability, enabled)
        VALUES ('test-client', 'termux-main', 'MCP_Local', 'tasks', 1), ('test-client', 'target-elevated', 'MCP_Local', 'tasks', 1)`,
	}
	for _, s := range stmts {
		if _, err := db.ExecContext(ctx, s); err != nil {
			t.Fatalf("seed db failed: %v", err)
		}
	}

	store := registry.NewStore(db)
	fake := &executionFakeRemote{
		runResult: remote.CommandResult{ExitCode: 0, Stdout: "executed\n", DurationMS: 20},
	}
	core := NewWithRemote(store, Config{
		GatewayVersion:     "1.4.0",
		CoreAPIVersion:     1,
		ToolCatalogVersion: 4,
		MCPProtocol:        "2026-07-28",
	}, fake)

	t.Cleanup(func() { _ = db.Close() })
	return core, fake, ctx
}

func TestStandardRunCommandDoesNotDependOnPrivilegeBackendReadiness(t *testing.T) {
	core, fake, ctx := seededExecutionCore(t)
	fake.facts = map[string]any{
		"probe_status": "ok",
		"privilege": map[string]any{
			"current_level":              "standard",
			"maximum_level":              "elevated",
			"backend":                    "shizuku",
			"backend_ready":              false,
			"transport_already_elevated": false,
			"shell_can_elevate":          true,
			"independent_elevator":       "shizuku",
		},
	}

	check, err := core.CheckRunCommandAccess(ctx, "test-client", "termux-main", "MCP_Local", "standard")
	if err != nil {
		t.Fatal(err)
	}
	if !check.Allowed {
		t.Fatalf("standard access unexpectedly depended on privilege backend: %+v", check)
	}
	if fake.verifyPrivilegeBackend {
		t.Fatal("standard access requested active privilege-backend verification")
	}

	resp := core.RunCommand(ctx, "req-standard", "test-client", "termux-main", "MCP_Local", "pwd", CommandRequest{Privilege: "standard"})
	if !resp.OK {
		t.Fatalf("standard execution unexpectedly failed: %+v", resp)
	}
	if fake.verifyPrivilegeBackend {
		t.Fatal("standard execution requested active privilege-backend verification")
	}
	if fake.factsCalls != 0 {
		t.Fatalf("standard execution used full facts probe %d time(s)", fake.factsCalls)
	}
	if fake.privilegeCalls == 0 {
		t.Fatal("standard execution did not use focused privilege probe")
	}
}

// A Magisk-capable Termux transport can use su even for an ordinary SSH
// command. Standard requests therefore require target_admin without
// automatically running the requested command as root.
func TestMagiskStandardShellRequiresExplicitAdminGrant(t *testing.T) {
	core, fake, ctx := seededExecutionCore(t)
	fake.facts = map[string]any{
		"probe_status": "ok",
		"privilege": map[string]any{
			"current_level": "standard", "maximum_level": "root",
			"backend": "magisk-su", "backend_ready": false,
			"transport_already_elevated": false,
			"shell_can_elevate":          true, "independent_elevator": "magisk-su",
		},
	}
	check, err := core.CheckRunCommandAccess(ctx, "test-client", "termux-main", "MCP_Local", "standard")
	if err != nil {
		t.Fatal(err)
	}
	if check.Allowed || check.Code != "PRIVILEGE_GRANT_REQUIRED" {
		t.Fatalf("standard Magisk capable SSH must require target_admin: %+v", check)
	}
	resp := core.RunCommand(ctx, "req-magisk-deny", "test-client", "termux-main", "MCP_Local", "id", CommandRequest{Privilege: "standard"})
	if resp.OK || resp.Error.Code != "PRIVILEGE_GRANT_REQUIRED" {
		t.Fatalf("Magisk-capable standard command bypassed admin gate: %+v", resp)
	}

	if _, err := core.store.AddGrant(ctx, registry.Grant{
		ClientID: "test-client", TargetID: "termux-main", ProjectID: "MCP_Local",
		Capability: policy.TargetPrivilegeCapability, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := core.store.DB().ExecContext(ctx, "UPDATE targets SET privilege_policy='always_allow' WHERE id='termux-main'"); err != nil {
		t.Fatal(err)
	}
	resp = core.RunCommand(ctx, "req-magisk-standard", "test-client", "termux-main", "MCP_Local", "id", CommandRequest{Privilege: "standard"})
	if !resp.OK {
		t.Fatalf("authorized normal SSH should still work: %+v", resp)
	}
	if fake.lastCommand != "id" {
		t.Fatalf("standard SSH unexpectedly elevated: %q", fake.lastCommand)
	}
}

func TestMagiskRequiredCommandNeedsVerifiedBackendAndUsesSu(t *testing.T) {
	core, fake, ctx := seededExecutionCore(t)
	fake.facts = map[string]any{
		"probe_status": "ok",
		"privilege": map[string]any{
			"current_level": "standard", "maximum_level": "root",
			"backend": "magisk-su", "backend_ready": false,
			"transport_already_elevated": false,
			"shell_can_elevate":          true, "independent_elevator": "magisk-su",
		},
	}
	if _, err := core.store.AddGrant(ctx, registry.Grant{
		ClientID: "test-client", TargetID: "target-elevated", ProjectID: "MCP_Local",
		Capability: policy.TargetPrivilegeCapability, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := core.store.DB().ExecContext(ctx, "UPDATE targets SET privilege_policy='always_allow' WHERE id='target-elevated'"); err != nil {
		t.Fatal(err)
	}

	resp := core.RunCommand(ctx, "req-magisk-notready", "test-client", "target-elevated", "MCP_Local", "id", CommandRequest{Privilege: "required"})
	if resp.OK || resp.Error.Code != "PRIVILEGE_SETUP_REQUIRED" {
		t.Fatalf("unverified Magisk must fail closed: %+v", resp)
	}
	fake.facts["privilege"].(map[string]any)["backend_ready"] = true
	fake.facts["privilege"].(map[string]any)["maximum_level"] = "root"
	resp = core.RunCommand(ctx, "req-magisk-elevated", "test-client", "target-elevated", "MCP_Local", "/system/bin/id -u", CommandRequest{Privilege: "required"})
	if !resp.OK {
		t.Fatalf("verified Magisk command denied: %+v", resp)
	}
	if got, want := fake.lastCommand, "/debug_ramdisk/su -c 'cd / && /system/bin/id -u'"; got != want {
		t.Fatalf("magisk shell=%q want=%q", got, want)
	}
	if fake.lastCWD != "/" || fake.lastEnv != nil || !fake.verifyPrivilegeBackend {
		t.Fatalf("Magisk isolation/capability verification not applied: cwd=%q env=%v verified=%t", fake.lastCWD, fake.lastEnv, fake.verifyPrivilegeBackend)
	}
}

func TestCheckRunCommandAccessUsesPrivilegeGateWithoutConsumingApproval(t *testing.T) {
	core, fake, ctx := seededExecutionCore(t)

	check, err := core.CheckRunCommandAccess(ctx, "test-client", "target-elevated", "MCP_Local", "required")
	if err != nil {
		t.Fatal(err)
	}
	if check.Allowed || check.Code != "PRIVILEGE_GRANT_REQUIRED" {
		t.Fatalf("required privilege without target_admin = %+v", check)
	}

	if _, err := core.store.AddGrant(ctx, registry.Grant{
		ClientID: "test-client", TargetID: "target-elevated", ProjectID: "MCP_Local",
		Capability: policy.TargetPrivilegeCapability, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := core.store.SetPrivilegeApproval(ctx, "target-elevated", "ask_always", "test-client", "MCP_Local", ""); err != nil {
		t.Fatal(err)
	}

	check, err = core.CheckRunCommandAccess(ctx, "test-client", "target-elevated", "MCP_Local", "required")
	if err != nil {
		t.Fatal(err)
	}
	if !check.Allowed {
		t.Fatalf("non-consuming effective access denied: %+v", check)
	}
	if approval, err := core.store.GetPrivilegeApproval(ctx, "target-elevated"); err != nil || approval == nil {
		t.Fatalf("effective access consumed approval: approval=%+v err=%v", approval, err)
	}

	resp := core.RunCommand(ctx, "req-effective-access", "test-client", "target-elevated", "MCP_Local", "id", CommandRequest{Privilege: "required"})
	if !resp.OK {
		t.Fatalf("real execution denied after effective access check: %+v", resp)
	}
	if approval, err := core.store.GetPrivilegeApproval(ctx, "target-elevated"); err != nil || approval != nil {
		t.Fatalf("ask_always approval was not consumed by real execution: approval=%+v err=%v", approval, err)
	}
	if fake.lastCommand == "" {
		t.Fatal("real command was not executed")
	}
}

func TestStandardRunCommandStillGuardsAlreadyElevatedTransport(t *testing.T) {
	core, fake, ctx := seededExecutionCore(t)
	fake.facts = map[string]any{
		"probe_status": "ok",
		"boot_id":      "boot-test-1",
		"privilege": map[string]any{
			"current_level":              "root",
			"maximum_level":              "root",
			"backend":                    "direct",
			"backend_ready":              true,
			"transport_already_elevated": true,
			"shell_can_elevate":          false,
			"independent_elevator":       nil,
		},
	}

	check, err := core.CheckRunCommandAccess(ctx, "test-client", "target-elevated", "MCP_Local", "standard")
	if err != nil {
		t.Fatal(err)
	}
	if check.Allowed || check.Code != "PRIVILEGE_GRANT_REQUIRED" {
		t.Fatalf("already-elevated standard transport should require target_admin: %+v", check)
	}
}

func TestRunCommandBasics(t *testing.T) {
	core, fake, ctx := seededExecutionCore(t)

	// Missing project fails closed instead of guessing an authorization scope.
	resp := core.RunCommand(ctx, "req-project", "test-client", "termux-main", "", "pwd", CommandRequest{})
	if resp.OK || resp.Error.Code != "INVALID_ARGUMENTS" {
		t.Fatalf("expected explicit project requirement, got: %+v", resp)
	}

	// Empty command fails
	resp = core.RunCommand(ctx, "req-1", "test-client", "termux-main", "MCP_Local", "", CommandRequest{})
	if resp.OK || resp.Error.Code != "INVALID_ARGUMENTS" {
		t.Fatalf("expected INVALID_ARGUMENTS, got: %+v", resp)
	}

	// Successful standard run
	resp = core.RunCommand(ctx, "req-2", "test-client", "termux-main", "MCP_Local", "ls -la", CommandRequest{})
	if !resp.OK {
		t.Fatalf("expected OK, got error: %+v", resp.Error)
	}
	if fake.lastCommand != "ls -la" {
		t.Fatalf("unexpected remote command: %s", fake.lastCommand)
	}
	resMap, ok := resp.Result.(map[string]any)
	if !ok {
		t.Fatalf("expected map result, got: %T", resp.Result)
	}
	if resMap["exit_code"] != 0 || resMap["stdout"] != "executed\n" {
		t.Fatalf("unexpected result: %+v", resMap)
	}

	// Shell disabled kill switch
	_ = core.store.SetSetting(ctx, "shell_enabled", "false")
	resp = core.RunCommand(ctx, "req-3", "test-client", "termux-main", "MCP_Local", "ls -la", CommandRequest{})
	if resp.OK || resp.Error.Code != "TARGET_SHELL_DISABLED" {
		t.Fatalf("expected TARGET_SHELL_DISABLED, got: %+v", resp)
	}
}

func TestRunCommandPrivilegeGating(t *testing.T) {
	core, fake, ctx := seededExecutionCore(t)

	// Client has target_shell, but lacks target_admin grant -> denied
	resp := core.RunCommand(ctx, "req-1", "test-client", "target-elevated", "MCP_Local", "id", CommandRequest{
		Privilege: "required",
	})
	if resp.OK || resp.Error.Code != "PRIVILEGE_GRANT_REQUIRED" {
		t.Fatalf("expected PRIVILEGE_GRANT_REQUIRED, got: %+v", resp)
	}

	// Add target_admin grant
	_, err := core.store.DB().ExecContext(ctx, `
INSERT INTO grants(client_id, target_id, project_id, capability, enabled)
VALUES ('test-client', 'target-elevated', 'MCP_Local', 'target_admin', 1)
`)
	if err != nil {
		t.Fatal(err)
	}

	// Target policy is ask_always, but no approval recorded yet -> PRIVILEGE_APPROVAL_REQUIRED
	resp = core.RunCommand(ctx, "req-2", "test-client", "target-elevated", "MCP_Local", "id", CommandRequest{
		Privilege: "required",
	})
	if resp.OK || resp.Error.Code != "PRIVILEGE_APPROVAL_REQUIRED" {
		t.Fatalf("expected PRIVILEGE_APPROVAL_REQUIRED, got: %+v", resp)
	}

	// Set approval
	err = core.store.SetPrivilegeApproval(ctx, "target-elevated", "ask_always", "test-client", "MCP_Local", "")
	if err != nil {
		t.Fatal(err)
	}

	// Now it should succeed and wrap with Shizuku backend ("rish -c ...")
	resp = core.RunCommand(ctx, "req-3", "test-client", "target-elevated", "MCP_Local", "id", CommandRequest{
		Privilege: "required",
	})
	if !resp.OK {
		t.Fatalf("expected OK with approval, got: %+v", resp.Error)
	}
	if fake.lastCWD != "/" {
		t.Fatalf("expected execution CWD=/ for shizuku, got: %s", fake.lastCWD)
	}
	if fake.lastCommand != "rish -c 'cd / && id'" {
		t.Fatalf("expected rish command wrapper, got: %s", fake.lastCommand)
	}

	// Consumed approval: second call fails without new approval
	resp = core.RunCommand(ctx, "req-4", "test-client", "target-elevated", "MCP_Local", "id", CommandRequest{
		Privilege: "required",
	})
	if resp.OK || resp.Error.Code != "PRIVILEGE_APPROVAL_REQUIRED" {
		t.Fatalf("expected PRIVILEGE_APPROVAL_REQUIRED after consumption, got: %+v", resp)
	}
}

func TestRunCommandNonZeroExitIsToolFailure(t *testing.T) {
	core, fake, ctx := seededExecutionCore(t)
	fake.runResult = remote.CommandResult{ExitCode: 7, Stderr: "intentional failure\n", DurationMS: 20}

	resp := core.RunCommand(ctx, "req-exit-7", "test-client", "termux-main", "MCP_Local", "exit 7", CommandRequest{})
	if resp.OK {
		t.Fatalf("non-zero command must be a tool failure: %+v", resp)
	}
	resMap := resp.Result.(map[string]any)
	if resMap["exit_code"] != 7 || resMap["stderr"] != "intentional failure\n" {
		t.Fatalf("non-zero command diagnostics were not preserved: %+v", resMap)
	}
}

func TestRunCommandTimeoutHandling(t *testing.T) {
	core, fake, ctx := seededExecutionCore(t)
	fake.runErr = remote.NewError("SSH_TIMEOUT", "SSH command timed out", -1)

	resp := core.RunCommand(ctx, "req-timeout", "test-client", "termux-main", "MCP_Local", "sleep 100", CommandRequest{})
	if resp.OK {
		t.Fatalf("timeout must return a tool failure: %+v", resp)
	}
	resMap := resp.Result.(map[string]any)
	if resMap["timed_out"] != true || resMap["exit_code"] != 124 {
		t.Fatalf("unexpected timeout result: %+v", resMap)
	}
}

func TestRunTask(t *testing.T) {
	core, fake, ctx := seededExecutionCore(t)

	// Existing task
	resp := core.RunTask(ctx, "req-task-1", "test-client", "termux-main", "MCP_Local", "build")
	if !resp.OK {
		t.Fatalf("expected OK, got: %+v", resp.Error)
	}
	if fake.lastCommand != "'go' 'build' './...'" {
		t.Fatalf("unexpected task command: %s", fake.lastCommand)
	}

	fake.runResult = remote.CommandResult{ExitCode: 2, Stderr: "build failed\n", DurationMS: 20}
	resp = core.RunTask(ctx, "req-task-nonzero", "test-client", "termux-main", "MCP_Local", "build")
	if resp.OK {
		t.Fatalf("non-zero task must be a tool failure: %+v", resp)
	}
	resMap := resp.Result.(map[string]any)
	if resMap["exit_code"] != 2 || resMap["stderr"] != "build failed\n" {
		t.Fatalf("non-zero task diagnostics were not preserved: %+v", resMap)
	}

	// Missing task
	resp = core.RunTask(ctx, "req-task-2", "test-client", "termux-main", "MCP_Local", "nonexistent")
	if resp.OK || resp.Error.Code != "TASK_NOT_FOUND" {
		t.Fatalf("expected TASK_NOT_FOUND, got: %+v", resp)
	}
}

func TestRunTaskPrivilegeGatingOnElevatedTransport(t *testing.T) {
	core, fake, ctx := seededExecutionCore(t)

	if _, err := core.store.DB().ExecContext(ctx, `
INSERT INTO project_tasks(target_id, project_id, task_name, argv_json, timeout, enabled)
VALUES ('target-elevated', 'MCP_Local', 'audit-task', '["id"]', 30, 1);
INSERT INTO grants(client_id, target_id, project_id, capability, enabled)
VALUES ('test-client', 'target-elevated', 'MCP_Local', 'execute', 1);
`); err != nil {
		t.Fatal(err)
	}

	fake.facts = map[string]any{
		"probe_status": "ok",
		"privilege": map[string]any{
			"current_level":              "root",
			"maximum_level":              "root",
			"backend":                    "privileged-ssh",
			"backend_ready":              true,
			"transport_already_elevated": true,
			"shell_can_elevate":          false,
		},
	}

	resp := core.RunTask(ctx, "req-task-elevated-1", "test-client", "target-elevated", "MCP_Local", "audit-task")
	if resp.OK || resp.Error == nil || resp.Error.Code != "PRIVILEGE_GRANT_REQUIRED" {
		t.Fatalf("expected PRIVILEGE_GRANT_REQUIRED, got: %+v", resp)
	}
	if fake.lastCommand != "" {
		t.Fatalf("task executed before target_admin authorization: %q", fake.lastCommand)
	}

	if _, err := core.store.DB().ExecContext(ctx, `
INSERT INTO grants(client_id, target_id, project_id, capability, enabled)
VALUES ('test-client', 'target-elevated', 'MCP_Local', 'target_admin', 1);
`); err != nil {
		t.Fatal(err)
	}

	resp = core.RunTask(ctx, "req-task-elevated-2", "test-client", "target-elevated", "MCP_Local", "audit-task")
	if resp.OK || resp.Error == nil || resp.Error.Code != "PRIVILEGE_APPROVAL_REQUIRED" {
		t.Fatalf("expected PRIVILEGE_APPROVAL_REQUIRED, got: %+v", resp)
	}

	if err := core.store.SetPrivilegeApproval(ctx, "target-elevated", "ask_always", "test-client", "MCP_Local", ""); err != nil {
		t.Fatal(err)
	}
	resp = core.RunTask(ctx, "req-task-elevated-3", "test-client", "target-elevated", "MCP_Local", "audit-task")
	if !resp.OK {
		t.Fatalf("expected authorized elevated task to execute, got: %+v", resp.Error)
	}
	if fake.lastCommand != "'id'" {
		t.Fatalf("unexpected task command: %q", fake.lastCommand)
	}
}

func TestRunTaskFailsClosedWhenPrivilegeProbeUnavailable(t *testing.T) {
	core, fake, ctx := seededExecutionCore(t)
	fake.factsErr = remote.NewError("SSH_TIMEOUT", "probe timed out", -1)

	resp := core.RunTask(ctx, "req-task-probe", "test-client", "termux-main", "MCP_Local", "build")
	if resp.OK || resp.Error == nil || resp.Error.Code != "PRIVILEGE_STATUS_UNAVAILABLE" {
		t.Fatalf("expected PRIVILEGE_STATUS_UNAVAILABLE, got: %+v", resp)
	}
	if fake.lastCommand != "" {
		t.Fatalf("task executed after failed privilege probe: %q", fake.lastCommand)
	}
}

func TestExecutionAuditIsCorrelatedPrivateAndTruthful(t *testing.T) {
	for _, tc := range []struct {
		name, action, code string
		task               bool
		exit               int
		runErr             error
	}{
		{"success", "RUN_COMMAND", "", false, 0, nil},
		{"command nonzero", "RUN_COMMAND", "COMMAND_EXIT_NONZERO", false, 124, nil},
		{"timeout", "RUN_COMMAND", "SSH_TIMEOUT", false, 0, remote.NewError("SSH_TIMEOUT", "private-fixture-error", -1)},
		{"transport", "RUN_COMMAND", "SSH_FAILED", false, 0, remote.NewError("SSH_FAILED", "private-fixture-error", -1)},
		{"unknown error", "RUN_COMMAND", "INTERNAL_ERROR", false, 0, errors.New("private-fixture-error")},
		{"task nonzero", "RUN_TASK", "TASK_EXIT_NONZERO", true, 2, nil},
		{"task timeout", "RUN_TASK", "SSH_TIMEOUT", true, 0, remote.NewError("SSH_TIMEOUT", "private-fixture-error", -1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, f, ctx := seededExecutionCore(t)
			f.runErr = tc.runErr
			f.runResult = remote.CommandResult{ExitCode: tc.exit, Stdout: "private-fixture-output", Stderr: "private-fixture-error"}
			var result Response
			if tc.task {
				result = c.RunTask(ctx, "req-fixture", "test-client", "termux-main", "MCP_Local", "build")
			} else {
				result = c.RunCommand(ctx, "req-fixture", "test-client", "termux-main", "MCP_Local", "private-fixture-command", CommandRequest{CWD: "private-fixture-path", Stdin: "private-fixture-input", Env: map[string]string{"PRIVATE": "private-fixture-env"}})
			}
			if result.OK != (tc.code == "") || (!result.OK && result.Error.Code != tc.code) {
				t.Fatalf("unexpected response %+v", result)
			}
			rows, err := c.store.DB().Query("SELECT action,success,coalesce(error_code,''),detail FROM activity ORDER BY id")
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			n := 0
			for rows.Next() {
				var action, code, detail string
				var success bool
				if err := rows.Scan(&action, &success, &code, &detail); err != nil {
					t.Fatal(err)
				}
				n++
				if strings.Contains(detail, "private-fixture-") || strings.Contains(detail, "'go'") {
					t.Fatal("payload in audit")
				}
				var data map[string]any
				if err := json.Unmarshal([]byte(detail), &data); err != nil {
					t.Fatal(err)
				}
				if data["request_id"] != "req-fixture" {
					t.Fatal("missing correlation")
				}
				if n == 1 && (action != tc.action+"_ATTEMPT" || !success || code != "") {
					t.Fatal("wrong intent")
				}
				if n == 2 {
					if action != tc.action || code != tc.code || success != result.OK {
						t.Fatalf("wrong outcome %s %s %v", action, code, success)
					}
					for _, k := range []string{"resolve_ms", "privilege_ms", "intent_ms", "execution_ms", "timeout_seconds"} {
						if _, ok := data[k].(float64); !ok {
							t.Fatalf("missing timing %s", k)
						}
					}
					if data["timed_out"] != (tc.code == "SSH_TIMEOUT") {
						t.Fatal("timeout misclassified")
					}
				}
			}
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}
			if n != 2 || f.runCalls != 1 {
				t.Fatalf("audit rows=%d execution calls=%d", n, f.runCalls)
			}
		})
	}
}

func TestExecutionAuditRequiredBeforeAndAfterRemoteAction(t *testing.T) {
	for _, action := range []string{"RUN_COMMAND_ATTEMPT", "RUN_COMMAND", "RUN_TASK_ATTEMPT", "RUN_TASK"} {
		t.Run(action, func(t *testing.T) {
			c, f, ctx := seededExecutionCore(t)
			if _, err := c.store.DB().Exec("CREATE TRIGGER reject_audit BEFORE INSERT ON activity WHEN NEW.action='" + action + "' BEGIN SELECT RAISE(ABORT,'unavailable'); END"); err != nil {
				t.Fatal(err)
			}
			var response Response
			if strings.HasPrefix(action, "RUN_TASK") {
				response = c.RunTask(ctx, "req-audit", "test-client", "termux-main", "MCP_Local", "build")
			} else {
				response = c.RunCommand(ctx, "req-audit", "test-client", "termux-main", "MCP_Local", "true", CommandRequest{})
			}
			if response.OK || response.Error.Code != "AUDIT_UNAVAILABLE" {
				t.Fatalf("wrong response %+v", response)
			}
			want := 1
			if strings.HasSuffix(action, "_ATTEMPT") {
				want = 0
			}
			if f.runCalls != want {
				t.Fatalf("execution calls=%d want=%d", f.runCalls, want)
			}
			if want == 1 && !strings.Contains(response.Error.Message, "Verify remote state before retrying") {
				t.Fatal("missing uncertain outcome guidance")
			}
		})
	}
}
func TestExecutionAuditSurvivesCallerCancellationWithoutReplay(t *testing.T) {
	c, f, parent := seededExecutionCore(t)
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	f.afterRun = cancel
	f.runErr = remote.NewError("SSH_TIMEOUT", "private-fixture-error", -1)
	response := c.RunCommand(ctx, "req-cancel", "test-client", "termux-main", "MCP_Local", "true", CommandRequest{})
	if response.OK || response.Error.Code != "REQUEST_CANCELLED" || response.Error.NotStarted || response.Result != nil || strings.Contains(response.Error.Message, "private-fixture-error") || f.runCalls != 1 {
		t.Fatalf("unexpected outcome %+v", response)
	}
	var n int
	if err := c.store.DB().QueryRow("SELECT COUNT(*) FROM activity WHERE action='RUN_COMMAND' AND error_code='SSH_TIMEOUT'").Scan(&n); err != nil || n != 1 {
		t.Fatalf("missing final audit %d %v", n, err)
	}
}
func TestExecutionTimeoutUsesConfiguredDefaultAndTaskOverride(t *testing.T) {
	c, f, ctx := seededExecutionCore(t)
	if err := c.store.SetSetting(ctx, "default_timeout", "17"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		request int
		want    time.Duration
	}{{0, 17 * time.Second}, {1, time.Second}, {3600, time.Hour}} {
		r := c.RunCommand(ctx, "req-limit", "test-client", "termux-main", "MCP_Local", "true", CommandRequest{Timeout: tc.request})
		if !r.OK || f.lastTimeout != tc.want {
			t.Fatalf("timeout=%s response=%+v", f.lastTimeout, r)
		}
	}
	if _, err := c.store.DB().Exec("UPDATE project_tasks SET timeout=3600 WHERE task_name='build'"); err != nil {
		t.Fatal(err)
	}
	if r := c.RunTask(ctx, "req-task-limit", "test-client", "termux-main", "MCP_Local", "build"); !r.OK || f.lastTimeout != time.Hour {
		t.Fatalf("task limit changed %+v", r)
	}
	calls := f.runCalls
	for _, value := range []int{-1, 3601} {
		if r := c.RunCommand(ctx, "req-bad", "test-client", "termux-main", "MCP_Local", "true", CommandRequest{Timeout: value}); r.OK || r.Error.Code != "INVALID_EXECUTION_LIMIT" {
			t.Fatal("invalid timeout accepted")
		}
	}
	if err := c.store.SetSetting(ctx, "default_timeout", "400"); err != nil {
		t.Fatal(err)
	}
	if r := c.RunCommand(ctx, "req-bad-setting", "test-client", "termux-main", "MCP_Local", "true", CommandRequest{}); r.OK || r.Error.Code != "INVALID_EXECUTION_LIMIT" {
		t.Fatal("invalid default accepted")
	}
	if f.runCalls != calls {
		t.Fatal("invalid limit executed")
	}
}

func TestExecutionOutputLimitKeepsHistoricalMemoryCap(t *testing.T) {
	c, f, ctx := seededExecutionCore(t)
	for _, tc := range []struct {
		setting string
		want    int
	}{{"1024", 1024}, {"131072", 131072}, {"10485760", 262144}} {
		if err := c.store.SetSetting(ctx, "max_output_bytes", tc.setting); err != nil {
			t.Fatal(err)
		}
		f.runResult = remote.CommandResult{Stdout: "partial", StdoutTruncated: true}
		r := c.RunCommand(ctx, "req-output", "test-client", "termux-main", "MCP_Local", "true", CommandRequest{})
		if !r.OK || f.lastOutputLimit != tc.want {
			t.Fatalf("effective cap=%d response=%+v", f.lastOutputLimit, r)
		}
		data := r.Result.(map[string]any)
		if data["stdout_truncated"] != true || data["output_limit_bytes_per_stream"] != tc.want {
			t.Fatal("effective limits not exposed")
		}
		r = c.RunTask(ctx, "req-task-output", "test-client", "termux-main", "MCP_Local", "build")
		if !r.OK || f.lastOutputLimit != tc.want {
			t.Fatal("task did not honor same output budget")
		}
	}
	calls := f.runCalls
	if err := c.store.SetSetting(ctx, "max_output_bytes", "0"); err != nil {
		t.Fatal(err)
	}
	if r := c.RunCommand(ctx, "req-bad-output", "test-client", "termux-main", "MCP_Local", "true", CommandRequest{}); r.OK || r.Error.Code != "INVALID_EXECUTION_LIMIT" || f.runCalls != calls {
		t.Fatal("invalid output budget did not fail closed")
	}
}

func TestHTTPExecutionBudgetRejectsBeforeRemoteWork(t *testing.T) {
	c, f, ctx := seededExecutionCore(t)
	bounded := WithHTTPBudget(ctx, time.Now().Add(55*time.Second))
	r := c.RunCommand(bounded, "req-http-budget", "test-client", "termux-main", "MCP_Local", "true", CommandRequest{Timeout: 90})
	if r.OK || r.Error.Code != "EXECUTION_BUDGET_EXCEEDED" || !r.Error.NotStarted || f.runCalls != 0 || f.privilegeCalls != 0 {
		t.Fatalf("command budget failed: %+v", r)
	}
	if _, err := c.store.DB().Exec("UPDATE project_tasks SET timeout=3600 WHERE task_name='build'"); err != nil {
		t.Fatal(err)
	}
	r = c.RunTask(bounded, "req-http-task", "test-client", "termux-main", "MCP_Local", "build")
	if r.OK || r.Error.Code != "EXECUTION_BUDGET_EXCEEDED" || !r.Error.NotStarted || f.runCalls != 0 {
		t.Fatalf("task budget failed: %+v", r)
	}
	rec := responseMap(r)["error"].(map[string]any)["recovery"].(map[string]any)
	if rec["operation_state"] != "not_started" || rec["action"] != "adjust_execution_budget" {
		t.Fatalf("recovery %+v", rec)
	}
	if r = c.RunCommand(bounded, "req-http-short", "test-client", "termux-main", "MCP_Local", "true", CommandRequest{Timeout: 1}); !r.OK || f.lastTimeout != time.Second || f.runCalls != 1 {
		t.Fatalf("short command rejected: %+v", r)
	}
	if r = c.RunTask(ctx, "req-local-long", "test-client", "termux-main", "MCP_Local", "build"); !r.OK || f.lastTimeout != time.Hour {
		t.Fatalf("non HTTP limit changed: %+v", r)
	}
}

func TestPrivilegeRegistryFailureIsUnavailableWithoutCommandDispatch(t *testing.T) {
	for _, stmt := range []string{"ALTER TABLE grants RENAME TO unavailable_grants", "ALTER TABLE ai_clients RENAME TO unavailable_clients"} {
		t.Run(stmt, func(t *testing.T) {
			c, f, ctx := seededExecutionCore(t)
			f.afterPrivilegeProbe = func() {
				if _, err := c.store.DB().Exec(stmt); err != nil {
					t.Fatal(err)
				}
			}
			response := c.RunCommand(ctx, "req-privilege-fixture", "test-client", "target-elevated", "MCP_Local", "id", CommandRequest{Privilege: "required"})
			if response.OK || response.Error == nil || response.Error.Code != "PRIVILEGE_STATUS_UNAVAILABLE" || f.runCalls != 0 || strings.Contains(response.Error.Message, "unavailable_grants") || strings.Contains(response.Error.Message, "unavailable_clients") {
				t.Fatalf("unexpected result %+v runCalls=%d", response, f.runCalls)
			}
			var count int
			if err := c.store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='DENY' AND error_code='PRIVILEGE_STATUS_UNAVAILABLE'").Scan(&count); err != nil || count != 1 {
				t.Fatalf("deny audit %d %v", count, err)
			}
		})
	}
}

// Exercise the shared admission gate with Windows Administrator evidence on
// the Linux gateway runner. The real SSH fixture exercises the separate login.
func TestRequiredAlternateAdministratorDoesNotInheritDirectReadiness(t *testing.T) {
	c, f, ctx := seededExecutionCore(t)
	seedOneUseApproval(t, c, ctx)
	if _, err := c.store.DB().Exec("UPDATE targets SET platform='windows',privilege_user='alternate' WHERE id='target-elevated'; UPDATE projects SET root='C:\\Project' WHERE target_id='target-elevated'"); err != nil {
		t.Fatal(err)
	}
	f.facts = map[string]any{"probe_status": "ok", "privilege": map[string]any{
		"current_level": "administrator", "maximum_level": "administrator",
		"backend": "privileged-ssh", "backend_ready": false, "transport_already_elevated": true,
	}}
	check, err := c.CheckRunCommandAccess(ctx, "test-client", "target-elevated", "MCP_Local", "required")
	if err != nil || check.Allowed || check.Code != "PRIVILEGE_SETUP_REQUIRED" {
		t.Errorf("unexpected access check: %+v %v", check, err)
	}
	resp := c.RunCommand(ctx, "alternate-denied", "test-client", "target-elevated", "MCP_Local", "fixture", CommandRequest{Privilege: "required"})
	if resp.OK || resp.Error.Code != "PRIVILEGE_SETUP_REQUIRED" || !resp.Error.NotStarted || f.runCalls != 0 {
		t.Errorf("unverified alternate execution: %+v runs=%d", resp, f.runCalls)
	}
	if approval, err := c.store.GetPrivilegeApproval(ctx, "target-elevated"); err != nil || approval == nil {
		t.Fatalf("approval lost: %+v %v", approval, err)
	}
	f.facts["privilege"].(map[string]any)["backend_ready"] = true
	resp = c.RunCommand(ctx, "alternate-ready", "test-client", "target-elevated", "MCP_Local", "fixture", CommandRequest{Privilege: "required"})
	if !resp.OK || f.runCalls != 1 || resp.Result.(map[string]any)["privilege"].(map[string]any)["backend_user"] != "alternate" {
		t.Fatalf("verified alternate not admitted: %+v runs=%d", resp, f.runCalls)
	}
}
