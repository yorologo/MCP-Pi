package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mcp-gateway-adapter/internal/buildinfo"
	"mcp-gateway-adapter/internal/registry"
	"mcp-gateway-adapter/internal/sqliteutil"
)

func seededApplianceCore(t *testing.T) (*Core, context.Context, string, string) {
	t.Helper()
	ctx := context.Background()
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "gateway.db")
	backupDir := filepath.Join(tmpDir, "backups")

	if err := registry.MigratePath(ctx, dbPath); err != nil {
		t.Fatal(err)
	}
	db, err := registry.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}

	store := registry.NewStore(db)
	core := New(store, Config{
		GatewayVersion:     buildinfo.GatewayVersion,
		CoreAPIVersion:     buildinfo.CoreAPIVersion,
		ToolCatalogVersion: buildinfo.ToolCatalogVersion,
		MCPProtocol:        buildinfo.MCPProtocol,
		DBPath:             dbPath,
		BackupDir:          backupDir,
	})

	t.Cleanup(func() { _ = db.Close() })
	return core, ctx, dbPath, backupDir
}

func TestServiceRoleInventoryIncludesOptionalIngressAndRestoreQuiescence(t *testing.T) {
	contains := func(items []string, want string) bool {
		for _, item := range items {
			if item == want {
				return true
			}
		}
		return false
	}

	observed := ApplianceObservedServiceUnits()
	for _, unit := range []string{gatewayGeminiServiceUnit, gatewayCloudflaredServiceUnit, gatewayTunnelServiceUnit, gatewayNetworkRecoveryServiceUnit, gatewayNetworkRecoveryTimerUnit} {
		if !contains(observed, unit) {
			t.Fatalf("observed service inventory missing %s: %v", unit, observed)
		}
	}

	quiescence := RegistryQuiescenceServiceUnits()
	for _, unit := range []string{gatewayAdminServiceUnit, gatewayMCPServiceUnit, gatewayGeminiServiceUnit, gatewayMaintenanceServiceUnit, gatewayMaintenanceTimerUnit, gatewayPostbootServiceUnit} {
		if !contains(quiescence, unit) {
			t.Fatalf("restore quiescence inventory missing %s: %v", unit, quiescence)
		}
	}
	for _, edgeOnly := range []string{gatewayTunnelServiceUnit, gatewayCloudflaredServiceUnit, gatewayNetworkRecoveryServiceUnit, gatewayNetworkRecoveryTimerUnit} {
		if contains(quiescence, edgeOnly) {
			t.Fatalf("edge-only service %s must not be classified as a Registry user", edgeOnly)
		}
	}
}

func TestGatewayStatus(t *testing.T) {
	core, ctx, dbPath, _ := seededApplianceCore(t)

	resp := core.GatewayStatus(ctx, "req-status")
	if !resp.OK {
		t.Fatalf("GatewayStatus failed: %+v", resp.Error)
	}

	resMap, ok := resp.Result.(map[string]any)
	if !ok {
		t.Fatalf("expected map result, got %T", resp.Result)
	}
	if resMap["gateway_status"] != "ok" || resMap["gateway_version"] != buildinfo.GatewayVersion {
		t.Fatalf("unexpected status result: %+v", resMap)
	}
	dbInfo, ok := resMap["database"].(map[string]any)
	if !ok || dbInfo["path"] != dbPath {
		t.Fatalf("unexpected database info: %+v", dbInfo)
	}
}

func TestGatewayStatusFailsClosedWhenTargetCountIsUnavailable(t *testing.T) {
	core, ctx, _, _ := seededApplianceCore(t)
	if _, err := core.store.DB().ExecContext(ctx, "ALTER TABLE targets RENAME TO targets_unavailable"); err != nil {
		t.Fatal(err)
	}

	resp := core.GatewayStatus(ctx, "req-status-fail")
	if resp.OK || resp.Error == nil || resp.Error.Code != "INTERNAL_ERROR" {
		t.Fatalf("GatewayStatus with unavailable targets returned %+v", resp)
	}
	if !strings.Contains(resp.Error.Message, "count configured targets") {
		t.Fatalf("GatewayStatus failure did not identify target count: %+v", resp.Error)
	}
}

func TestLoadDeploymentProvenanceFromRuntime(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MCP_GATEWAY_HOME", home)
	runtimeDir := filepath.Join(home, "mcp-gateway")
	if err := os.MkdirAll(filepath.Join(runtimeDir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	adapterContent := []byte("adapter-binary")
	sum := sha256.Sum256(adapterContent)
	adapterSHA := hex.EncodeToString(sum[:])
	if err := os.WriteFile(filepath.Join(runtimeDir, "bin", "mcp-gateway-adapter"), adapterContent, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runtimeDir, ".deployed-git-sha"), []byte("0123456789abcdef0123456789abcdef01234567\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	content := fmt.Sprintf(`{"commit":"0123456789abcdef0123456789abcdef01234567","branch":"develop","deployed_at":"2026-09-27T03:35:13Z","adapter_sha256":%q,"runtime":"go-only","verified":true}`, adapterSHA)
	if err := os.WriteFile(filepath.Join(runtimeDir, ".deployment.json"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	got := loadDeploymentProvenance(context.Background())
	if got["available"] != true || got["commit"] != "0123456789abcdef0123456789abcdef01234567" || got["branch"] != "develop" || got["verified"] != true {
		t.Fatalf("unexpected deployment provenance: %#v", got)
	}
	if got["recorded_verified"] != true || got["live_adapter_sha256"] != adapterSHA {
		t.Fatalf("live verification evidence missing: %#v", got)
	}
}

func TestLoadDeploymentProvenanceRejectsStaleAcceptedRecord(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MCP_GATEWAY_HOME", home)
	runtimeDir := filepath.Join(home, "mcp-gateway")
	if err := os.MkdirAll(filepath.Join(runtimeDir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runtimeDir, "bin", "mcp-gateway-adapter"), []byte("changed"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runtimeDir, ".deployed-git-sha"), []byte("0123456789abcdef0123456789abcdef01234567\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	content := `{"commit":"0123456789abcdef0123456789abcdef01234567","adapter_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","runtime":"go-only","verified":true}`
	if err := os.WriteFile(filepath.Join(runtimeDir, ".deployment.json"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	got := loadDeploymentProvenance(context.Background())
	if got["recorded_verified"] != true || got["verified"] != false {
		t.Fatalf("stale accepted record must not verify live: %#v", got)
	}
	if !strings.Contains(fmt.Sprint(got["verification_message"]), "does not match") {
		t.Fatalf("missing mismatch evidence: %#v", got)
	}
}

func TestLoadDeploymentProvenanceBudgetDoesNotReuseRecordedPass(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MCP_GATEWAY_HOME", home)
	dir := filepath.Join(home, "mcp-gateway")
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0755); err != nil {
		t.Fatal(err)
	}
	payload := []byte("synthetic-runtime")
	sum := sha256.Sum256(payload)
	for name, data := range map[string][]byte{
		"bin/mcp-gateway-adapter": payload,
		".deployed-git-sha":       []byte("0123456789abcdef0123456789abcdef01234567\n"),
		".deployment.json":        []byte(fmt.Sprintf(`{"commit":"0123456789abcdef0123456789abcdef01234567","adapter_sha256":%q,"runtime":"go-only","verified":true}`, hex.EncodeToString(sum[:]))),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got := loadDeploymentProvenance(ctx)
	if got["recorded_verified"] != true || got["verified"] != false || got["live_adapter_sha256"] != nil {
		t.Fatalf("cancelled observation misrepresented as current verification: %#v", got)
	}
	if !strings.Contains(fmt.Sprint(got["verification_message"]), "budget exhausted") {
		t.Fatalf("missing budget diagnostic: %#v", got)
	}
	if n, err := (deploymentContextReader{ctx: ctx, reader: strings.NewReader("fixture")}).Read(make([]byte, 8)); n != 0 || err != context.Canceled {
		t.Fatalf("cancelled reader n=%d err=%v", n, err)
	}
}

func TestLoadDeploymentProvenanceMissing(t *testing.T) {
	t.Setenv("MCP_GATEWAY_HOME", t.TempDir())
	got := loadDeploymentProvenance(context.Background())
	if got["available"] != false {
		t.Fatalf("missing deployment provenance must be unavailable: %#v", got)
	}
}

func TestGatewayBackup(t *testing.T) {
	core, ctx, _, backupDir := seededApplianceCore(t)

	resp := core.GatewayBackup(ctx, "req-backup", "test-admin", "")
	if !resp.OK {
		t.Fatalf("GatewayBackup failed: %+v", resp.Error)
	}

	resMap := resp.Result.(map[string]any)
	bakPath, ok := resMap["backup_path"].(string)
	if !ok || bakPath == "" {
		t.Fatalf("missing backup_path in result: %+v", resMap)
	}
	if filepath.Dir(bakPath) != backupDir {
		t.Fatalf("backup path %s not in backupDir %s", bakPath, backupDir)
	}
	if _, err := os.Stat(bakPath); err != nil {
		t.Fatalf("backup file does not exist on disk: %v", err)
	}
	sha, ok := resMap["sha256"].(string)
	if !ok || len(sha) != 64 {
		t.Fatalf("invalid sha256 in backup result: %v", sha)
	}
}

func TestGatewayBackupDoesNotPassWithoutFinalAuditEvidence(t *testing.T) {
	core, ctx, _, backupDir := seededApplianceCore(t)
	if _, err := core.store.DB().ExecContext(ctx, `
		CREATE TRIGGER block_backup_success
		BEFORE INSERT ON activity
		WHEN NEW.action = 'REGISTRY_BACKUP'
		BEGIN
			SELECT RAISE(ABORT, 'blocked backup success audit');
		END;
	`); err != nil {
		t.Fatal(err)
	}

	dest := filepath.Join(backupDir, "audit-failure.db")
	resp := core.GatewayBackup(ctx, "req-backup-audit", "test-admin", dest)
	if resp.OK || resp.Error == nil || resp.Error.Code != "AUDIT_UNAVAILABLE" {
		t.Fatalf("GatewayBackup without final audit evidence returned %+v", resp)
	}
	result, ok := resp.Result.(map[string]any)
	if !ok || result["backup_created"] != true || result["backup_path"] != dest {
		t.Fatalf("backup audit failure did not preserve artifact evidence: %#v", resp.Result)
	}
	info, err := sqliteutil.Inspect(ctx, dest)
	if err != nil {
		t.Fatal(err)
	}
	if info.Integrity != "ok" {
		t.Fatalf("backup artifact after audit failure integrity=%s", info.Integrity)
	}
}

func TestInspectCloudflaredDependencyReportsSafeFingerprint(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "cloudflared")
	token := filepath.Join(dir, "cloudflared.token")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\necho 'cloudflared version test-1'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(token, []byte("secret-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	got := inspectCloudflaredDependency(context.Background(), binary, token)
	if !got.Passed {
		t.Fatalf("dependency evidence failed: %+v", got)
	}
	if got.Version != "" || len(got.SHA256) != 64 || got.TokenMode != "0600" {
		t.Fatalf("unexpected dependency evidence: %+v", got)
	}
	if strings.Contains(got.Message, "secret-token") || strings.Contains(got.Version, "secret-token") {
		t.Fatal("dependency evidence leaked token content")
	}
}

func TestInspectCloudflaredDependencyDoesNotExecuteBinaryForFingerprint(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "cloudflared")
	token := filepath.Join(dir, "cloudflared.token")
	marker := filepath.Join(dir, "executed")
	script := "#!/bin/sh\nprintf executed > " + marker + "\n"
	if err := os.WriteFile(binary, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(token, []byte("secret-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	got := inspectCloudflaredDependency(context.Background(), binary, token)
	if !got.Passed {
		t.Fatalf("dependency evidence failed: %+v", got)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("cloudflared binary was executed during provenance inspection: %v", err)
	}
	if !strings.Contains(got.Message, "SHA-256 fingerprint") {
		t.Fatalf("dependency evidence did not explain provenance basis: %+v", got)
	}
}

func TestInspectCloudflaredDependencyRejectsBroadTokenPermissions(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "cloudflared")
	token := filepath.Join(dir, "cloudflared.token")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\necho 'cloudflared version test-1'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(token, []byte("secret-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(token, 0o644); err != nil {
		t.Fatal(err)
	}

	got := inspectCloudflaredDependency(context.Background(), binary, token)
	if got.Passed || !strings.Contains(got.Message, "permissions are too broad") {
		t.Fatalf("broad token permissions were not rejected: %+v", got)
	}
}

func TestSummarizeDoctorChecksRequiredFailureWinsOverWarningSeverity(t *testing.T) {
	passed, failed, warnings := summarizeDoctorChecks([]DoctorCheck{
		{Name: "required", Passed: false, Severity: "warning", Required: true},
		{Name: "optional", Passed: false, Severity: "warning", Required: false},
		{Name: "healthy", Passed: true, Severity: "error", Required: true},
	})
	if passed != 1 || failed != 1 || warnings != 1 {
		t.Fatalf("unexpected Doctor summary: passed=%d failed=%d warnings=%d", passed, failed, warnings)
	}
}

func TestPrivilegeHygieneFlagsPersistentHighImpactState(t *testing.T) {
	core, ctx, _, _ := seededApplianceCore(t)
	if _, err := core.store.DB().ExecContext(ctx,
		"INSERT INTO targets(id,display_name,platform,host,port,user,privilege_policy,enabled) VALUES ('breakglass','Break Glass','linux','127.0.0.1',22,'root','always_allow',1)"); err != nil {
		t.Fatal(err)
	}
	if _, err := core.store.DB().ExecContext(ctx,
		"INSERT INTO ai_clients(id,display_name,provider,protocol,enabled) VALUES ('ops-client','Ops Client','test','mcp',1)"); err != nil {
		t.Fatal(err)
	}
	if _, err := core.store.AddGrant(ctx, registry.Grant{
		ClientID: "ops-client", TargetID: "*", ProjectID: "*",
		Capability: "target_admin", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	checks := core.privilegeHygieneChecks(ctx)
	if len(checks) != 2 {
		t.Fatalf("hygiene checks=%d want=2: %+v", len(checks), checks)
	}
	if checks[0].Passed || !strings.Contains(checks[0].Message, "breakglass") {
		t.Fatalf("always_allow Target was not flagged: %+v", checks[0])
	}
	if checks[1].Passed || !strings.Contains(checks[1].Message, "ops-client:*/*") {
		t.Fatalf("wildcard target_admin grant was not flagged: %+v", checks[1])
	}
}

func TestPrivilegeHygienePassesOnConservativeDefaults(t *testing.T) {
	core, ctx, _, _ := seededApplianceCore(t)
	checks := core.privilegeHygieneChecks(ctx)
	if len(checks) != 2 || !checks[0].Passed || !checks[1].Passed {
		t.Fatalf("conservative defaults failed privilege hygiene: %+v", checks)
	}
}

func TestGatewayDoctor(t *testing.T) {
	core, ctx, _, _ := seededApplianceCore(t)

	resp := core.GatewayDoctor(ctx, "req-doc", DoctorOptions{})
	if !resp.OK {
		t.Fatalf("GatewayDoctor failed: %+v", resp.Error)
	}

	resMap := resp.Result.(map[string]any)
	if resMap["status"] != "HEALTHY" && resMap["status"] != "WARNING" {
		t.Fatalf("unexpected doctor status: %+v", resMap["status"])
	}
	checks, ok := resMap["checks"].([]DoctorCheck)
	if !ok || len(checks) == 0 {
		t.Fatalf("expected non-empty checks array, got %v", resMap["checks"])
	}
	controlPath, ok := resMap["control_path"].(map[string]any)
	if !ok || controlPath["gateway_core"] == nil {
		t.Fatalf("expected control_path with gateway_core, got %+v", controlPath)
	}
}

func TestGatewayDoctorRequiredFailureIsToolErrorWithDiagnostics(t *testing.T) {
	core, ctx, _, _ := seededApplianceCore(t)
	if _, err := core.store.DB().ExecContext(ctx, `
INSERT INTO targets(id, display_name, platform, host, port, user, privilege_policy, enabled)
VALUES ('offline', 'Offline', 'linux', '127.0.0.1', 22, 'user', 'never', 1)
`); err != nil {
		t.Fatal(err)
	}

	resp := core.GatewayDoctor(ctx, "req-doc-error", DoctorOptions{CheckTargets: true})
	if resp.OK {
		t.Fatalf("required Doctor failure must be a tool error: %+v", resp)
	}
	resMap := resp.Result.(map[string]any)
	if resMap["status"] != "ERROR" {
		t.Fatalf("Doctor diagnostics not preserved: %+v", resMap)
	}
}

func TestGatewayDoctorUsesTargetReachabilityTimeout(t *testing.T) {
	c, fake, _ := seededRemoteCore(t)
	resp := c.GatewayDoctor(context.Background(), "req-doc-targets", DoctorOptions{CheckTargets: true})
	if !resp.OK {
		t.Fatalf("GatewayDoctor failed: %+v", resp.Error)
	}
	if fake.lastCommandTimeout != targetReachabilityTimeout {
		t.Fatalf("doctor target timeout=%s want=%s", fake.lastCommandTimeout, targetReachabilityTimeout)
	}
}

func TestGatewayMaintenance(t *testing.T) {
	core, ctx, _, backupDir := seededApplianceCore(t)

	resp := core.GatewayMaintenance(ctx, "req-maint", "test-admin")
	if !resp.OK {
		t.Fatalf("GatewayMaintenance failed: %+v", resp.Error)
	}

	resMap := resp.Result.(map[string]any)
	if resMap["message"] != "Appliance maintenance executed successfully" {
		t.Fatalf("unexpected maintenance message: %+v", resMap)
	}
	evidence, ok := resMap["security_updates_evidence"].(SecurityUpdatesEvidence)
	if !ok || evidence.EffectivePolicyVerified || evidence.AutomaticRebootVerified || evidence.ServiceStateVerified || evidence.PackageInstallationVerified || resMap["security_updates"] != evidence.Summary {
		t.Fatalf("maintenance security evidence not explicit: %+v", resMap)
	}
	if resMap["database_integrity"] != "ok" {
		t.Fatalf("unexpected integrity: %+v", resMap["database_integrity"])
	}
	phases, ok := resMap["phase_timings_ms"].(map[string]int64)
	if !ok || len(phases) != 5 {
		t.Fatalf("missing maintenance phases: %+v", resMap)
	}
	for _, name := range []string{"backup", "snapshot_validation", "backup_rotation", "doctor", "retention"} {
		if value, ok := phases[name]; !ok || value < 0 {
			t.Fatalf("invalid phase %s: %v", name, phases)
		}
	}

	// Verify backup was created
	entries, err := os.ReadDir(backupDir)
	if err != nil || len(entries) == 0 {
		t.Fatalf("expected backups created in %s, got err=%v count=%d", backupDir, err, len(entries))
	}
}

func TestManagedBackupRetentionProtectsActiveRollbackSnapshot(t *testing.T) {
	root := t.TempDir()
	backupsDir := filepath.Join(root, "backups")
	if err := os.MkdirAll(backupsDir, 0o700); err != nil {
		t.Fatal(err)
	}

	var files []string
	for i := 0; i < 5; i++ {
		path := filepath.Join(backupsDir, fmt.Sprintf("gateway-pre-install-%02d.db", i))
		if err := os.WriteFile(path, []byte("backup"), 0o600); err != nil {
			t.Fatal(err)
		}
		stamp := time.Unix(int64(100+i), 0)
		if err := os.Chtimes(path, stamp, stamp); err != nil {
			t.Fatal(err)
		}
		files = append(files, path)
	}
	protected := files[0]
	stateDir := filepath.Join(root, "install-unit-backup")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "registry-backup.path"), []byte(protected+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manual := filepath.Join(backupsDir, "manual-important.db")
	if err := os.WriteFile(manual, []byte("manual"), 0o600); err != nil {
		t.Fatal(err)
	}

	gotProtected, err := currentRollbackBackup(context.Background(), backupsDir, root)
	if err != nil || gotProtected != protected {
		t.Fatalf("protected rollback backup=%q want %q", gotProtected, protected)
	}
	pruned, err := pruneManagedBackups(context.Background(), files, 3, gotProtected)
	if err != nil {
		t.Fatal(err)
	}
	if pruned != 1 {
		t.Fatalf("pruned=%d want 1", pruned)
	}
	if _, err := os.Stat(protected); err != nil {
		t.Fatalf("active rollback snapshot was pruned: %v", err)
	}
	if _, err := os.Stat(manual); err != nil {
		t.Fatalf("manual backup was touched: %v", err)
	}
}

func TestGatewayReboot(t *testing.T) {
	core, ctx, _, _ := seededApplianceCore(t)

	// Refused without confirm=true
	resp := core.GatewayReboot(ctx, "req-reboot-1", "test-admin", false)
	if resp.OK || resp.Error.Code != "INVALID_ARGUMENTS" {
		t.Fatalf("expected INVALID_ARGUMENTS without confirm, got: %+v", resp)
	}

	previous := scheduleReboot
	t.Cleanup(func() { scheduleReboot = previous })
	scheduleReboot = func(context.Context, time.Time) error { return nil }

	resp = core.GatewayReboot(ctx, "req-reboot-2", "test-admin", true)
	if !resp.OK {
		t.Fatalf("expected accepted scheduled reboot, got: %+v", resp.Error)
	}
	resMap := resp.Result.(map[string]any)
	if resMap["reboot_scheduled"] != true || resMap["requested_by"] != "test-admin" {
		t.Fatalf("unexpected reboot result: %+v", resMap)
	}

	scheduleReboot = func(context.Context, time.Time) error { return fmt.Errorf("denied") }
	resp = core.GatewayReboot(ctx, "req-reboot-3", "test-admin", true)
	if resp.OK || resp.Error.Code != "REBOOT_SCHEDULE_FAILED" {
		t.Fatalf("expected REBOOT_SCHEDULE_FAILED, got: %+v", resp)
	}
}

func TestParseServiceStatesFailClosed(t *testing.T) {
	units := []string{"a.service", "b.service", "c.service", "d.service", "e.service"}
	out := parseServiceStates("Id=a.service\nLoadState=loaded\nActiveState=active\n\nId=b.service\nLoadState=loaded\nActiveState=inactive\n\nId=c.service\nLoadState=not-found\nActiveState=inactive\n\nId=d.service\nLoadState=loaded\nActiveState=failed\n\nId=d.service\nLoadState=loaded\nActiveState=active", units)
	for id, want := range map[string]string{"a.service": "active", "b.service": "inactive", "c.service": "unknown", "d.service": "unknown", "e.service": "unknown"} {
		if out[id] != want {
			t.Fatalf("%s=%s want %s", id, out[id], want)
		}
	}
}

func TestMaintenanceRetentionWithBackup(t *testing.T) {
	c, ctx, _, _ := seededApplianceCore(t)
	if err := c.store.SetSetting(ctx, "activity_retention", "100"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.store.DB().ExecContext(ctx, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<150) INSERT INTO activity(action) SELECT 'seed' FROM n`); err != nil {
		t.Fatal(err)
	}
	resp := c.GatewayMaintenance(ctx, "retention-test", "test")
	if !resp.OK {
		t.Fatalf("maintenance: %+v", resp.Error)
	}
	result := resp.Result.(map[string]any)
	if result["pruned_activity_count"].(int64) <= 0 {
		t.Fatal("no prune")
	}
	snapshot, err := registry.OpenReadOnlyStore(ctx, result["backup_created"].(string))
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()
	var count int
	if err := snapshot.DB().QueryRowContext(ctx, "SELECT COUNT(*) FROM activity WHERE action='seed'").Scan(&count); err != nil || count != 150 {
		t.Fatalf("backup count=%d err=%v", count, err)
	}
	if count, err := c.store.GetActivityCount(ctx); err != nil || count > 105 {
		t.Fatalf("live count=%d err=%v", count, err)
	}
	var detail string
	if err := c.store.DB().QueryRowContext(ctx, "SELECT detail FROM activity WHERE action='MAINTENANCE_RUN' ORDER BY id DESC LIMIT 1").Scan(&detail); err != nil {
		t.Fatal(err)
	}
	var audit struct {
		Pruned *int64 `json:"pruned_activity_count"`
	}
	if err := json.Unmarshal([]byte(detail), &audit); err != nil {
		t.Fatal(err)
	}
	if audit.Pruned == nil || *audit.Pruned != result["pruned_activity_count"].(int64) {
		t.Fatalf("maintenance audit count does not match result: %s", detail)
	}

}

func TestMaintenanceExclusiveLock(t *testing.T) {
	dir := t.TempDir()
	unlock, err := lockMaintenance(dir)
	if err != nil {
		t.Fatal(err)
	}
	if other, err := lockMaintenance(dir); err == nil {
		other()
		unlock()
		t.Fatal("concurrent maintenance accepted")
	}
	unlock()
	again, err := lockMaintenance(dir)
	if err != nil {
		t.Fatal(err)
	}
	again()
}

func FuzzParseServiceStates(f *testing.F) {
	f.Add("Id=a.service\nLoadState=loaded\nActiveState=active")
	f.Add("Id=a.service\nLoadState=not-found\nActiveState=failed")
	f.Add("Id=a.service\nLoadState=loaded\nActiveState=active\n\ninvalid\nId=a.service")
	f.Add("Id=a.service\nId=b.service\nLoadState=loaded\nActiveState=active")
	f.Add("Id=a.service\nLoadState=loaded\nActiveState=inactive\nUnitFileState=disabled")
	f.Add("Id=a.service\nLoadState=not-found\nActiveState=inactive\nUnitFileState=")
	f.Fuzz(func(t *testing.T, input string) {
		out := parseServiceStates(input, []string{"a.service", "b.service"})
		if len(out) != 2 {
			t.Fatal("unexpected inventory")
		}
		for _, v := range out {
			switch v {
			case "active", "inactive", "failed", "unknown":
			default:
				t.Fatal("invalid state")
			}
		}
		for id, unit := range parseUnitObservations(input, []string{"a.service", "b.service"}, true) {
			if id != "a.service" && id != "b.service" {
				t.Fatal("unexpected unit")
			}
			switch unit.enablement() {
			case "enabled", "disabled", "unknown":
			default:
				t.Fatal("invalid enablement")
			}
		}
	})
}

func TestDoctorReturnsExplicitDatabaseIntegrityEvidence(t *testing.T) {
	c, ctx, _, _ := seededApplianceCore(t)
	resp := c.GatewayDoctor(ctx, "integrity-ok", DoctorOptions{})
	if !resp.OK {
		t.Fatalf("doctor failed: %+v", resp.Error)
	}
	result := resp.Result.(map[string]any)
	if result["database_integrity"] != "ok" {
		t.Fatalf("missing integrity evidence: %+v", result["database_integrity"])
	}
	if err := c.store.Close(); err != nil {
		t.Fatal(err)
	}
	resp = c.GatewayDoctor(ctx, "integrity-unavailable", DoctorOptions{})
	if resp.OK {
		t.Fatal("doctor accepted an unavailable Registry")
	}
	result = resp.Result.(map[string]any)
	if got, _ := result["database_integrity"].(string); got == "" || got == "ok" {
		t.Fatalf("invalid failure evidence: %q", got)
	}
}

func TestMaintenanceReturnsAuditedPartialProgress(t *testing.T) {
	c, ctx, _, _ := seededApplianceCore(t)
	if err := c.store.SetSetting(ctx, "activity_retention", "100"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.store.DB().ExecContext(ctx, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<2500) INSERT INTO activity(action) SELECT 'seed' FROM n`); err != nil {
		t.Fatal(err)
	}
	if _, err := c.store.DB().ExecContext(ctx, `CREATE TRIGGER reject_second_prune BEFORE INSERT ON activity WHEN NEW.action='ACTIVITY_PRUNE' AND EXISTS (SELECT 1 FROM activity WHERE action='ACTIVITY_PRUNE') BEGIN SELECT RAISE(ABORT,'audit unavailable'); END;`); err != nil {
		t.Fatal(err)
	}
	resp := c.GatewayMaintenance(ctx, "partial-test", "test")
	if resp.OK || resp.Error == nil || resp.Error.Code != "ACTIVITY_RETENTION_FAILED" {
		t.Fatalf("unexpected response: %+v", resp)
	}
	result, ok := resp.Result.(map[string]any)
	if !ok || result["maintenance_complete"] != false || result["pruned_activity_count"] != int64(1000) {
		t.Fatalf("missing partial progress: %+v", result)
	}
	path, ok := result["backup_created"].(string)
	if !ok {
		t.Fatal("no backup")
	}
	info, err := sqliteutil.Inspect(ctx, path)
	if err != nil || info.SHA256 != result["backup_sha256"] || info.Integrity != "ok" {
		t.Fatalf("backup=%+v err=%v", info, err)
	}
	var count int
	if err := c.store.DB().QueryRowContext(ctx, "SELECT COUNT(*) FROM activity WHERE action='seed'").Scan(&count); err != nil || count != 1500 {
		t.Fatalf("remaining=%d err=%v", count, err)
	}
	if err := c.store.DB().QueryRowContext(ctx, "SELECT COUNT(*) FROM activity WHERE action='MAINTENANCE_RUN' AND success=1").Scan(&count); err != nil || count != 0 {
		t.Fatalf("unexpected final success=%d err=%v", count, err)
	}
	var raw string
	if err := c.store.DB().QueryRowContext(ctx, "SELECT detail FROM activity WHERE action='MAINTENANCE_RUN' AND success=0 AND error_code='ACTIVITY_RETENTION_FAILED'").Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var detail map[string]any
	if err := json.Unmarshal([]byte(raw), &detail); err != nil || detail["request_id"] != "partial-test" || detail["pruned_activity_count"] != float64(1000) || detail["backup_sha256"] != info.SHA256 {
		t.Fatalf("missing failed terminal progress: %s %v", raw, err)
	}
}

func TestMaintenanceReservesTimeForFinalAudit(t *testing.T) {
	c, ctx, _, _ := seededApplianceCore(t)
	if err := c.store.SetSetting(ctx, "activity_retention", "100"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.store.DB().ExecContext(ctx, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<150) INSERT INTO activity(action) SELECT 'seed' FROM n`); err != nil {
		t.Fatal(err)
	}
	bounded, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	resp := c.GatewayMaintenance(bounded, "reserve-test", "test")
	if resp.OK || resp.Error == nil || resp.Error.Code != "ACTIVITY_RETENTION_FAILED" {
		t.Fatalf("unexpected result %+v", resp)
	}
	result, ok := resp.Result.(map[string]any)
	if !ok || result["maintenance_complete"] != false || result["pruned_activity_count"] != int64(0) {
		t.Fatalf("missing zero-progress evidence: %+v", result)
	}
	if err := ctx.Err(); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := c.store.DB().QueryRowContext(ctx, "SELECT COUNT(*) FROM activity WHERE action='seed'").Scan(&count); err != nil || count != 150 {
		t.Fatalf("seed count=%d err=%v", count, err)
	}
}

func TestSecurityUpdatesStatusBoundedLogTail(t *testing.T) {
	for _, tc := range []struct {
		name, log, want   string
		hasLog, hasConfig bool
	}{
		{"ordinary", "earlier\nlatest entry\n \n", "Last observed security update log text: latest entry", true, false},
		{"empty", " \n\t", "Security update log is blank", true, false},
		{"no-trailing-newline", "earlier\nlatest entry", "Last observed security update log text: latest entry", true, false},
		{"large", strings.Repeat("old entry\n", 200000) + "latest entry\n", "Last observed security update log text: latest entry", true, false},
		{"boundary", "old\n" + strings.Repeat("z", 64*1024), "Last observed security update log text: " + strings.Repeat("z", 64*1024), true, false},
		{"partial-then-complete", strings.Repeat("x", 2*1024*1024) + "\nlatest entry\n", "Last observed security update log text: latest entry", true, false},
		{"oversized-line", strings.Repeat("x", 2*1024*1024), "No complete recent security update log entry in the bounded observation", true, false},
		{"old-entry-outside-tail", "old entry\n" + strings.Repeat("\n", 2*1024*1024), "No complete recent security update log entry in the bounded observation", true, false},
		{"configured", "", "Security update log absent; configuration file present", false, true},
		{"absent", "", "Security update log absent; configuration file absent", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			logPath, confPath := filepath.Join(dir, "updates.log"), filepath.Join(dir, "updates.conf")
			if tc.hasLog {
				if err := os.WriteFile(logPath, []byte(tc.log), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.hasConfig {
				if err := os.WriteFile(confPath, []byte("fixture"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if got := securityUpdatesStatus(context.Background(), logPath, confPath).Summary; got != tc.want+"; effective update policy, automatic reboot, service state and installation not verified" {
				t.Errorf("unexpected status: got length %d, want length %d", len(got), len(tc.want))
			}
		})
	}
}

func BenchmarkSecurityUpdatesStatusLargeLog(b *testing.B) {
	dir := b.TempDir()
	logPath := filepath.Join(dir, "updates.log")
	if err := os.WriteFile(logPath, []byte(strings.Repeat("fixture update entry\n", 400000)+"latest entry\n"), 0600); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if got := securityUpdatesStatus(context.Background(), logPath, filepath.Join(dir, "absent")).Summary; got != "Last observed security update log text: latest entry; effective update policy, automatic reboot, service state and installation not verified" {
			b.Fatal("unexpected status")
		}
	}
}

func TestLoadDeploymentProvenanceInvalidMetadata(t *testing.T) {
	for _, tc := range []struct {
		name, record, sha                                string
		fallback, directory, wantAvailable, wantVerified bool
	}{
		{name: "null", record: "null"},
		{name: "array", record: "[]"},
		{name: "invalid", record: "{"},
		{name: "oversized", record: "{}" + strings.Repeat(" ", 64*1024)},
		{name: "invalid-with-fallback", record: "null", fallback: true},
		{name: "directory-with-fallback", directory: true, fallback: true},
		{name: "missing-primary-fallback", fallback: true, wantAvailable: true, wantVerified: true},
		{name: "valid-primary", record: "valid", wantAvailable: true, wantVerified: true},
		{name: "oversized-sha", record: "valid", sha: "0123456789abcdef0123456789abcdef01234567" + strings.Repeat(" ", 4096), wantAvailable: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if p := recover(); p != nil {
					t.Fatalf("invalid deployment observation panicked: %v", p)
				}
			}()
			home := t.TempDir()
			t.Setenv("MCP_GATEWAY_HOME", home)
			dir := filepath.Join(home, "mcp-gateway")
			fallback := filepath.Join(home, ".config", "mcp-gateway")
			if err := os.MkdirAll(filepath.Join(dir, "bin"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(fallback, 0700); err != nil {
				t.Fatal(err)
			}
			payload := []byte("synthetic-runtime")
			sum := sha256.Sum256(payload)
			valid := fmt.Sprintf(`{"commit":"0123456789abcdef0123456789abcdef01234567","adapter_sha256":%q,"runtime":"go-only","verified":true}`, hex.EncodeToString(sum[:]))
			sha := tc.sha
			if sha == "" {
				sha = "0123456789abcdef0123456789abcdef01234567\n"
			}
			files := map[string][]byte{
				filepath.Join(dir, "bin", "mcp-gateway-adapter"): payload,
				filepath.Join(dir, ".deployed-git-sha"):          []byte(sha),
			}
			if tc.record != "" {
				record := tc.record
				if record == "valid" {
					record = valid
				}
				files[filepath.Join(dir, ".deployment.json")] = []byte(record)
			}
			if tc.directory {
				if err := os.Mkdir(filepath.Join(dir, ".deployment.json"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if tc.fallback {
				files[filepath.Join(fallback, "deployment.json")] = []byte(valid)
			}
			for path, data := range files {
				if err := os.WriteFile(path, data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			got := loadDeploymentProvenance(context.Background())
			if got["available"] != tc.wantAvailable || got["verified"] != tc.wantVerified {
				t.Fatalf("unexpected availability or verification: %#v", got)
			}
			if !tc.wantVerified && got["verification_message"] == nil {
				t.Fatalf("invalid record missing diagnostic: %#v", got)
			}
		})
	}
}

func TestMemoryObservationDistinguishesMissingInvalidAndZero(t *testing.T) {
	for _, tc := range []struct {
		name, input            string
		total, available, used any
		passed                 bool
		message                string
	}{
		{"normal", "MemTotal: 176128 kB\nMemFree: 100 kB\nMemAvailable: 71680 kB\n", 172, 70, 102, true, "Memory available: 70 MB"},
		{"threshold", "MemTotal: 176128 kB\nMemAvailable: 51200 kB\n", 172, 50, 122, true, "Memory available: 50 MB"},
		{"low", "MemTotal: 176128 kB\nMemAvailable: 50176 kB\n", 172, 49, 123, false, "Low available memory: 49 MB"},
		{"zero", "MemTotal: 176128 kB\nMemAvailable: 0 kB\n", 172, 0, 172, false, "Low available memory: 0 MB"},
		{"sub-mib", "MemTotal: 176128 kB\nMemAvailable: 999 kB\n", 172, 0, 171, false, "Low available memory: 0 MB"},
		{"missing-available", "MemTotal: 176128 kB\nMemFree: 0 kB\n", nil, nil, nil, false, "Memory observation unavailable"},
		{"missing-total", "MemAvailable: 71680 kB\n", nil, nil, nil, false, "Memory observation unavailable"},
		{"unavailable", "", nil, nil, nil, false, "Memory observation unavailable"},
		{"negative", "MemTotal: 176128 kB\nMemAvailable: -10 kB\n", nil, nil, nil, false, "Memory observation unavailable"},
		{"impossible", "MemTotal: 176128 kB\nMemAvailable: 176129 kB\n", nil, nil, nil, false, "Memory observation unavailable"},
		{"zero-total", "MemTotal: 0 kB\nMemAvailable: 0 kB\n", nil, nil, nil, false, "Memory observation unavailable"},
		{"wrong-units", "MemTotal: 176128 MB\nMemAvailable: 71680 kB\n", nil, nil, nil, false, "Memory observation unavailable"},
		{"malformed", "MemTotal: 176128 kB\nMemAvailable: NaN kB\n", nil, nil, nil, false, "Memory observation unavailable"},
		{"duplicate", "MemTotal: 176128 kB\nMemAvailable: 71680 kB\nMemAvailable: 0 kB\n", nil, nil, nil, false, "Memory observation unavailable"},
		{"overflow", "MemTotal: 18446744073709551616 kB\nMemAvailable: 71680 kB\n", nil, nil, nil, false, "Memory observation unavailable"},
		{"incomplete-read", "MemTotal: 176128 kB\nMemAvailable: 71680 kB\n" + strings.Repeat("X", 70*1024), nil, nil, nil, false, "Memory observation unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mem := parseMemoryInfo(strings.NewReader(tc.input))
			if mem["available"] != (tc.total != nil) || mem["total_mb"] != tc.total || mem["available_mb"] != tc.available || mem["used_mb"] != tc.used {
				t.Errorf("memory = %#v, want total=%v available=%v used=%v", mem, tc.total, tc.available, tc.used)
			}
			serialized, err := json.Marshal(mem)
			if err != nil {
				t.Fatal(err)
			}
			var decoded map[string]any
			if err := json.Unmarshal(serialized, &decoded); err != nil {
				t.Fatal(err)
			}
			for key, want := range map[string]any{"total_mb": tc.total, "available_mb": tc.available, "used_mb": tc.used} {
				v, exists := decoded[key]
				if n, ok := want.(int); ok {
					want = float64(n)
				}
				if !exists || v != want {
					t.Errorf("incorrect JSON observation %s: %s", key, serialized)
				}
			}
			check := memoryResourceCheck(mem)
			if check.Passed != tc.passed || check.Required || check.Severity != "warning" || check.Message != tc.message {
				t.Errorf("memory check = %+v, want passed=%t message=%q", check, tc.passed, tc.message)
			}
			passed, failed, warnings := summarizeDoctorChecks([]DoctorCheck{check})
			if failed != 0 || (tc.passed && (passed != 1 || warnings != 0)) || (!tc.passed && (passed != 0 || warnings != 1)) {
				t.Errorf("doctor counts = %d/%d/%d", passed, failed, warnings)
			}
		})
	}
}

func TestScalarObservationsPreserveStatusJSON(t *testing.T) {
	for _, tc := range []struct {
		name, uptime, load, temperature                        string
		wantUptime, wantLoad1, wantLoad5, wantLoad15, wantTemp any
	}{
		{"normal", "123.45 2.00", "0.12 1.34 2.56 1/20 1", "32123\n", 123.0, 0.12, 1.34, 2.56, 32.1},
		{"measured-zero", "0.00 0.00", "0.00 0.00 0.00", "0\n", 0.0, 0.0, 0.0, 0.0, 0.0},
		{"negative-temperature", "1.00 0.00", "0 1 2", "-2500", 1.0, 0.0, 1.0, 2.0, -2.5},
		{"missing", "", "", "", nil, nil, nil, nil, nil},
		{"malformed", "invalid", "0.12 broken 2.56", "invalid", nil, nil, nil, nil, nil},
		{"nan", "NaN 0", "0.12 NaN 2.56", "NaN", nil, nil, nil, nil, nil},
		{"infinity", "+Inf 0", "+Inf 1 2", "-Inf", nil, nil, nil, nil, nil},
		{"overflow", "1e99 0", "1e308 1 2", "1e999", nil, nil, nil, nil, nil},
		{"range", "-1 0", "-0.5 1 2", "2000", nil, nil, nil, nil, 2.0},
		{"truncated-load", "2.99 0", "1 2", "1500", 2.0, nil, nil, nil, 1.5},
		{"long-uptime", "2147483648.00 0", "1 2 3", "3000", 2147483648.0, 1.0, 2.0, 3.0, 3.0},
		{"uptime-int64-overflow", "9223372036854775808 0", "1 2 3", "3000", nil, 1.0, 2.0, 3.0, 3.0},
		{"temperature-nan", "1 0", "1 2 3", "NaN", 1.0, 1.0, 2.0, 3.0, nil},
		{"temperature-infinite", "1 0", "1 2 3", "+Inf", 1.0, 1.0, 2.0, 3.0, nil},
		{"uptime-nan", "NaN 0", "1 2 3", "1000", nil, 1.0, 2.0, 3.0, 1.0},
		{"load-overflow-rounding", "2 0", "1e308 2 3", "1000", 2.0, nil, nil, nil, 1.0},
		{"empty", " ", " ", " ", nil, nil, nil, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			observationPath := func(name, value string) string {
				p := filepath.Join(dir, name)
				if value != "" {
					if err := os.WriteFile(p, []byte(value), 0600); err != nil {
						t.Fatal(err)
					}
				}
				return p
			}
			// Use the same observation functions and response envelope as GatewayStatus.
			result := map[string]any{
				"gateway_status": "ok", "database": map[string]any{"targets_count": 2},
				"uptime_seconds": getUptimeSeconds(observationPath("uptime", tc.uptime)),
				"cpu_load":       getCPULoad(observationPath("loadavg", tc.load)),
				"temperature_c":  getTemperature(observationPath("temp", tc.temperature)),
			}
			response := successResponse("gateway_status", result, "fixture-status", "", "", time.Now())
			raw, err := json.Marshal(responseMap(response))
			if err != nil {
				t.Fatalf("optional metric prevented status JSON: %v", err)
			}
			var decoded map[string]any
			if err := json.Unmarshal(raw, &decoded); err != nil {
				t.Fatal(err)
			}
			values := decoded["result"].(map[string]any)
			if decoded["ok"] != true || values["gateway_status"] != "ok" || values["database"].(map[string]any)["targets_count"] != 2.0 {
				t.Fatalf("required status observations lost: %s", raw)
			}
			for key, want := range map[string]any{"uptime_seconds": tc.wantUptime, "temperature_c": tc.wantTemp} {
				if got, exists := values[key]; !exists || got != want {
					t.Errorf("%s = %v, want %v", key, got, want)
				}
			}
			load := values["cpu_load"].(map[string]any)
			for key, want := range map[string]any{"1m": tc.wantLoad1, "5m": tc.wantLoad5, "15m": tc.wantLoad15} {
				if got, exists := load[key]; !exists || got != want {
					t.Errorf("CPU %s = %v, want %v", key, got, want)
				}
			}
		})
	}
}

func TestDoctorSeparatesClientInventoryFromEffectiveAccess(t *testing.T) {
	for _, tc := range []struct {
		name, setup, status, message string
		ok                           bool
	}{
		{"empty", "", "SKIP", "0 enabled of 0 registered clients; external access not tested", true},
		{"disabled-only", "INSERT INTO ai_clients(id,display_name,enabled) VALUES ('disabled','Disabled',0)", "SKIP", "0 enabled of 1 registered clients; external access not tested", true},
		{"mixed", "INSERT INTO ai_clients(id,display_name,enabled,notes) VALUES ('disabled','Disabled',0,'fixture-note-private'),('enabled','Enabled',1,'fixture-note-private')", "SKIP", "1 enabled of 2 registered clients; external access not tested", true},
		{"invalid-enabled", "INSERT INTO ai_clients(id,display_name,enabled) VALUES ('bad','Bad','not-an-integer')", "FAIL", "Client Registry inventory unavailable", false},
		{"unreadable", "ALTER TABLE ai_clients RENAME TO unavailable_clients", "FAIL", "Client Registry inventory unavailable", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, ctx, _, _ := seededApplianceCore(t)
			if tc.setup != "" {
				if _, err := c.store.DB().ExecContext(ctx, tc.setup); err != nil {
					t.Fatal(err)
				}
			}
			resp := c.GatewayDoctor(ctx, "fixture-client-doctor", DoctorOptions{})
			result := resp.Result.(map[string]any)
			entry := result["control_path"].(map[string]any)["client_entrypoint"].(map[string]string)
			if resp.OK != tc.ok || entry["status"] != tc.status || entry["message"] != tc.message {
				t.Errorf("response ok=%v overall=%v entry=%v; want %v/%s/%s", resp.OK, result["status"], entry, tc.ok, tc.status, tc.message)
			}
			if !tc.ok && (resp.Error == nil || resp.Error.Code != "DOCTOR_FAILED" || result["status"] != "ERROR") {
				t.Errorf("inventory failure not a required Doctor failure: %+v", resp)
			}
			found := false
			for _, check := range result["checks"].([]DoctorCheck) {
				if check.Name == "Client Registry" {
					found = true
					if !check.Required || check.Passed != tc.ok || !strings.Contains(check.Message, tc.message) {
						t.Errorf("incorrect Client Registry check: %+v", check)
					}
				}
			}
			if !found {
				t.Error("missing Client Registry diagnostic")
			}
			raw, err := json.Marshal(responseMap(resp))
			if err != nil || strings.Contains(string(raw), "fixture-note-private") {
				t.Fatal("inventory exposed private notes or failed to encode")
			}
			var auditSuccess bool
			if err := c.store.DB().QueryRow("SELECT success FROM activity WHERE action='DOCTOR_CHECK' ORDER BY id DESC LIMIT 1").Scan(&auditSuccess); err != nil || auditSuccess != tc.ok {
				t.Errorf("Doctor audit success=%v err=%v want=%v", auditSuccess, err, tc.ok)
			}
		})
	}
}
