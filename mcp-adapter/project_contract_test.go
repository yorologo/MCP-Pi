package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"mcp-gateway-adapter/internal/buildinfo"
	"mcp-gateway-adapter/internal/registry"
)

func readProjectJSON(t *testing.T, name string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	var value map[string]any
	if err := json.Unmarshal(data, &value); err != nil {
		t.Fatalf("decode %s: %v", name, err)
	}
	return value
}

func TestProjectMetadataMatchesGoContract(t *testing.T) {
	compat := readProjectJSON(t, "compatibility.json")
	manifest := readProjectJSON(t, "manifest.json")

	if got := compat["gateway_version"]; got != buildinfo.GatewayVersion {
		t.Fatalf("compatibility gateway_version=%v want=%s", got, buildinfo.GatewayVersion)
	}
	if got := manifest["version"]; got != buildinfo.GatewayVersion {
		t.Fatalf("manifest version=%v want=%s", got, buildinfo.GatewayVersion)
	}
	if got := int(compat["registry_schema_version"].(float64)); got != registry.SchemaVersion {
		t.Fatalf("compatibility schema=%d want=%d", got, registry.SchemaVersion)
	}
	if got := int(manifest["registry_schema"].(float64)); got != registry.SchemaVersion {
		t.Fatalf("manifest schema=%d want=%d", got, registry.SchemaVersion)
	}
	if got := compat["runtime"].(map[string]any)["implementation"]; got != "go" {
		t.Fatalf("compatibility runtime implementation=%v want=go", got)
	}
	if got := manifest["runtime"]; got != "go" {
		t.Fatalf("manifest runtime=%v want=go", got)
	}
	// The module directive is the minimum compiler version; metadata must
	// not advertise an older (potentially vulnerable) build toolchain.
	module, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	minGo := ""
	for _, line := range strings.Split(string(module), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "go" {
			minGo = fields[1]
			break
		}
	}
	if minGo == "" || compat["runtime"].(map[string]any)["go_build_version"] != minGo || manifest["go_build_version"] != minGo {
		t.Fatalf("minimum Go version metadata differs from go.mod: %q", minGo)
	}
	jsonInts := func(value any) []int {
		items, ok := value.([]any)
		if !ok {
			t.Fatalf("expected JSON number array, got %T", value)
		}
		out := make([]int, 0, len(items))
		for _, item := range items {
			n, ok := item.(float64)
			if !ok {
				t.Fatalf("expected JSON number, got %T", item)
			}
			out = append(out, int(n))
		}
		return out
	}
	wantUpgradeFrom := registry.UpgradeFromSchemaVersions()
	if got := jsonInts(compat["registry_upgrade_from"]); !slices.Equal(got, wantUpgradeFrom) {
		t.Fatalf("compatibility registry_upgrade_from=%v want=%v", got, wantUpgradeFrom)
	}
	if got := jsonInts(manifest["registry_upgrade_from"]); !slices.Equal(got, wantUpgradeFrom) {
		t.Fatalf("manifest registry_upgrade_from=%v want=%v", got, wantUpgradeFrom)
	}
	if _, exists := manifest["minimum_python"]; exists {
		t.Fatal("manifest must not declare minimum_python")
	}
	if len(allKnownTools) != 22 {
		t.Fatalf("tool catalog count=%d want=22", len(allKnownTools))
	}
}

func TestFreshRegistrySafeDefaults(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "gateway.db")
	if err := registry.MigratePath(ctx, dbPath); err != nil {
		t.Fatal(err)
	}
	store, err := registry.OpenStore(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	for key, want := range map[string]string{
		"gateway_enabled": "true",
		"writes_enabled":  "false",
		"shell_enabled":   "false",
		"default_timeout": "30",
		"admin_timezone":  "UTC",
	} {
		got, err := store.GetSetting(ctx, key, "")
		if err != nil {
			t.Fatalf("get setting %s: %v", key, err)
		}
		if got != want {
			t.Fatalf("fresh setting %s=%q want=%q", key, got, want)
		}
	}
}

func TestCurrentDocumentationIsConsolidatedAndGoOnly(t *testing.T) {
	current := []string{
		"README.md",
		"AGENTS.md",
		"CONTRIBUTING.md",
		"docs/configuration.md",
		"docs/operations.md",
		"docs/recovery.md",
		"docs/architecture.md",
		"docs/security.md",
	}
	forbidden := []string{
		"Python 3.11+",
		"Python Gateway Core",
		"python scripts/audit-docs.py",
		"python -m unittest",
		"src/mcp_gateway",
		"scripts/benchmark_runtime.py",
		"Flask Admin",
		"Flask session",
		"go-only-migration",
		"backup-appliance.sh",
		"build-armv6.sh",
		"mcp-gateway repair",
		"--skip-password",
	}
	for _, rel := range current {
		data, err := os.ReadFile(filepath.Join("..", filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("read current documentation %s: %v", rel, err)
		}
		text := string(data)
		for _, stale := range forbidden {
			if strings.Contains(text, stale) {
				t.Errorf("%s contains stale active-runtime text %q", rel, stale)
			}
		}
	}

	for _, rel := range []string{"README.md"} {
		data, err := os.ReadFile(filepath.Join("..", filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		text := strings.ToLower(string(data))
		for _, stale := range []string{"latest stable release", "current source candidate"} {
			if strings.Contains(text, stale) {
				t.Errorf("%s embeds mutable publication label %q", rel, stale)
			}
		}
		if !strings.Contains(text, "git") || !strings.Contains(text, "release") {
			t.Errorf("%s does not direct publication identity to Git/Release artifacts", rel)
		}
	}

	docEntries, err := os.ReadDir(filepath.Join("..", "docs"))
	if err != nil {
		t.Fatal(err)
	}
	wantRootDocs := map[string]bool{
		"configuration.md": true,
		"operations.md":    true,
		"recovery.md":      true,
		"architecture.md":  true,
		"security.md":      true,
	}
	for _, entry := range docEntries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".md") {
			continue
		}
		if !wantRootDocs[entry.Name()] {
			t.Errorf("unexpected root CURRENT doc: docs/%s", entry.Name())
		}
		delete(wantRootDocs, entry.Name())
	}
	for missing := range wantRootDocs {
		t.Errorf("missing root CURRENT doc: docs/%s", missing)
	}

	obsolete := []string{
		"docs/README.md",
		"docs/installation.md",
		"docs/archive",
		"docs/admin-console.md",
		"docs/troubleshooting.md",
		"docs/project-state.md",
		"docs/reference",
		"docs/releases",
	}
	for _, rel := range obsolete {
		if _, err := os.Stat(filepath.Join("..", filepath.FromSlash(rel))); !os.IsNotExist(err) {
			t.Errorf("redundant documentation path must be absent: %s", rel)
		}
	}

	changelog, err := os.ReadFile(filepath.Join("..", "CHANGELOG.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(changelog), "## Unreleased") {
		t.Fatal("CHANGELOG must use an Unreleased section instead of a mutable candidate/stable label")
	}
}

func TestReadmeOwnsNewUserOnboarding(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, required := range []string{
		"git clone https://github.com/yorologo/MCP-Pi.git",
		"sudo ./install.sh",
		"mcp-gateway setup",
		"Check Effective Access",
		"mcp-gateway status",
		"mcp-gateway doctor",
	} {
		if !strings.Contains(text, required) {
			t.Errorf("README onboarding is missing %q", required)
		}
	}
}

func TestOperationalContractsRemainExplicit(t *testing.T) {
	checks := map[string][]string{
		"mcp-adapter/cli.go": {
			"Confirm new password for",
			"MCP_ADMIN_PORT must be an integer between 1 and 65535",
			"benchmark iterations must be at least 1",
		},
		"install.sh": {
			"--check",
			"--rollback",
			"INSTALL_VERIFIED",
			"admin_bind_default=127.0.0.1",
			"admin-bootstrap.token",
			"mcp-gateway.previous-install",
		},
		"scripts/deploy-pi.sh": {
			"MCP_PI_RESUMABLE_JOB_ID",
			"MCP_DEPLOY_ALLOW_DIRECT",
			"CONTROL_PLANE_RESTART=EXPECTED",
			"CONTROL_PLANE_RESTORED",
			"ROLLBACK_VERIFIED",
			`"runtime": "go-only"`,
			"umask 022",
		},
		"scripts/build-release-package.sh": {
			"release packaging requires a clean worktree",
			"GOARCH=arm GOARM=6",
			"runtime=go-only",
			"chmod -R u=rwX,go=rX",
		},
		"config/systemd/mcp-gateway-network-recovery": {
			"NETWORK_RECOVERY_ROUTE_CHANGED",
			"active_interface_differs_from_usb_baseline",
			"systemctl try-restart --no-block",
		},
		"config/systemd/mcp-gateway-tunnel.service": {
			"Restart=always",
			"RestartPreventExitStatus=2",
		},
	}
	for rel, required := range checks {
		data, err := os.ReadFile(filepath.Join("..", filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		for _, token := range required {
			if !strings.Contains(text, token) {
				t.Errorf("%s missing contract token %q", rel, token)
			}
		}
	}
}

func TestReleasePackageUsesConsolidatedOperatorDocs(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "scripts", "build-release-package.sh"))
	if err != nil {
		t.Fatal(err)
	}
	builder := string(data)
	for _, doc := range []string{"configuration.md", "operations.md", "recovery.md", "architecture.md", "security.md"} {
		if !strings.Contains(builder, doc) {
			t.Errorf("release package builder missing CURRENT operator doc %s", doc)
		}
	}
	for _, obsolete := range []string{"installation.md", "admin-console.md", "troubleshooting.md", "project-state.md"} {
		if strings.Contains(builder, obsolete) {
			t.Errorf("release package builder still includes redundant doc %s", obsolete)
		}
	}
}

func TestTaggedReleaseWaitsForValidationAndReusesCanonicalBundle(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	workflow := string(data)
	for _, required := range []string{
		"tags: ['v*']",
		"release:",
		"needs: validate",
		"contents: write",
		"scripts/build-release-package.sh",
		"git fetch --force origin",
		"git cat-file -t",
		"--verify-tag",
		"gh release create",
	} {
		if !strings.Contains(workflow, required) {
			t.Errorf("tag release workflow missing %q", required)
		}
	}
}

func TestCIVerifiesSystemdUnitsWithUpstreamAnalyzer(t *testing.T) {
	workflowBytes, err := os.ReadFile(filepath.Join("..", ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	gateBytes, err := os.ReadFile(filepath.Join("..", "scripts", "validate-release.sh"))
	if err != nil {
		t.Fatal(err)
	}
	workflow, gates := string(workflowBytes), string(gateBytes)
	if !strings.Contains(workflow, "scripts/validate-release.sh linux") ||
		!strings.Contains(gates, "systemd-analyze verify config/systemd/*.service config/systemd/*.timer config/systemd/*.target") {
		t.Fatal("CI must reuse the native Linux gate including systemd unit verification")
	}
}

func TestApplianceTargetIsCanonicalLifecycleUnit(t *testing.T) {
	root := filepath.Join("..", "config", "systemd")
	data, err := os.ReadFile(filepath.Join(root, "mcp-gateway.target"))
	if err != nil {
		t.Fatal(err)
	}
	target := string(data)
	for _, required := range []string{
		"Requires=mcp-gateway-admin.service mcp-gateway-mcp.service mcp-gateway-postboot.service",
		"Wants=mcp-gateway-maintenance.timer",
		"WantedBy=multi-user.target",
	} {
		if !strings.Contains(target, required) {
			t.Errorf("appliance target missing %q", required)
		}
	}

	maintenanceData, err := os.ReadFile(filepath.Join(root, "mcp-gateway-maintenance.service"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(maintenanceData), "PartOf=mcp-gateway.target") {
		t.Fatal("maintenance oneshot must not be restart-coupled to the appliance target")
	}

	for _, unit := range []string{
		"mcp-gateway-admin.service",
		"mcp-gateway-mcp.service",
		"mcp-gateway-gemini.service",
		"mcp-gateway-cloudflared.service",
		"mcp-gateway-tunnel.service",
		"mcp-gateway-maintenance.timer",
		"mcp-gateway-postboot.service",
	} {
		data, err := os.ReadFile(filepath.Join(root, unit))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), "PartOf=mcp-gateway.target") {
			t.Errorf("%s is not tied to appliance lifecycle", unit)
		}
	}
}

func TestDoctorUsesTargetLifecycleSemantics(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("internal", "core", "appliance.go"))
	if err != nil {
		t.Fatal(err)
	}
	core := string(data)
	if !strings.Contains(core, "timerActive := units[gatewayMaintenanceTimerUnit].state(false) == \"active\"") {
		t.Fatal("Doctor must verify the maintenance timer by active lifecycle state")
	}
	if strings.Contains(core, "units[gatewayMaintenanceTimerUnit].enablement()") {
		t.Fatal("Doctor must not require independent timer enablement under mcp-gateway.target")
	}
	units, err := os.ReadFile(filepath.Join("internal", "core", "doctor_units.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(units), "localObservationOutput(ctx, 5*time.Second, serviceObservationLimit") {
		t.Fatal("local readiness probe must retain a bounded Raspberry Pi-compatible timeout")
	}
}

func TestPostbootWaitsForRealMCPReadiness(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "config", "systemd", "mcp-gateway-postboot.service"))
	if err != nil {
		t.Fatal(err)
	}
	unit := string(data)
	for _, required := range []string{
		"ExecStartPre=/usr/bin/curl",
		"--retry 60",
		"--retry-max-time 90",
		"--retry-connrefused",
		"--max-time 2",
		"http://127.0.0.1:8090/ready",
	} {
		if !strings.Contains(unit, required) {
			t.Errorf("postboot service missing readiness gate token %q", required)
		}
	}
	if strings.Contains(unit, "ExecStartPre=/bin/sleep") {
		t.Error("postboot readiness must not depend on a fixed sleep")
	}
}

func TestPostbootRunsAfterOptionalIngressStartup(t *testing.T) {
	unitData, err := os.ReadFile(filepath.Join("..", "config", "systemd", "mcp-gateway-postboot.service"))
	if err != nil {
		t.Fatal(err)
	}
	unit := string(unitData)
	for _, token := range []string{
		"After=mcp-gateway-mcp.service mcp-gateway-admin.service mcp-gateway-gemini.service mcp-gateway-cloudflared.service mcp-gateway-tunnel.service",
	} {
		if !strings.Contains(unit, token) {
			t.Errorf("postboot unit missing ordering contract token %q", token)
		}
	}

	installData, err := os.ReadFile(filepath.Join("..", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	installer := string(installData)
	if !strings.Contains(installer, "systemctl restart mcp-gateway.target") {
		t.Fatal("installer lifecycle must restart the canonical appliance target")
	}
	if !strings.Contains(installer, "Compatibility for rollback to the immediately previous release") {
		t.Fatal("installer must retain the bounded one-release fallback needed to roll back from the first target-based release")
	}
}

func TestGeminiIngressSupportsPrivateTunnelRoute(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "config", "systemd", "mcp-gateway-gemini.service"))
	if err != nil {
		t.Fatal(err)
	}
	unit := string(data)
	for _, required := range []string{
		"-bind 0.0.0.0:8092",
		"-auth-token-file /home/mcp-gateway/.config/mcp-gateway/gemini-mcp.token",
		"-client-id gemini-main",
		"-allowed-hosts gemini-mcp.internal",
	} {
		if !strings.Contains(unit, required) {
			t.Errorf("Gemini service missing private-tunnel contract token %q", required)
		}
	}
}

func TestCloudflaredConnectorLifecycleContract(t *testing.T) {
	unitData, err := os.ReadFile(filepath.Join("..", "config", "systemd", "mcp-gateway-cloudflared.service"))
	if err != nil {
		t.Fatal(err)
	}
	unit := string(unitData)
	for _, required := range []string{
		"Wants=network-online.target mcp-gateway-gemini.service",
		"After=network-online.target mcp-gateway-gemini.service",
		"ExecCondition=/usr/bin/test -s /home/mcp-gateway/.config/mcp-gateway/cloudflared.token",
		"ExecStart=/usr/local/bin/cloudflared tunnel --no-autoupdate run --token-file /home/mcp-gateway/.config/mcp-gateway/cloudflared.token",
		"Restart=on-failure",
	} {
		if !strings.Contains(unit, required) {
			t.Errorf("cloudflared unit missing %q", required)
		}
	}
	if strings.Contains(unit, "Requires=mcp-gateway-gemini.service") {
		t.Error("cloudflared must not stop permanently when Gemini is restarted")
	}

	installData, err := os.ReadFile(filepath.Join("..", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(installData), "systemctl is-enabled --quiet mcp-gateway-cloudflared") {
		t.Error("installer must preserve explicitly enabled cloudflared service")
	}

	deployData, err := os.ReadFile(filepath.Join("..", "scripts", "deploy-pi.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(deployData), "CLOUDFLARED_WAS_ENABLED") {
		t.Error("deploy acceptance must preserve cloudflared enabled state")
	}
}

func TestLifecyclePreservesRollbackRegistryBeforeMigration(t *testing.T) {
	readText := func(rel string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join("..", filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		return string(data)
	}

	installer := readText("install.sh")
	if !strings.Contains(installer, `backup -timeout 3m -db "$DB_PATH" "$db_backup"`) {
		t.Fatal("installer rollback backup requires an explicit bounded lifecycle budget")
	}

	activation := strings.Index(installer, "Activating root-owned runtime and migrating Registry with services stopped")
	if activation < 0 {
		t.Fatal("installer activation/migration boundary is missing")
	}
	stopRel := strings.Index(installer[activation:], "stop_runtime")
	quiescentRel := strings.Index(installer[activation:], "require_runtime_quiescent")
	promoteRel := strings.Index(installer[activation:], "promote_rollback_set \"$ROLLBACK_STAGE\"")
	detachRel := strings.Index(installer[activation:], "detach_component_boot_links")
	migrateRel := strings.Index(installer[activation:], "migrate -db \"$DB_PATH\"")
	if stopRel < 0 || quiescentRel < 0 || promoteRel < 0 || detachRel < 0 || migrateRel < 0 ||
		stopRel >= quiescentRel || quiescentRel >= promoteRel || promoteRel >= detachRel || detachRel >= migrateRel {
		t.Fatal("installer must stop and prove runtime quiescence before preserving rollback evidence, detaching boot links and migrating")
	}
	if strings.Contains(installer[:activation], "migrate -db \"$DB_PATH\"") {
		t.Fatal("installer must not migrate the live Registry before the activation stop boundary")
	}
	if !strings.Contains(installer[:activation], `save_system_files "$ROLLBACK_STAGE"`) ||
		!strings.Contains(installer[:activation], `"$ROLLBACK_STAGE/registry-backup.path"`) {
		t.Fatal("installer must prepare runtime/system and Registry rollback evidence before the activation boundary")
	}
	if strings.Contains(installer[:activation], `rm -rf "$UNIT_BACKUP"`) {
		t.Fatal("installer must not destroy the previously accepted rollback set before activation")
	}
	if !strings.Contains(installer, `BASE_ENABLED_UNITS="mcp-gateway.target"`) {
		t.Fatal("installer must enable the appliance target as the single base boot entrypoint")
	}
	if !strings.Contains(installer, "recover_interrupted_rollback_set") ||
		!strings.Contains(installer, `[ ! -d "$UNIT_BACKUP" ] && [ -d "$UNIT_BACKUP_OLD" ]`) {
		t.Fatal("installer must recover rollback metadata left by an interrupted promotion")
	}
	if !strings.Contains(installer, `if [ -d "$UNIT_BACKUP" ]; then`) {
		t.Fatal("installer must not discard the previous rollback set while canonical rollback metadata is missing")
	}
	if !strings.Contains(installer, "verify_source_integrity") || !strings.Contains(installer, "sha256sum -c SHA256SUMS") {
		t.Fatal("installer must verify release-bundle checksums before mutation")
	}
	if !strings.Contains(installer, "json_number_array_file") || !strings.Contains(installer, "registry_upgrade_from") {
		t.Fatal("installer backup schema validation must reuse the candidate registry_upgrade_from contract")
	}
	if strings.Contains(installer, "schema: (4|5)") {
		t.Fatal("installer backup schema validation must not freeze a historical schema allowlist")
	}
	for _, required := range []string{
		`systemctl show "$unit" -p LoadState --value`,
		`systemctl show "$unit" -p ActiveState --value`,
		"Runtime did not quiesce within 30s",
		"Could not determine runtime unit state for $unit",
	} {
		if !strings.Contains(installer, required) {
			t.Fatalf("installer bounded quiescence check missing %q", required)
		}
	}
	if strings.Contains(installer, `inactive|failed|unknown|""`) {
		t.Fatal("installer quiescence check must not treat an empty systemd state as inactive")
	}

	rollbackStart := strings.Index(installer, "rollback_runtime() {")
	if rollbackStart < 0 {
		t.Fatal("rollback_runtime function is missing")
	}
	rollbackTail := installer[rollbackStart:]
	rollbackEnd := strings.Index(rollbackTail, "\n}\n\nif [ \"$MODE\" = check ]")
	if rollbackEnd < 0 {
		t.Fatal("rollback_runtime function boundary is missing")
	}
	rollbackBody := rollbackTail[:rollbackEnd]
	preflightRel := strings.Index(rollbackBody, "validate_rollback_preconditions")
	rollbackStopRel := strings.Index(rollbackBody, "stop_runtime")
	rollbackQuiescentRel := strings.Index(rollbackBody, "require_runtime_quiescent")
	moveCurrentRel := strings.Index(rollbackBody, `mv "$INSTALL_DIR" "$failed"`)
	if preflightRel < 0 || rollbackStopRel < 0 || rollbackQuiescentRel < 0 || moveCurrentRel < 0 ||
		preflightRel >= rollbackStopRel || rollbackStopRel >= rollbackQuiescentRel || rollbackQuiescentRel >= moveCurrentRel {
		t.Fatal("rollback must validate prerequisites, stop, prove quiescence and only then move the current runtime")
	}

	deployer := readText("scripts/deploy-pi.sh")
	for _, forbidden := range []string{
		"backup -db \"$db\"",
		"restore -db \"$db\"",
		"migrate -db \"$db\"",
		"sudo mv \"$candidate\" \"$current\"",
	} {
		if strings.Contains(deployer, forbidden) {
			t.Fatalf("deployment must delegate lifecycle mutation to install.sh; found %q", forbidden)
		}
	}
	if !strings.Contains(deployer, "sudo \"$candidate/install.sh\" --check") {
		t.Fatal("deployment must validate the canonical candidate installer")
	}
	if !strings.Contains(deployer, "sudo \"$candidate/install.sh\" --no-setup") {
		t.Fatal("deployment must use install.sh as the single activation/update engine")
	}
	if !strings.Contains(deployer, "sudo '$REMOTE_TARGET_DIR/install.sh' --rollback") {
		t.Fatal("deployment rollback must reuse the installed canonical installer")
	}

	candidateValidation := []string{
		"sha256sum \"$upload/release.tar.gz\"",
		"sudo sha256sum \"$candidate/bin/mcp-gateway-adapter\"",
		"sudo \"$candidate/install.sh\" --check",
		"sudo find \"$candidate\"",
		"sudo systemd-analyze verify \"$candidate/config/systemd/$unit\"",
	}
	for _, required := range candidateValidation {
		if !strings.Contains(deployer, required) {
			t.Errorf("deployment candidate validation missing %q", required)
		}
	}
}

func TestTunnelUnitUsesPackagedDefaultsBeforePrivateOverrides(t *testing.T) {
	unit, err := os.ReadFile(filepath.Join("..", "config", "systemd", "mcp-gateway-tunnel.service"))
	if err != nil {
		t.Fatal(err)
	}
	defaults, err := os.ReadFile(filepath.Join("..", "config", "systemd", "tunnel.env.example"))
	if err != nil {
		t.Fatal(err)
	}
	first := "EnvironmentFile=/home/mcp-gateway/mcp-gateway/config/systemd/tunnel.env.example"
	second := "EnvironmentFile=/home/mcp-gateway/.config/mcp-gateway/tunnel.env"
	if !strings.Contains(string(unit), first+"\n"+second) {
		t.Fatal("packaged defaults must precede required private overrides")
	}
	for _, token := range []string{"MCP_SERVER_URL=http://127.0.0.1:8090/mcp", "MCP_EXTRA_HEADERS=", "MCP_DISCOVERY_EXTRA_HEADERS=", "CONTROL_PLANE_API_KEY=\n", "CONTROL_PLANE_TUNNEL_ID=\n"} {
		if !strings.Contains(string(defaults), token) {
			t.Fatalf("missing packaged default %s", token)
		}
	}
	installer, err := os.ReadFile(filepath.Join("..", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(installer), "config/systemd/tunnel.env.example") {
		t.Fatal("installer must require packaged tunnel defaults")
	}
}
