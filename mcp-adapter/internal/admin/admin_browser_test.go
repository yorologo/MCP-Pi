package admin

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"golang.org/x/crypto/ssh"
	"mcp-gateway-adapter/internal/discovery"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAdminBrowserSmoke(t *testing.T) {
	debugger := os.Getenv("MCP_ADMIN_BROWSER_CDP")
	if debugger == "" {
		t.Skip("explicit browser profile required")
	}
	srv, store := setupTestAdminServer(t)
	identity := filepath.Join(t.TempDir(), "browser-identity")
	t.Setenv("MCP_GATEWAY_SSH_IDENTITY_FILE", identity)
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(identity+".pub", ssh.MarshalAuthorizedKey(key), 0600); err != nil {
		t.Fatal(err)
	}

	// Synthetic keyscan only for a reserved documentation address. No
	// external device or real host key is involved in the trust journey.
	trustDir := t.TempDir()
	trustPath, trustProbe := filepath.Join(trustDir, "known_hosts"), filepath.Join(trustDir, "probes")
	trustOld, trustNew := syntheticSSHKey(1), syntheticSSHKey(3)
	if err := os.WriteFile(trustPath, []byte("journey-trust ssh-ed25519 "+trustOld+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	shim := "#!/bin/sh\nfor last; do :; done\nif [ \"$last\" = 192.0.2.101 ]; then printf x >> '" + trustProbe + "'; printf '%s\\n' '192.0.2.101 ssh-ed25519 " + trustNew + "'; exit 0; fi\nexit 1\n"
	if err := os.WriteFile(filepath.Join(trustDir, "ssh-keyscan"), []byte(shim), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", trustDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	srv.cfg.Discovery = discovery.NewTargetDiscovery(trustPath)

	if _, err := store.DB().Exec("DELETE FROM grants; DELETE FROM projects; DELETE FROM targets; DELETE FROM ai_clients; UPDATE admin_users SET enabled=0"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srv.cfg.BootstrapTokenFile, []byte("browser-fixture-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(srv.Handler())
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	script, err := filepath.Abs("../../../scripts/admin-browser-smoke.mjs")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "node", script, debugger, server.URL)
	output, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(output), "ADMIN_BROWSER_PASS 84 ") || !strings.Contains(string(output), "ADMIN_LIVE_VISIBILITY_PASS") || !strings.Contains(string(output), "ADMIN_LIVE_RECOVERY_PASS") || !strings.Contains(string(output), "ADMIN_OPERATOR_JOURNEY_PASS") || !strings.Contains(string(output), "ADMIN_ACTIVITY_PAGINATION_PASS") || !strings.Contains(string(output), "ADMIN_CONNECTION_GUIDE_PASS") || !strings.Contains(string(output), "ADMIN_ADB_CLIPBOARD_PASTE_PASS") || !strings.Contains(string(output), "ADMIN_CLIENT_TASK_REVISION_PASS") || !strings.Contains(string(output), "ADMIN_ADB_REVISION_PASS") || !strings.Contains(string(output), "ADMIN_TARGET_EXPLICIT_DIAGNOSTICS_PASS") || !strings.Contains(string(output), "ADMIN_SSH_TRUST_REVISION_PASS") || !strings.Contains(string(output), "ADMIN_EFFECTIVE_ACCESS_PARITY_PASS") {
		t.Fatalf("browser acceptance failed: %v\n%s", err, output)
	}
	t.Log(strings.TrimSpace(string(output)))
	file, err := os.ReadFile(filepath.Join(srv.cfg.ConfigDir, tunnelEnvFilename))
	if err != nil || !strings.Contains(string(file), "CONTROL_PLANE_API_KEY=browser-fixture-key\n") {
		t.Fatal("browser save not reflected in isolated configuration")
	}
	lang, err := store.GetSetting(context.Background(), "admin_language", "")
	if err != nil || lang != "pt" {
		t.Fatal("browser language choice not persisted")
	}
	target, err := store.GetTarget(ctx, "journey-target", true)
	if err != nil || target.Port != 1 || target.PrivilegePolicy != "never" {
		t.Fatalf("browser Target not persisted: %v", err)
	}
	pins, err := os.ReadFile(trustPath)
	scans, scanErr := os.ReadFile(trustProbe)
	if err != nil || scanErr != nil || strings.TrimSpace(string(pins)) != "journey-trust ssh-ed25519 "+trustNew || len(scans) != 3 {
		t.Fatalf("browser trust evidence: pins=%q scans=%q errors=%v/%v", pins, scans, err, scanErr)
	}
	var trustConflicts, trustSuccess int
	if err := store.DB().QueryRowContext(ctx, "SELECT count(*) FROM activity WHERE action='trust_target_ssh_identity' AND success=0 AND error_code='SSH_PIN_CONFLICT'").Scan(&trustConflicts); err != nil || trustConflicts != 1 {
		t.Fatalf("browser trust conflict audit=%d %v", trustConflicts, err)
	}
	if err := store.DB().QueryRowContext(ctx, "SELECT count(*) FROM activity WHERE action='trust_target_ssh_identity' AND success=1").Scan(&trustSuccess); err != nil || trustSuccess != 1 {
		t.Fatalf("browser trust success audit=%d %v", trustSuccess, err)
	}
	adbTarget, err := store.GetTargetRecord(ctx, "journey-adb", true)
	if err != nil || adbTarget.ADBEnabled || adbTarget.ADBSerial != "adb-BrowserFixture._adb-tls-connect._tcp" {
		t.Fatalf("browser stale ADB save changed revocation: %+v %v", adbTarget, err)
	}
	var adbConflicts int
	if err := store.DB().QueryRowContext(ctx, "SELECT count(*) FROM activity WHERE action='configure_adb' AND success=0 AND error_code='TARGET_CONFIG_CONFLICT'").Scan(&adbConflicts); err != nil || adbConflicts != 1 {
		t.Fatalf("browser ADB conflict audit count %d: %v", adbConflicts, err)
	}
	project, err := store.GetProject(ctx, "journey-target", "journey-project", true)
	if err != nil || !project.Read || project.Write {
		t.Fatalf("browser Project not least-privilege: %v", err)
	}
	task, exists := project.Tasks["verify"]
	if !exists || task.Enabled || task.Timeout != 30 || len(task.Argv) != 2 || task.Argv[1] != "fixture" {
		t.Fatal("browser stale Task replay changed the saved restriction")
	}
	client, err := store.GetClient(ctx, "journey-client")
	if err != nil || !client.Enabled {
		t.Fatalf("browser fresh Client enable not persisted: %v", err)
	}
	var conflicts int
	if err := store.DB().QueryRowContext(ctx, "SELECT count(*) FROM activity WHERE success=0 AND error_code IN ('CLIENT_CONFIG_CONFLICT','TASK_CONFIG_CONFLICT')").Scan(&conflicts); err != nil || conflicts != 2 {
		t.Fatalf("browser conflict audit count %d: %v", conflicts, err)
	}
	grants, err := store.ListGrants(ctx, "journey-client")
	if err != nil || len(grants) != 1 || grants[0].Capability != "read" || grants[0].Enabled {
		t.Fatalf("browser grant revoke not persisted: %v", err)
	}
	var n int
	if err := store.DB().QueryRowContext(ctx, "SELECT count(*) FROM activity WHERE action='verify_backup' AND success=1").Scan(&n); err != nil || n != 1 {
		t.Fatalf("browser backup verification audit n=%d err=%v", n, err)
	}

}
