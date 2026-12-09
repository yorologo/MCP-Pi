package admin

import (
	"context"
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
	if _, err := store.DB().Exec("UPDATE admin_users SET enabled=0"); err != nil {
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
	if err != nil || !strings.Contains(string(output), "ADMIN_BROWSER_PASS 84 ") || !strings.Contains(string(output), "ADMIN_LIVE_VISIBILITY_PASS") || !strings.Contains(string(output), "ADMIN_LIVE_RECOVERY_PASS") {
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
}
