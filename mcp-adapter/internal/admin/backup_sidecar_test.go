package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mcp-gateway-adapter/internal/sqliteutil"
)

func TestWebBackupVerificationRejectsUnhashedWAL(t *testing.T) {
	srv, _ := setupTestAdminServer(t)
	ctx := context.Background()
	resp := srv.cfg.Core.GatewayBackup(ctx, "fixture", "admin", "")
	if !resp.OK {
		t.Fatal(resp)
	}
	path := resp.Result.(map[string]any)["backup_path"].(string)
	db, err := sqliteutil.OpenRaw(ctx, path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; PRAGMA wal_checkpoint(TRUNCATE);"); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("PRAGMA user_version=5"); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil || string(before) != string(after) {
		t.Fatalf("fixture changed main file err=%v", err)
	}
	rec := httptest.NewRecorder()
	srv.handleMaintenanceVerifyBackup(rec, adminPostForm("/maintenance/verify-backup", url.Values{"backup": {filepath.Base(path)}}))
	if rec.Code != http.StatusUnprocessableEntity || strings.Contains(rec.Body.String(), "SQLite integrity verified") {
		t.Fatalf("sidecar accepted status=%d", rec.Code)
	}
}
