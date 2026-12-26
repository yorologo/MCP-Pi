package admin

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAdminMaintenanceReportsRetainedInstallerSnapshots(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	dir := srv.cfg.Core.BackupDirectory()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(filepath.Dir(dir), "install-unit-backup"), 0700); err != nil {
		t.Fatal(err)
	}
	var paths []string
	for i := 0; i < 5; i++ {
		p := filepath.Join(dir, fmt.Sprintf("gateway-pre-install-%02d.db", i))
		if err := os.WriteFile(p, []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
		stamp := time.Unix(int64(100+i), 0)
		if err := os.Chtimes(p, stamp, stamp); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	f := &adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	const warning = "Pre-install snapshots were retained because rollback metadata could not be verified. Routine backup and audit retention completed; maintenance remains incomplete."
	for _, lang := range []string{"en", "es", "pt"} {
		t.Run(lang, func(t *testing.T) {
			if err := store.SetSetting(context.Background(), "admin_language", lang); err != nil {
				t.Fatal(err)
			}
			rec := f.local(http.MethodGet, "/maintenance", nil)
			csrf := extractCSRFToken(rec.Body.String())
			if csrf == "" || rec.Code != http.StatusOK {
				t.Fatalf("maintenance form missing: %d", rec.Code)
			}
			rec = f.local(http.MethodPost, "/maintenance/repair", url.Values{"csrf_token": {csrf}})
			if rec.Code != http.StatusFound {
				t.Fatalf("maintenance POST: %d %s", rec.Code, rec.Body.String())
			}
			rec = f.local(http.MethodGet, "/maintenance", nil)
			body := rec.Body.String()
			translated := translateAdmin(lang, warning)
			if lang != "en" && translated == warning {
				t.Errorf("missing locale %s", lang)
			}
			if rec.Code != http.StatusOK || !strings.Contains(body, translated) || !strings.Contains(body, "installer Registry rollback pointer is missing or malformed") || strings.Contains(body, "Safe gateway maintenance completed successfully.") {
				t.Errorf("partial rollback warning missing or misleading: %d language=%s", rec.Code, lang)
			}
			for _, p := range paths {
				if _, err := os.Stat(p); err != nil {
					t.Errorf("installer snapshot removed: %s", filepath.Base(p))
				}
			}
		})
	}
}
