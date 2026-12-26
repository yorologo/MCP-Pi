package admin

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestMaintenanceDoctorPreservesIndependentPrivilegeWarnings(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	defer store.Close()
	f := &adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	ctx := context.Background()
	if _, err := store.DB().Exec("UPDATE targets SET privilege_policy='always_allow' WHERE id='test-target'; INSERT INTO projects(id,target_id,display_name,root) VALUES (x'ff','test-target','unrelated','/srv/fixture'); INSERT INTO grants(client_id,target_id,project_id,capability,enabled) VALUES ('test-client',NULL,NULL,' target_admin ',1)"); err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "es", "pt"} {
		t.Run(lang, func(t *testing.T) {
			if err := store.SetSetting(ctx, "admin_language", lang); err != nil {
				t.Fatal(err)
			}
			rec := f.local(http.MethodGet, "/maintenance", nil)
			csrf := extractCSRFToken(rec.Body.String())
			if rec.Code != http.StatusOK || csrf == "" {
				t.Fatalf("form status=%d", rec.Code)
			}
			rec = f.local(http.MethodPost, "/maintenance/doctor", url.Values{"scope": {"local"}, "csrf_token": {csrf}})
			body := rec.Body.String()
			if rec.Code != http.StatusOK || rec.Header().Get("Content-Language") != lang || !strings.Contains(body, "enabled Targets using persistent always_allow: test-target") || !strings.Contains(body, "enabled target_admin grants with wildcard scope: test-client:*/*") || strings.Contains(body, "JSON cannot hold BLOB") {
				t.Fatalf("independent warnings missing in %s status=%d", lang, rec.Code)
			}
		})
	}
}
