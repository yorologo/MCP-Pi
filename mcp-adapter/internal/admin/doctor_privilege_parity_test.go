package admin

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestMaintenanceDoctorShowsNormalizedPrivilegeWarnings(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	defer store.Close()
	f := &adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	ctx := context.Background()
	if _, err := store.DB().ExecContext(ctx, "UPDATE targets SET privilege_policy=? WHERE id='test-target'; INSERT INTO targets(id,display_name,platform,host,port,user,privilege_policy,enabled) VALUES ('invalid-target','Invalid','linux','127.0.0.1',22,'fixture','unknown',1),('disabled-target','Disabled','linux','127.0.0.1',22,'fixture','always_allow',0)", " \tALWAYS_ALLOW\u00a0"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().ExecContext(ctx, "INSERT INTO grants(client_id,target_id,project_id,capability,enabled) VALUES ('test-client',NULL,NULL,?,1)", "\t target_admin\u00a0"); err != nil {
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
				t.Fatalf("maintenance form status=%d", rec.Code)
			}
			rec = f.local(http.MethodPost, "/maintenance/doctor", url.Values{"scope": {"local"}, "csrf_token": {csrf}})
			body := rec.Body.String()
			for _, want := range []string{"enabled Targets using persistent always_allow: test-target", "enabled Targets with invalid privilege policy: invalid-target", "enabled target_admin grants with wildcard scope: test-client:*/*"} {
				if rec.Code != http.StatusOK || rec.Header().Get("Content-Language") != lang || !strings.Contains(body, want) {
					t.Errorf("warning missing in %s status=%d: %s", lang, rec.Code, want)
				}
			}
			if strings.Contains(body, "no enabled Targets use always_allow") || strings.Contains(body, "no enabled target_admin grants use wildcard scope") || strings.Contains(body, "disabled-target") {
				t.Fatal("false PASS or disabled policy warning")
			}
		})
	}
}
