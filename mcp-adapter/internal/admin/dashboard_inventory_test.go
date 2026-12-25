package admin

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func dashboardCard(t *testing.T, body, lang, label string) string {
	t.Helper()
	_, after, ok := strings.Cut(body, translateAdmin(lang, label)+"</div>")
	if !ok {
		t.Fatalf("dashboard card %q missing", label)
	}
	value, _, ok := strings.Cut(after, "</div>")
	if !ok {
		t.Fatalf("dashboard card %q missing value", label)
	}
	return value
}

func TestDashboardInventoryDoesNotHydrateTasks(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	ctx := context.Background()
	if _, err := store.DB().ExecContext(ctx, `INSERT INTO project_tasks(target_id,project_id,task_name,argv_json) VALUES ('test-target','test-proj','malformed','not-json'); INSERT INTO activity(actor,action,success,detail) VALUES ('fixture','fixture_event',1,'PRIVATE_LEGACY_FIXTURE_DETAIL');`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ListProjects(ctx, ""); err == nil {
		t.Fatal("fixture task was not malformed")
	}
	f := &adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	for _, lang := range []string{"en", "es", "pt"} {
		t.Run(lang, func(t *testing.T) {
			if err := store.SetSetting(ctx, "admin_language", lang); err != nil {
				t.Fatal(err)
			}
			rec := f.local(http.MethodGet, "/dashboard", nil)
			if rec.Code != http.StatusOK || rec.Header().Get("Content-Language") != lang {
				t.Fatalf("status=%d lang=%s", rec.Code, rec.Header().Get("Content-Language"))
			}
			body := rec.Body.String()
			if !strings.Contains(body, translateAdmin(lang, "Inventory counts show registered configuration, not validated access or task contents.")) {
				t.Error("missing inventory limitation")
			}
			for _, label := range []string{"Projects", "AI Clients"} {
				if got := dashboardCard(t, body, lang, label); !strings.Contains(got, ">1") || strings.Contains(got, translateAdmin(lang, "Unavailable")) {
					t.Errorf("%s inventory value: %s", label, got)
				}
			}
			if !strings.Contains(body, "fixture_event") || strings.Contains(body, "PRIVATE_LEGACY_FIXTURE_DETAIL") {
				t.Error("dashboard audit metadata missing or private detail exposed")
			}
		})
	}
}

func TestDashboardInventoryFailuresDoNotBecomeZero(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	ctx := context.Background()
	f := &adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	if _, err := store.DB().ExecContext(ctx, "ALTER TABLE projects RENAME TO fixture_projects; UPDATE ai_clients SET enabled='bad'"); err != nil {
		t.Fatal(err)
	}
	rec := f.local(http.MethodGet, "/dashboard", nil)
	body := rec.Body.String()
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d", rec.Code)
	}
	for _, label := range []string{"Projects", "AI Clients"} {
		if got := dashboardCard(t, body, "en", label); !strings.Contains(got, "Unavailable") {
			t.Errorf("%s false count: %s", label, got)
		}
	}
	if got := dashboardCard(t, body, "en", "Enabled Targets"); !strings.Contains(got, ">1 ") || !strings.Contains(got, "/ 1") {
		t.Errorf("target count unexpectedly unavailable: %s", got)
	}
}
