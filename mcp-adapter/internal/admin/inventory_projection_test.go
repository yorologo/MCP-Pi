package admin

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"mcp-gateway-adapter/internal/core"
	"mcp-gateway-adapter/internal/policy"
)

func TestInventoryPagesKeepConfiguredScopesIndependentOfTasks(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	defer store.Close()
	ctx := context.Background()
	sql := []string{
		"INSERT INTO targets(id,display_name,platform,host,port,user,privilege_policy,enabled) VALUES ('second-target','Second','linux','127.0.0.2',22,'fixture','never',1),('empty-target','Empty','linux','127.0.0.3',22,'fixture','never',0)",
		"INSERT INTO projects(id,target_id,display_name,root,read_enabled,write_enabled,enabled) VALUES ('test-proj','second-target','Duplicate scoped project','/srv/other',1,0,0),('other','test-target','Other healthy project','/srv/healthy',1,0,1)",
		"INSERT INTO project_tasks(target_id,project_id,task_name,argv_json,timeout,enabled) VALUES ('test-target','test-proj','broken','[\"synthetic-task-sentinel\"]',30,1),('test-target','other','healthy','[\"synthetic-task-sentinel\"]',30,1)",
	}
	for _, stmt := range sql {
		if _, err := store.DB().Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	original, err := store.GetProject(ctx, "test-target", "test-proj", true)
	if err != nil {
		t.Fatal(err)
	}
	f := adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	for _, lang := range []string{"en", "es", "pt"} {
		t.Run(lang, func(t *testing.T) {
			if err := store.SetSetting(ctx, "admin_language", lang); err != nil {
				t.Fatal(err)
			}
			pages := []struct {
				path   string
				wants  []string
				absent []string
			}{
				{"/targets", []string{`data-sort-value="2"`, `data-sort-value="1"`, `data-sort-value="0"`, "empty-target", "second-target", "test-target"}, nil},
				{"/projects?target=test-target", []string{"Test Project", "Other healthy project", original.ConfigRevision()}, []string{"Duplicate scoped project"}},
				{"/projects", []string{"Test Project", "Other healthy project", "Duplicate scoped project", original.ConfigRevision()}, nil},
				{"/projects?target=empty-target", []string{translateAdmin(lang, "No projects configured yet.")}, []string{"Test Project", "Other healthy project"}},
				{"/clients/test-client/grants", []string{`value="test-proj" data-target-id="test-target"`, `value="test-proj" data-target-id="second-target"`, "Other healthy project"}, nil},
			}
			// First verify the ordinary UI. Corrupt only a Task argv afterward
			// without changing the configured Project or grant.
			for _, phase := range []string{"valid", "damaged_task"} {
				if phase == "damaged_task" {
					if _, err := store.DB().Exec("UPDATE project_tasks SET argv_json='not-json' WHERE task_name='broken'"); err != nil {
						t.Fatal(err)
					}
				}
				for _, page := range pages {
					rec := f.local(http.MethodGet, page.path, nil)
					body := rec.Body.String()
					if rec.Code != http.StatusOK || rec.Header().Get("Content-Language") != lang {
						t.Errorf("%s %s status=%d", phase, page.path, rec.Code)
						continue
					}
					for _, want := range page.wants {
						if !strings.Contains(body, want) {
							t.Errorf("%s %s missing %q", phase, page.path, want)
						}
					}
					for _, absent := range append(page.absent, "synthetic-task-sentinel", "not-json") {
						if strings.Contains(body, absent) {
							t.Errorf("%s %s unexpected %q", phase, page.path, absent)
						}
					}
				}
			}
			// The pages may inventory configured metadata, but task detail
			// and authorization/mutation continue to validate actual records.
			rec := f.local(http.MethodGet, "/projects/test-target/test-proj/edit", nil)
			if rec.Code != http.StatusInternalServerError {
				t.Errorf("damaged Task detail status=%d", rec.Code)
			}
			rec = f.local(http.MethodGet, "/projects/test-target/other/edit", nil)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "healthy") {
				t.Error("healthy sibling unavailable")
			}
			// A local effective-access check must use only relevant typed
			// configuration. Do not dispatch an actual remote read here.
			check, err := srv.cfg.Core.CheckToolAccess(ctx, "test-client", "test-target", "test-proj", "read_file", "")
			if err != nil || !check.Allowed {
				t.Fatalf("independent read configuration unavailable: %+v %v", check, err)
			}
			if _, err := store.DB().Exec("INSERT INTO grants(client_id,target_id,project_id,capability,enabled) VALUES ('test-client','test-target','test-proj','tasks',1)"); err != nil {
				t.Fatal(err)
			}
			got := srv.cfg.Core.Invoke(ctx, core.Invocation{ClientID: "test-client", RequestID: "fixture"}, "run_task", map[string]any{"target": "test-target", "project": "test-proj", "task": "broken"})
			if e, ok := got["error"].(map[string]any); got["ok"] != false || !ok || e["code"] != "CORE_INIT_ERROR" {
				t.Error("damaged Task weakened task authorization boundary")
			}
			if _, err := store.DB().Exec("DELETE FROM grants WHERE client_id='test-client' AND capability='tasks'"); err != nil {
				t.Fatal(err)
			}
			decision, err := policy.AuthorizeClient(ctx, store, "test-client", "second-target", "test-proj", "read_file", false)
			if err != nil || decision.Allowed {
				t.Error("duplicate disabled project became authorized")
			}
			rec = f.local(http.MethodGet, "/clients/test-client/grants", nil)
			csrf := extractCSRFToken(rec.Body.String())
			if csrf != "" {
				rec = f.local(http.MethodPost, "/clients/test-client/grants/add", url.Values{"csrf_token": {csrf}, "target_id": {"test-target"}, "project_id": {"test-proj"}, "capability": {"write"}, "enabled": {"on"}})
				if rec.Code != http.StatusUnprocessableEntity {
					t.Errorf("damaged grant scope status=%d", rec.Code)
				}
			}
			var count int
			if err := store.DB().QueryRow("SELECT COUNT(*) FROM grants WHERE client_id='test-client'").Scan(&count); err != nil || count != 1 {
				t.Errorf("grant mutation count=%d err=%v", count, err)
			}
			if _, err := store.DB().Exec("UPDATE project_tasks SET argv_json='[\"synthetic-task-sentinel\"]' WHERE task_name='broken'"); err != nil {
				t.Fatal(err)
			}
		})
	}
	// Metadata-dependent views must still fail closed when their own inputs
	// are unreadable; target counts only describe configured project rows.
	if _, err := store.DB().Exec("UPDATE projects SET read_enabled='not-a-flag' WHERE id='other'"); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/projects", "/clients/test-client/grants"} {
		if rec := f.local(http.MethodGet, path, nil); rec.Code != http.StatusInternalServerError {
			t.Errorf("unreadable project fields %s = %d", path, rec.Code)
		}
	}
	if rec := f.local(http.MethodGet, "/targets", nil); rec.Code != http.StatusOK {
		t.Errorf("configured target counts unavailable: %d", rec.Code)
	}
}

// Benchmark the actual authenticated HTTP entry points with all rendered
// content, not merely the database query. Fixture construction is untimed.
func BenchmarkAdminInventoryPages(b *testing.B) {
	srv, store := setupTestAdminServer(b)
	defer store.Close()
	ctx := context.Background()
	tx, err := store.DB().BeginTx(ctx, nil)
	if err != nil {
		b.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		target := fmt.Sprintf("fixture-%02d", i)
		if _, err := tx.Exec("INSERT INTO targets(id,display_name,platform,host,port,user,privilege_policy,enabled) VALUES (?,?, 'linux','127.0.0.1',22,'fixture','never',1)", target, target); err != nil {
			b.Fatal(err)
		}
		for j := 0; j < 25; j++ {
			project := fmt.Sprintf("project-%02d", j)
			if _, err := tx.Exec("INSERT INTO projects(id,target_id,display_name,root,read_enabled,write_enabled,enabled) VALUES (?,?,?, '/srv/fixture',1,0,1)", project, target, project); err != nil {
				b.Fatal(err)
			}
			for k := 0; k < 10; k++ {
				argv := `["fixture","` + strings.Repeat("x", 1024) + `"]`
				if _, err := tx.Exec("INSERT INTO project_tasks(target_id,project_id,task_name,argv_json,timeout,enabled) VALUES (?,?,?,?,30,1)", target, project, fmt.Sprintf("task-%02d", k), argv); err != nil {
					b.Fatal(err)
				}
			}
		}
	}
	if err := tx.Commit(); err != nil {
		b.Fatal(err)
	}
	f := adminHTTPFixture{srv: srv}
	f.login(b, "testpass")
	for _, path := range []string{"/targets", "/projects", "/clients/test-client/grants"} {
		b.Run(path, func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				rec := f.local(http.MethodGet, path, nil)
				if rec.Code != 200 || rec.Body.Len() == 0 {
					b.Fatalf("status=%d", rec.Code)
				}
			}
		})
	}
}
