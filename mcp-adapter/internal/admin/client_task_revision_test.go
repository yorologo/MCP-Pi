package admin

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"mcp-gateway-adapter/internal/registry"
)

func revisionFromPage(body, field string) string {
	re := regexp.MustCompile(`name="` + field + `" value="([^"]+)"`)
	if m := re.FindStringSubmatch(body); len(m) == 2 {
		return m[1]
	}
	return "legacy-page-without-revision"
}

func TestStaleClientAndTaskForms(t *testing.T) {
	for _, lang := range []string{"en", "es", "pt"} {
		for _, action := range []string{"client-edit", "client-toggle", "task-update", "task-delete", "task-add"} {
			t.Run(lang+"/"+action, func(t *testing.T) {
				srv, store := setupTestAdminServer(t)
				defer store.Close()
				ctx := context.Background()
				if err := store.SetSetting(ctx, "admin_language", lang); err != nil {
					t.Fatal(err)
				}
				if err := store.AddTask(ctx, "test-target", "test-proj", "verify", registry.Task{Argv: []string{"echo", "old"}, Timeout: 30, Enabled: true}); err != nil {
					t.Fatal(err)
				}
				f := adminHTTPFixture{srv: srv}
				f.login(t, "testpass")
				page, path, field, msg, audit := "/projects/test-target/test-proj/edit", "/projects/test-target/test-proj/"+action, "task_revision", "Task configuration changed in another request. Review current values before retrying.", strings.ReplaceAll(action, "-", "_")
				if action == "task-update" {
					audit = "update_task"
				} else if action == "task-delete" {
					audit = "delete_task"
				} else if action == "task-add" {
					audit = "add_task"
				}
				if strings.HasPrefix(action, "client-") {
					page = "/clients/test-client/edit"
					path = page
					field = "client_revision"
					msg = "Client configuration changed in another request. Review current values before retrying."
					audit = "update_client"
					if action == "client-toggle" {
						page = "/clients"
						path = "/clients/test-client/toggle"
						audit = "toggle_client"
					}
				}
				get := f.local(http.MethodGet, page, nil)
				if get.Code != 200 {
					t.Fatalf("GET %d", get.Code)
				}
				form := url.Values{"csrf_token": {extractCSRFToken(get.Body.String())}, field: {revisionFromPage(get.Body.String(), field)}}
				if strings.HasPrefix(action, "client-") {
					form.Set("display_name", "Old client")
					form.Set("provider", "Old provider")
					form.Set("protocol", "mcp")
					form.Set("enabled", "on")
					client, err := store.GetClient(ctx, "test-client")
					if err != nil {
						t.Fatal(err)
					}
					client.Enabled = false
					client.DisplayName = "New client"
					if err := store.UpdateClient(ctx, client); err != nil {
						t.Fatal(err)
					}
				} else {
					form.Set("project_revision", revisionFromPage(get.Body.String(), "project_revision"))
					form.Set("task_name", "verify")
					form.Set("argv_json", `["echo","old"]`)
					form.Set("timeout", "30")
					form.Set("task_enabled", "on")
					if action == "task-add" {
						form.Set("task_name", "new-task")
						p, err := store.GetProjectRecord(ctx, "test-target", "test-proj", true)
						if err != nil {
							t.Fatal(err)
						}
						p.Root = "/fixture/changed-root"
						if err := store.UpdateProject(ctx, p); err != nil {
							t.Fatal(err)
						}
					} else if err := store.UpdateTask(ctx, "test-target", "test-proj", "verify", registry.Task{Argv: []string{"echo", "new"}, Timeout: 15, Enabled: false}); err != nil {
						t.Fatal(err)
					}
				}
				rec := f.local(http.MethodPost, path, form)
				if strings.HasPrefix(action, "client-") {
					c, err := store.GetClient(ctx, "test-client")
					if err != nil || c.Enabled || c.DisplayName != "New client" {
						t.Errorf("stale form restored client: %+v %v", c, err)
					}
				} else {
					p, err := store.GetProject(ctx, "test-target", "test-proj", true)
					if err != nil {
						t.Fatal(err)
					}
					if action == "task-add" {
						if _, ok := p.Tasks["new-task"]; ok {
							t.Error("stale form added task under changed root")
						}
					} else {
						task, ok := p.Tasks["verify"]
						if !ok || task.Enabled || len(task.Argv) != 2 || task.Argv[1] != "new" || task.Timeout != 15 {
							t.Errorf("stale form overwrote task: %+v", task)
						}
					}
				}
				if rec.Code != 302 || rec.Header().Get("Location") != page {
					t.Errorf("conflict: %d %s", rec.Code, rec.Header().Get("Location"))
				}
				get = f.local(http.MethodGet, page, nil)
				if !strings.Contains(get.Body.String(), translateAdmin(lang, msg)) {
					t.Error("localized conflict missing")
				}
				var success, conflict int
				if err := store.DB().QueryRow("SELECT count(*) FROM activity WHERE action=? AND success=1", audit).Scan(&success); err != nil {
					t.Fatal(err)
				}
				if err := store.DB().QueryRow("SELECT count(*) FROM activity WHERE action=? AND success=0 AND error_code IN ('CLIENT_CONFIG_CONFLICT','TASK_CONFIG_CONFLICT')", audit).Scan(&conflict); err != nil || success != 0 || conflict != 1 {
					t.Errorf("audit success/conflict=%d/%d %v", success, conflict, err)
				}
			})
		}
	}
}

// A trigger deterministically injects an independent commit after the HTTP
// precondition was accepted but before the audited configuration transaction.
func TestClientTaskRevisionDuringAdmissionAndAuditRollback(t *testing.T) {
	for _, tc := range []struct {
		action, page, path, trigger, stateQuery string
		want                                    int
	}{
		{"update_client", "/clients/test-client/edit", "/clients/test-client/edit", "UPDATE ai_clients SET enabled=0, display_name='newer' WHERE id='test-client'", "SELECT count(*) FROM ai_clients WHERE id='test-client' AND enabled=0 AND display_name='newer'", 1},
		{"toggle_client", "/clients", "/clients/test-client/toggle", "UPDATE ai_clients SET enabled=0, display_name='newer' WHERE id='test-client'", "SELECT count(*) FROM ai_clients WHERE id='test-client' AND enabled=0 AND display_name='newer'", 1},
		{"update_task", "/projects/test-target/test-proj/edit", "/projects/test-target/test-proj/task-update", "UPDATE project_tasks SET timeout=19,enabled=0 WHERE task_name='verify'", "SELECT count(*) FROM project_tasks WHERE task_name='verify' AND timeout=19 AND enabled=0", 1},
		{"delete_task", "/projects/test-target/test-proj/edit", "/projects/test-target/test-proj/task-delete", "UPDATE project_tasks SET timeout=19,enabled=0 WHERE task_name='verify'", "SELECT count(*) FROM project_tasks WHERE task_name='verify' AND timeout=19 AND enabled=0", 1},
		{"add_task", "/projects/test-target/test-proj/edit", "/projects/test-target/test-proj/task-add", "UPDATE projects SET root='/newer' WHERE target_id='test-target' AND id='test-proj'", "SELECT count(*) FROM project_tasks WHERE task_name='new-task'", 0},
	} {
		for _, mode := range []string{"concurrent", "validation_and_audit"} {
			t.Run(tc.action+"/"+mode, func(t *testing.T) {
				srv, store := setupTestAdminServer(t)
				defer store.Close()
				ctx := context.Background()
				if err := store.AddTask(ctx, "test-target", "test-proj", "verify", registry.Task{Argv: []string{"echo", "old"}, Timeout: 30, Enabled: true}); err != nil {
					t.Fatal(err)
				}
				f := adminHTTPFixture{srv: srv}
				f.login(t, "testpass")
				get := f.local(http.MethodGet, tc.page, nil)
				if get.Code != 200 {
					t.Fatal(get.Code)
				}
				form := url.Values{"csrf_token": {extractCSRFToken(get.Body.String())}}
				field := "client_revision"
				if strings.Contains(tc.action, "client") {
					form.Set("client_revision", revisionFromPage(get.Body.String(), "client_revision"))
					form.Set("display_name", "Proposed client")
					form.Set("provider", "fixture")
					form.Set("protocol", "mcp")
				} else {
					field = "project_revision"
					form.Set("project_revision", revisionFromPage(get.Body.String(), field))
					form.Set("task_name", "verify")
					form.Set("argv_json", `["echo","proposed"]`)
					form.Set("timeout", "45")
					if tc.action == "add_task" {
						form.Set("task_name", "new-task")
					} else {
						form.Set("task_revision", revisionFromPage(get.Body.String(), "task_revision"))
					}
				}
				if mode == "concurrent" {
					if _, err := store.DB().Exec("CREATE TRIGGER fixture_change AFTER INSERT ON activity WHEN NEW.action='" + tc.action + "_attempt' BEGIN " + tc.trigger + "; END"); err != nil {
						t.Fatal(err)
					}
					rec := f.local(http.MethodPost, tc.path, form)
					var n int
					if err := store.DB().QueryRow(tc.stateQuery).Scan(&n); err != nil || n != tc.want {
						t.Fatalf("concurrent state overwritten: %d %v", n, err)
					}
					if rec.Code != 302 || rec.Header().Get("Location") != tc.page {
						t.Errorf("conflict %d %s", rec.Code, rec.Header().Get("Location"))
					}
					var success, conflict int
					if err := store.DB().QueryRow("SELECT count(*) FROM activity WHERE action=? AND success=1", tc.action).Scan(&success); err != nil {
						t.Fatal(err)
					}
					if err := store.DB().QueryRow("SELECT count(*) FROM activity WHERE action=? AND success=0 AND error_code IN ('CLIENT_CONFIG_CONFLICT','TASK_CONFIG_CONFLICT')", tc.action).Scan(&conflict); err != nil || success != 0 || conflict != 1 {
						t.Errorf("audit %d/%d %v", success, conflict, err)
					}
					return
				}
				original, err := store.GetClient(ctx, "test-client")
				if err != nil {
					t.Fatal(err)
				}
				oldProject, err := store.GetProject(ctx, "test-target", "test-proj", true)
				if err != nil {
					t.Fatal(err)
				}
				checkUnchanged := func() {
					t.Helper()
					c, err := store.GetClient(ctx, "test-client")
					if err != nil || c.ConfigRevision() != original.ConfigRevision() {
						t.Fatalf("client changed: %+v %v", c, err)
					}
					p, err := store.GetProject(ctx, "test-target", "test-proj", true)
					if err != nil || p.ConfigRevision() != oldProject.ConfigRevision() || len(p.Tasks) != len(oldProject.Tasks) || p.Tasks["verify"].ConfigRevision(p.TargetID, p.ID, "verify") != oldProject.Tasks["verify"].ConfigRevision(p.TargetID, p.ID, "verify") {
						t.Fatalf("task changed: %+v %v", p, err)
					}
				}
				if err := store.SetPrivilegeApproval(ctx, "test-target", "ask_once_per_boot", "test-client", "test-proj", "fixture"); err != nil {
					t.Fatal(err)
				}
				fields := []string{field}
				if form.Has("task_revision") {
					fields = append(fields, "task_revision")
				}
				for _, key := range fields {
					rev := form.Get(key)
					if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(rev) {
						t.Fatalf("missing rendered %s", key)
					}
					for _, invalid := range [][]string{nil, {"bad"}, {strings.ToUpper(rev)}, {strings.Repeat("z", 64)}, {rev, rev}} {
						if invalid == nil {
							form.Del(key)
						} else {
							form[key] = invalid
						}
						if rec := f.local(http.MethodPost, tc.path, form); rec.Code != 400 {
							t.Errorf("invalid %s HTTP %d", key, rec.Code)
						}
						checkUnchanged()
					}
					form.Del(key)
					if rec := f.local(http.MethodPost, tc.path+"?"+key+"="+rev, form); rec.Code != 400 {
						t.Errorf("query-only %s HTTP %d", key, rec.Code)
					}
					form.Set(key, rev)
				}
				if _, err := store.DB().Exec("CREATE TRIGGER fixture_fail BEFORE INSERT ON activity WHEN NEW.action='" + tc.action + "' AND NEW.success=1 BEGIN SELECT RAISE(ABORT,'fixture'); END"); err != nil {
					t.Fatal(err)
				}
				if rec := f.local(http.MethodPost, tc.path, form); rec.Code != 500 {
					t.Errorf("audit failure %d", rec.Code)
				}
				checkUnchanged()
				approval, err := store.GetPrivilegeApproval(ctx, "test-target")
				if err != nil || approval == nil || approval.BootID != "fixture" {
					t.Fatalf("audit rollback lost approval: %+v %v", approval, err)
				}
				if _, err := store.DB().Exec("DROP TRIGGER fixture_fail"); err != nil {
					t.Fatal(err)
				}
				if rec := f.local(http.MethodPost, tc.path, form); rec.Code != 302 {
					t.Errorf("fresh form %d", rec.Code)
				}
				c, err := store.GetClient(ctx, "test-client")
				if err != nil {
					t.Fatal(err)
				}
				p, err := store.GetProject(ctx, "test-target", "test-proj", true)
				if err != nil {
					t.Fatal(err)
				}
				switch tc.action {
				case "update_client", "toggle_client":
					if c.Enabled {
						t.Error("fresh client restriction failed")
					}
					a, err := store.GetPrivilegeApproval(ctx, "test-target")
					if err != nil || a != nil {
						t.Errorf("approval not revoked: %+v %v", a, err)
					}
				case "update_task":
					task := p.Tasks["verify"]
					if task.Enabled || task.Timeout != 45 || len(task.Argv) != 2 || task.Argv[1] != "proposed" {
						t.Errorf("fresh task update failed: %+v", task)
					}
				case "delete_task":
					if _, exists := p.Tasks["verify"]; exists {
						t.Error("fresh delete failed")
					}
				case "add_task":
					if task, exists := p.Tasks["new-task"]; !exists || task.Timeout != 45 {
						t.Errorf("fresh add failed: %+v", task)
					}
				}
			})
		}
	}
}
