package admin

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"mcp-gateway-adapter/internal/core"
	"mcp-gateway-adapter/internal/policy"
)

func TestProjectRestrictionsRemainAvailableWithUnreadableTasks(t *testing.T) {
	for _, lang := range []string{"en", "es", "pt"} {
		for _, action := range []string{"toggle", "toggle-read", "toggle-write"} {
			t.Run(lang+"/"+action, func(t *testing.T) {
				srv, store := setupTestAdminServer(t)
				defer store.Close()
				ctx := context.Background()
				original := currentProjectFixture(t, store)
				original.Read, original.Write, original.Enabled = true, true, true
				if err := store.UpdateProject(ctx, original); err != nil {
					t.Fatal(err)
				}
				if _, err := store.DB().Exec("INSERT INTO grants(client_id,target_id,project_id,capability,enabled) VALUES ('test-client','test-target','test-proj','write',1)"); err != nil {
					t.Fatal(err)
				}
				if err := store.SetSetting(ctx, "writes_enabled", "true"); err != nil {
					t.Fatal(err)
				}
				if err := store.SetSetting(ctx, "admin_language", lang); err != nil {
					t.Fatal(err)
				}
				if err := store.SetPrivilegeApproval(ctx, original.TargetID, "ask_once_per_boot", "test-client", original.ID, "fixture-boot"); err != nil {
					t.Fatal(err)
				}
				if _, err := store.DB().Exec("INSERT INTO project_tasks(target_id,project_id,task_name,argv_json,timeout,enabled) VALUES ('test-target','test-proj','broken','not-json',30,1)"); err != nil {
					t.Fatal(err)
				}
				f := adminHTTPFixture{srv: srv}
				f.login(t, "testpass")
				page := f.local(http.MethodGet, "/projects", nil)
				if page.Code != 200 || formProjectRevision(page.Body.String()) != original.ConfigRevision() {
					t.Fatal("recovery control not available")
				}
				form := url.Values{"csrf_token": {extractCSRFToken(page.Body.String())}, "project_revision": {original.ConfigRevision()}}
				path := "/projects/test-target/test-proj/" + action
				audit := "toggle_project" + strings.ReplaceAll(strings.TrimPrefix(action, "toggle"), "-", "_")
				check := func(enabled, read, write bool, approvals, successes int) {
					t.Helper()
					var e, r, w bool
					var root, name, raw string
					if err := store.DB().QueryRow("SELECT enabled,read_enabled,write_enabled,root,display_name FROM projects WHERE id='test-proj' AND target_id='test-target'").Scan(&e, &r, &w, &root, &name); err != nil {
						t.Fatal(err)
					}
					if e != enabled || r != read || w != write || root != original.Root || name != original.DisplayName {
						t.Errorf("state %v/%v/%v want %v/%v/%v", e, r, w, enabled, read, write)
					}
					if err := store.DB().QueryRow("SELECT argv_json FROM project_tasks WHERE task_name='broken'").Scan(&raw); err != nil || raw != "not-json" {
						t.Fatalf("Task modified: %q %v", raw, err)
					}
					var a, s int
					if err := store.DB().QueryRow("SELECT COUNT(*) FROM privilege_approvals WHERE target_id='test-target'").Scan(&a); err != nil {
						t.Fatal(err)
					}
					if err := store.DB().QueryRow("SELECT COUNT(*) FROM activity WHERE action=? AND success=1", audit).Scan(&s); err != nil {
						t.Fatal(err)
					}
					if a != approvals || s != successes {
						t.Errorf("approvals/audit %d/%d want %d/%d", a, s, approvals, successes)
					}
				}
				if rec := f.local(http.MethodPost, path, url.Values{"project_revision": {original.ConfigRevision()}}); rec.Code != 403 {
					t.Errorf("missing CSRF %d", rec.Code)
				}
				check(true, true, true, 1, 0)
				invalid := url.Values{"csrf_token": form["csrf_token"], "project_revision": {"invalid"}}
				if rec := f.local(http.MethodPost, path, invalid); rec.Code != 400 {
					t.Errorf("invalid revision %d", rec.Code)
				}
				check(true, true, true, 1, 0)
				if _, err := store.DB().Exec("CREATE TRIGGER fixture_reject_restriction BEFORE INSERT ON activity WHEN NEW.action='" + audit + "' AND NEW.success=1 BEGIN SELECT RAISE(ABORT,'fixture'); END"); err != nil {
					t.Fatal(err)
				}
				if rec := f.local(http.MethodPost, path, form); rec.Code != 500 {
					t.Errorf("audit failure %d", rec.Code)
				}
				check(true, true, true, 1, 0)
				if _, err := store.DB().Exec("DROP TRIGGER fixture_reject_restriction"); err != nil {
					t.Fatal(err)
				}
				rec := f.local(http.MethodPost, path, form)
				if rec.Code != 302 || rec.Header().Get("Location") != "/projects" {
					t.Fatalf("restriction failed: %d", rec.Code)
				}
				enabled, read, write := action != "toggle", action != "toggle-read", action != "toggle-write"
				check(enabled, read, write, 0, 1)
				if rec := f.local(http.MethodPost, path, form); rec.Code != 302 {
					t.Errorf("stale replay did not reload %d", rec.Code)
				}
				check(enabled, read, write, 0, 1)
				page = f.local(http.MethodGet, "/projects", nil)
				if !strings.Contains(page.Body.String(), translateAdmin(lang, "Project configuration changed in another request. Review current values before retrying.")) {
					t.Error("localized stale conflict missing")
				}
				form.Set("project_revision", formProjectRevision(page.Body.String()))
				// A fresh inverse toggle broadens access and must still validate full task data.
				if rec := f.local(http.MethodPost, path, form); rec.Code != 500 {
					t.Errorf("invalid enable not rejected %d", rec.Code)
				}
				check(enabled, read, write, 0, 1)
				if _, err := store.DB().Exec("UPDATE project_tasks SET argv_json='[\"fixture\"]' WHERE task_name='broken'"); err != nil {
					t.Fatal(err)
				}
				if action == "toggle-read" {
					got := srv.cfg.Core.Invoke(ctx, core.Invocation{ClientID: "test-client", RequestID: "fixture-restriction"}, "read_file", map[string]any{"target": "test-target", "project": "test-proj", "relative_path": "fixture.txt"})
					e, ok := got["error"].(map[string]any)
					if got["ok"] != false || !ok || e["code"] != "TOOL_NOT_ALLOWED" {
						t.Errorf("file read not denied: %+v", got)
					}
				} else {
					tool, code := "read_file", "PROJECT_DISABLED"
					if action == "toggle-write" {
						tool, code = "write_file", "WRITE_NOT_ALLOWED"
					}
					decision, err := policy.AuthorizeClient(ctx, store, "test-client", "test-target", "test-proj", tool, false)
					if err != nil || decision.Allowed || decision.Code != code {
						t.Errorf("revoked capability remained authorized: %+v %v", decision, err)
					}
				}
				if rec := f.local(http.MethodPost, path, form); rec.Code != 302 {
					t.Errorf("valid enable failed %d", rec.Code)
				}
				after := currentProjectFixture(t, store)
				if after.ConfigRevision() != original.ConfigRevision() || len(after.Tasks) != 1 {
					t.Error("healthy enable or task preservation failed")
				}
			})
		}
	}
}

func TestProjectRestrictionNeverBypassesMissingOrUnreadableMetadata(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	defer store.Close()
	f := adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	page := f.local(http.MethodGet, "/projects", nil)
	form := url.Values{"csrf_token": {extractCSRFToken(page.Body.String())}, "project_revision": {formProjectRevision(page.Body.String())}}
	for _, path := range []string{"/projects/missing/test-proj/toggle", "/projects/test-target/missing/toggle"} {
		if rec := f.local(http.MethodPost, path, form); rec.Code != 404 {
			t.Errorf("missing scope %s %d", path, rec.Code)
		}
	}
	if _, err := store.DB().Exec("UPDATE projects SET read_enabled='invalid' WHERE id='test-proj'"); err != nil {
		t.Fatal(err)
	}
	if rec := f.local(http.MethodPost, "/projects/test-target/test-proj/toggle", form); rec.Code != 500 {
		t.Errorf("unreadable project metadata %d", rec.Code)
	}
	var enabled int
	if err := store.DB().QueryRow("SELECT enabled FROM projects WHERE id='test-proj'").Scan(&enabled); err != nil || enabled != 1 {
		t.Fatalf("metadata changed %d %v", enabled, err)
	}
}

// Restrictive controls still compare the revision inside the audited write,
// even when their HTTP preflight deliberately did not hydrate Tasks.
func TestProjectRestrictionRejectsConcurrentConfigurationChange(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	defer store.Close()
	ctx := context.Background()
	original := currentProjectFixture(t, store)
	if _, err := store.DB().Exec("INSERT INTO project_tasks(target_id,project_id,task_name,argv_json,timeout,enabled) VALUES ('test-target','test-proj','broken','not-json',30,1)"); err != nil {
		t.Fatal(err)
	}
	if err := store.SetPrivilegeApproval(ctx, "test-target", "ask_once_per_boot", "test-client", "test-proj", "fixture-boot"); err != nil {
		t.Fatal(err)
	}
	f := adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	page := f.local(http.MethodGet, "/projects", nil)
	if _, err := store.DB().Exec(`CREATE TRIGGER fixture_change_restricted_project AFTER INSERT ON activity
WHEN NEW.action='toggle_project_attempt' BEGIN
UPDATE projects SET root='/fixture-new', read_enabled=0 WHERE target_id='test-target' AND id='test-proj'; END;`); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"csrf_token": {extractCSRFToken(page.Body.String())}, "project_revision": {original.ConfigRevision()}}
	rec := f.local(http.MethodPost, "/projects/test-target/test-proj/toggle", form)
	if rec.Code != 302 || rec.Header().Get("Location") != "/projects" {
		t.Fatalf("conflict response: %d", rec.Code)
	}
	var root string
	var enabled, read bool
	if err := store.DB().QueryRow("SELECT root,enabled,read_enabled FROM projects WHERE target_id='test-target' AND id='test-proj'").Scan(&root, &enabled, &read); err != nil || root != "/fixture-new" || !enabled || read {
		t.Fatalf("new state overwritten: %q %v %v %v", root, enabled, read, err)
	}
	a, err := store.GetPrivilegeApproval(ctx, "test-target")
	if err != nil || a == nil {
		t.Fatalf("conflicted request cleared approval: %+v %v", a, err)
	}
	var success, conflict int
	if err := store.DB().QueryRow("SELECT COUNT(*) FROM activity WHERE action='toggle_project' AND success=1").Scan(&success); err != nil {
		t.Fatal(err)
	}
	if err := store.DB().QueryRow("SELECT COUNT(*) FROM activity WHERE action='toggle_project' AND success=0 AND error_code='PROJECT_CONFIG_CONFLICT'").Scan(&conflict); err != nil || conflict != 1 || success != 0 {
		t.Fatalf("terminal audit %d/%d %v", success, conflict, err)
	}
}
