package admin

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"mcp-gateway-adapter/internal/registry"
)

var projectRevisionInput = regexp.MustCompile(`name="project_revision" value="([^"]+)"`)

func currentProjectFixture(t *testing.T, store *registry.Store) registry.Project {
	t.Helper()
	p, err := store.GetProject(context.Background(), "test-target", "test-proj", true)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func formProjectRevision(body string) string {
	m := projectRevisionInput.FindStringSubmatch(body)
	if len(m) == 2 {
		return m[1]
	}
	return "legacy-page-without-revision"
}

func TestProjectStaleAdminFormsCannotRestoreRevokedAccess(t *testing.T) {
	for _, tc := range []struct{ action, audit string }{
		{"edit", "update_project"}, {"toggle", "toggle_project"}, {"toggle-read", "toggle_project_read"}, {"toggle-write", "toggle_project_write"},
	} {
		t.Run(tc.action, func(t *testing.T) {
			srv, store := setupTestAdminServer(t)
			ctx := context.Background()
			original := currentProjectFixture(t, store)
			original.Read = true
			original.Write = true
			original.Enabled = true
			if err := store.UpdateProject(ctx, original); err != nil {
				t.Fatal(err)
			}
			f := adminHTTPFixture{srv: srv}
			f.login(t, "testpass")
			page := "/projects"
			if tc.action == "edit" {
				page = "/projects/test-target/test-proj/edit"
			}
			get := f.local(http.MethodGet, page, nil)
			if get.Code != 200 {
				t.Fatalf("GET %d", get.Code)
			}
			form := url.Values{"csrf_token": {extractCSRFToken(get.Body.String())}, "project_revision": {formProjectRevision(get.Body.String())}}
			if tc.action == "edit" {
				form.Set("display_name", "stale edit")
				form.Set("root", original.Root)
				form.Set("read", "on")
				form.Set("write", "on")
				form.Set("enabled", "on")
			}
			// Simulate a concurrent operator revoking the visible permissions and changing root.
			current := currentProjectFixture(t, store)
			current.Read = false
			current.Write = false
			current.Enabled = false
			current.Root = "/srv/revoked"
			if err := store.UpdateProject(ctx, current); err != nil {
				t.Fatal(err)
			}
			rec := f.local(http.MethodPost, "/projects/test-target/test-proj/"+tc.action, form)
			after := currentProjectFixture(t, store)
			if after.Read || after.Write || after.Enabled || after.Root != current.Root || after.DisplayName != current.DisplayName {
				t.Errorf("stale %s restored access or changed current project: %+v", tc.action, after)
			}
			events, err := store.ListActivity(ctx, 20, 0, registry.ActivityFilter{Action: tc.audit})
			if err != nil {
				t.Fatal(err)
			}
			for _, event := range events {
				if event.Action == tc.audit && event.Success {
					t.Errorf("stale request audited as success: %+v", event)
				}
			}
			if rec.Code != http.StatusFound || rec.Header().Get("Location") != page {
				t.Errorf("stale form did not reload current page: %d %q", rec.Code, rec.Header().Get("Location"))
			}
			get = f.local(http.MethodGet, page, nil)
			if !strings.Contains(get.Body.String(), "Project configuration changed") {
				t.Error("conflict was not explained to operator")
			}
		})
	}
}

func TestProjectMissingOrMalformedRevisionDeniesMutation(t *testing.T) {
	for _, rev := range []string{"", "not-a-revision"} {
		t.Run(rev, func(t *testing.T) {
			srv, store := setupTestAdminServer(t)
			f := adminHTTPFixture{srv: srv}
			f.login(t, "testpass")
			get := f.local(http.MethodGet, "/projects", nil)
			original := currentProjectFixture(t, store)
			rec := f.local(http.MethodPost, "/projects/test-target/test-proj/toggle-write", url.Values{"csrf_token": {extractCSRFToken(get.Body.String())}, "project_revision": {rev}})
			after := currentProjectFixture(t, store)
			if rec.Code != 400 || after.Write != original.Write {
				t.Errorf("invalid revision accepted: status=%d write=%v", rec.Code, after.Write)
			}
		})
	}
}

func TestProjectRevisionFreshFormReplayAndTaskIndependence(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	ctx := context.Background()
	f := adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	p := currentProjectFixture(t, store)
	page := f.local(http.MethodGet, "/projects", nil)
	revisions := projectRevisionInput.FindAllStringSubmatch(page.Body.String(), -1)
	if len(revisions) != 3 {
		t.Fatalf("expected three revision-bearing controls, got %d", len(revisions))
	}
	for _, r := range revisions {
		if r[1] != p.ConfigRevision() {
			t.Fatal("control revision mismatch")
		}
	}
	form := url.Values{"csrf_token": {extractCSRFToken(page.Body.String())}, "project_revision": {revisions[0][1]}}
	withoutCSRF := url.Values{"project_revision": {revisions[0][1]}}
	if rec := f.local(http.MethodPost, "/projects/test-target/test-proj/toggle-write", withoutCSRF); rec.Code != 403 {
		t.Fatalf("missing CSRF accepted: %d", rec.Code)
	}
	if rec := f.local(http.MethodPost, "/projects/test-target/test-proj/toggle-write", form); rec.Code != 302 {
		t.Fatalf("fresh toggle failed: %d", rec.Code)
	}
	if !currentProjectFixture(t, store).Write {
		t.Fatal("fresh toggle did not persist")
	}
	if rec := f.local(http.MethodPost, "/projects/test-target/test-proj/toggle-write", form); rec.Code != 302 || !currentProjectFixture(t, store).Write {
		t.Fatal("replay inverted current state")
	}
	edit := f.local(http.MethodGet, "/projects/test-target/test-proj/edit", nil)
	revision := formProjectRevision(edit.Body.String())
	if revision != currentProjectFixture(t, store).ConfigRevision() {
		t.Fatal("edit revision mismatch")
	}
	if err := store.AddTask(ctx, "test-target", "test-proj", "fixture-task", registry.Task{Argv: []string{"echo", "synthetic"}, Timeout: 30, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	post := url.Values{"csrf_token": {extractCSRFToken(edit.Body.String())}, "project_revision": {revision}, "display_name": {"Renamed"}, "root": {p.Root}, "read": {"on"}, "write": {"on"}, "enabled": {"on"}}
	if rec := f.local(http.MethodPost, "/projects/test-target/test-proj/edit", post); rec.Code != 302 || rec.Header().Get("Location") != "/projects" {
		t.Fatalf("task-only change blocked config edit: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	after := currentProjectFixture(t, store)
	if after.DisplayName != "Renamed" || len(after.Tasks) != 1 || !after.Tasks["fixture-task"].Enabled {
		t.Fatalf("task or config lost: %+v", after)
	}
}

func TestProjectRevisionInvalidEditRetainsOriginalPreconditionAcrossLocales(t *testing.T) {
	for _, lang := range []string{"en", "es", "pt"} {
		t.Run(lang, func(t *testing.T) {
			srv, store := setupTestAdminServer(t)
			ctx := context.Background()
			if err := store.SetSetting(ctx, "admin_language", lang); err != nil {
				t.Fatal(err)
			}
			f := adminHTTPFixture{srv: srv}
			f.login(t, "testpass")
			page := "/projects/test-target/test-proj/edit"
			get := f.local(http.MethodGet, page, nil)
			old := formProjectRevision(get.Body.String())
			form := url.Values{"csrf_token": {extractCSRFToken(get.Body.String())}, "project_revision": {old}, "display_name": {"Fixture attempt"}, "root": {""}, "read": {"on"}, "enabled": {"on"}}
			rec := f.local(http.MethodPost, page, form)
			if rec.Code != 422 || formProjectRevision(rec.Body.String()) != old || !strings.Contains(rec.Body.String(), `value="Fixture attempt"`) {
				t.Fatalf("validation lost original form precondition: %d", rec.Code)
			}
			current := currentProjectFixture(t, store)
			current.Root = "/fixture-new-root"
			current.Enabled = false
			if err := store.UpdateProject(ctx, current); err != nil {
				t.Fatal(err)
			}
			form.Set("root", "/fixture-stale-root")
			form.Set("csrf_token", extractCSRFToken(rec.Body.String()))
			rec = f.local(http.MethodPost, page, form)
			if rec.Code != 302 || rec.Header().Get("Location") != page {
				t.Fatalf("retry did not refresh: %d %q", rec.Code, rec.Header().Get("Location"))
			}
			after := currentProjectFixture(t, store)
			if after.Root != current.Root || after.Enabled {
				t.Fatalf("retry restored stale configuration: %+v", after)
			}
			get = f.local(http.MethodGet, page, nil)
			if !strings.Contains(get.Body.String(), translateAdmin(lang, "Project configuration changed in another request. Review current values before retrying.")) || formProjectRevision(get.Body.String()) != after.ConfigRevision() {
				t.Fatalf("no localized conflict/current revision: %s", lang)
			}
		})
	}
}

func TestProjectRevisionDuplicateAndQueryOnlyReject(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	f := adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	page := f.local(http.MethodGet, "/projects", nil)
	p := currentProjectFixture(t, store)
	csrf := extractCSRFToken(page.Body.String())
	for _, tc := range []struct {
		path string
		form url.Values
	}{
		{"/projects/test-target/test-proj/toggle-write", url.Values{"csrf_token": {csrf}, "project_revision": {p.ConfigRevision(), p.ConfigRevision()}}},
		{"/projects/test-target/test-proj/toggle-write?project_revision=" + p.ConfigRevision(), url.Values{"csrf_token": {csrf}}},
		{"/projects/test-target/test-proj/toggle-write", url.Values{"csrf_token": {csrf}, "project_revision": {strings.Repeat("z", 64)}}},
	} {
		if rec := f.local(http.MethodPost, tc.path, tc.form); rec.Code != 400 {
			t.Fatalf("malformed revision accepted: %d", rec.Code)
		}
	}
	if currentProjectFixture(t, store).ConfigRevision() != p.ConfigRevision() {
		t.Fatal("malformed revision changed project")
	}
}

func BenchmarkProjectListViewSerialization(b *testing.B) {
	projects := make([]registry.Project, 200)
	for i := range projects {
		p := registry.Project{ID: fmt.Sprintf("p-%03d", i), TargetID: "fixture", DisplayName: "Fixture project", Root: "/srv/fixture", Read: true, Enabled: true, Tasks: make(map[string]registry.Task)}
		for j := range 10 {
			p.Tasks[fmt.Sprintf("task-%02d", j)] = registry.Task{Argv: []string{"echo", "synthetic", "fixture"}, Timeout: 30, Enabled: true}
		}
		projects[i] = p
	}
	for _, revision := range []bool{false, true} {
		name := "previous_full_view"
		if revision {
			name = "revision_view"
		}
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				var data any = projects
				if revision {
					data = projectListRows(projects)
				}
				got := toTemplateData(data).([]any)
				if len(got) != 200 {
					b.Fatal("project list truncated")
				}
			}
		})
	}
}

func TestProjectRevisionDetectsChangeBetweenAdmissionAndCommit(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	f := adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	page := f.local(http.MethodGet, "/projects", nil)
	p := currentProjectFixture(t, store)
	// A synthetic concurrent state change at the audit boundary must also be
	// rejected by the Registry transaction, not just the Web preflight.
	_, err := store.DB().Exec(`CREATE TRIGGER fixture_project_change_after_attempt AFTER INSERT ON activity
WHEN NEW.action='toggle_project_write_attempt' BEGIN
UPDATE projects SET root='/fixture-concurrent', read_enabled=0, write_enabled=0, enabled=0
WHERE target_id='test-target' AND id='test-proj'; END;`)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"csrf_token": {extractCSRFToken(page.Body.String())}, "project_revision": {p.ConfigRevision()}}
	rec := f.local(http.MethodPost, "/projects/test-target/test-proj/toggle-write", form)
	after := currentProjectFixture(t, store)
	if rec.Code != 302 || after.Root != "/fixture-concurrent" || after.Enabled || after.Read || after.Write {
		t.Fatalf("transaction overwrote changed project: status=%d %+v", rec.Code, after)
	}
	var successes, conflicts int
	if err := store.DB().QueryRow("SELECT COUNT(*) FROM activity WHERE action='toggle_project_write' AND success=1").Scan(&successes); err != nil {
		t.Fatal(err)
	}
	if err := store.DB().QueryRow("SELECT COUNT(*) FROM activity WHERE action='toggle_project_write' AND success=0 AND error_code='PROJECT_CONFIG_CONFLICT'").Scan(&conflicts); err != nil {
		t.Fatal(err)
	}
	if successes != 0 || conflicts != 1 {
		t.Fatalf("incorrect terminal audit successes=%d conflicts=%d", successes, conflicts)
	}
}
