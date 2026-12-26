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

var targetRevisionInput = regexp.MustCompile(`name="target_revision" value="([^"]+)"`)

func formTargetRevision(body string) string {
	if m := targetRevisionInput.FindStringSubmatch(body); len(m) == 2 {
		return m[1]
	}
	return "legacy-page-without-revision"
}

func targetFixture(t *testing.T, store *registry.Store) registry.Target {
	t.Helper()
	got, err := store.GetTargetRecord(context.Background(), "test-target", true)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func targetRevisionForm(t *testing.T, f *adminHTTPFixture, page, action string) url.Values {
	t.Helper()
	get := f.local(http.MethodGet, page, nil)
	if get.Code != 200 {
		t.Fatalf("GET %s: %d", page, get.Code)
	}
	form := url.Values{"csrf_token": {extractCSRFToken(get.Body.String())}, "target_revision": {formTargetRevision(get.Body.String())}}
	if action == "edit" {
		form.Set("display_name", "Old configuration")
		form.Set("platform", "linux")
		form.Set("host", "127.0.0.1")
		form.Set("port", "22")
		form.Set("user", "testuser")
		form.Set("privilege_policy", "never")
		form.Set("enabled", "on")
	} else if action == "privileges/always-allow" {
		form.Set("confirm_target_id", "test-target")
		form.Set("password", "testpass")
	}
	return form
}

func TestStaleTargetFormsNeverRestoreRevokedState(t *testing.T) {
	for _, lang := range []string{"en", "es", "pt"} {
		for _, tc := range []struct{ action, page, audit string }{
			{"edit", "/targets/test-target/edit", "update_target"},
			{"toggle", "/targets", "toggle_target"},
			{"privileges/always-allow", "/targets/test-target/privileges/always-allow", "target_privilege_policy_change"},
		} {
			t.Run(lang+"/"+tc.action, func(t *testing.T) {
				srv, store := setupTestAdminServer(t)
				defer store.Close()
				ctx := context.Background()
				if err := store.SetSetting(ctx, "admin_language", lang); err != nil {
					t.Fatal(err)
				}
				f := adminHTTPFixture{srv: srv}
				f.login(t, "testpass")
				form := targetRevisionForm(t, &f, tc.page, tc.action)
				newer := targetFixture(t, store)
				newer.Enabled = false
				newer.Host = "192.0.2.99"
				newer.User = "newer-fixture"
				newer.DisplayName = "Newer config"
				if err := store.UpdateTarget(ctx, newer); err != nil {
					t.Fatal(err)
				}
				if err := store.SetPrivilegeApproval(ctx, "test-target", "ask_once_per_boot", "test-client", "test-proj", "newer-fixture"); err != nil {
					t.Fatal(err)
				}
				rec := f.local(http.MethodPost, "/targets/test-target/"+tc.action, form)
				after := targetFixture(t, store)
				if after.Enabled || after.Host != newer.Host || after.User != newer.User || after.DisplayName != newer.DisplayName || after.PrivilegePolicy != newer.PrivilegePolicy {
					t.Fatalf("stale request changed new state: enabled=%v host=%s user=%s policy=%s", after.Enabled, after.Host, after.User, after.PrivilegePolicy)
				}
				a, err := store.GetPrivilegeApproval(ctx, "test-target")
				if err != nil || a == nil || a.BootID != "newer-fixture" {
					t.Fatalf("stale request cleared newer approval %+v %v", a, err)
				}
				if rec.Code != 302 || rec.Header().Get("Location") != tc.page {
					t.Errorf("stale page did not reload: %d %s", rec.Code, rec.Header().Get("Location"))
				}
				get := f.local(http.MethodGet, tc.page, nil)
				if !strings.Contains(get.Body.String(), translateAdmin(lang, "Target configuration changed in another request. Review current values before retrying.")) {
					t.Error("localized conflict missing")
				}
				var success, conflict int
				if err := store.DB().QueryRow("SELECT COUNT(*) FROM activity WHERE action=? AND success=1", tc.audit).Scan(&success); err != nil {
					t.Fatal(err)
				}
				if err := store.DB().QueryRow("SELECT COUNT(*) FROM activity WHERE action=? AND success=0 AND error_code='TARGET_CONFIG_CONFLICT'", tc.audit).Scan(&conflict); err != nil || success != 0 || conflict != 1 {
					t.Fatalf("audit success/conflict %d/%d %v", success, conflict, err)
				}
			})
		}
	}
}

func TestTargetConfigMutationRejectsChangeAfterAdmission(t *testing.T) {
	for _, tc := range []struct{ action, page, audit string }{
		{"edit", "/targets/test-target/edit", "update_target"},
		{"toggle", "/targets", "toggle_target"},
		{"privileges/always-allow", "/targets/test-target/privileges/always-allow", "target_privilege_policy_change"},
	} {
		t.Run(tc.action, func(t *testing.T) {
			srv, store := setupTestAdminServer(t)
			defer store.Close()
			f := adminHTTPFixture{srv: srv}
			f.login(t, "testpass")
			form := targetRevisionForm(t, &f, tc.page, tc.action)
			if _, err := store.DB().Exec("CREATE TRIGGER fixture_target_change AFTER INSERT ON activity WHEN NEW.action='" + tc.audit + "_attempt' BEGIN UPDATE targets SET host='192.0.2.88', privilege_policy='ask_always', enabled=0 WHERE id='test-target'; END"); err != nil {
				t.Fatal(err)
			}
			rec := f.local(http.MethodPost, "/targets/test-target/"+tc.action, form)
			got := targetFixture(t, store)
			if got.Host != "192.0.2.88" || got.Enabled || got.PrivilegePolicy != "ask_always" {
				t.Fatalf("concurrent state overwritten %d: %+v", rec.Code, got)
			}
			if rec.Code != 302 || rec.Header().Get("Location") != tc.page {
				t.Fatalf("conflict response %d %s", rec.Code, rec.Header().Get("Location"))
			}
			var successes, conflicts int
			if err := store.DB().QueryRow("SELECT COUNT(*) FROM activity WHERE action=? AND success=1", tc.audit).Scan(&successes); err != nil {
				t.Fatal(err)
			}
			if err := store.DB().QueryRow("SELECT COUNT(*) FROM activity WHERE action=? AND success=0 AND error_code='TARGET_CONFIG_CONFLICT'", tc.audit).Scan(&conflicts); err != nil || successes != 0 || conflicts != 1 {
				t.Fatalf("audit %d/%d %v", successes, conflicts, err)
			}
		})
	}
}

func TestTargetConfigFreshRevisionAndAuditRollback(t *testing.T) {
	for _, tc := range []struct{ action, page, audit string }{
		{"edit", "/targets/test-target/edit", "update_target"},
		{"toggle", "/targets", "toggle_target"},
		{"privileges/always-allow", "/targets/test-target/privileges/always-allow", "target_privilege_policy_change"},
	} {
		t.Run(tc.action, func(t *testing.T) {
			srv, store := setupTestAdminServer(t)
			defer store.Close()
			ctx := context.Background()
			f := adminHTTPFixture{srv: srv}
			f.login(t, "testpass")
			original := targetFixture(t, store)
			form := targetRevisionForm(t, &f, tc.page, tc.action)
			if form.Get("target_revision") != original.ConfigRevision() {
				t.Fatal("wrong revision for target")
			}
			path := "/targets/test-target/" + tc.action
			if err := store.SetPrivilegeApproval(ctx, "test-target", "ask_once_per_boot", "test-client", "test-proj", "fixture-approval"); err != nil {
				t.Fatal(err)
			}
			checkUnchanged := func() {
				t.Helper()
				if got := targetFixture(t, store); got.ConfigRevision() != original.ConfigRevision() {
					t.Fatal("rejected request changed target")
				}
				a, err := store.GetPrivilegeApproval(ctx, "test-target")
				if err != nil || a == nil || a.BootID != "fixture-approval" {
					t.Fatalf("rejected request changed approval: %+v %v", a, err)
				}
			}
			csrf, rev := form.Get("csrf_token"), form.Get("target_revision")
			form.Del("csrf_token")
			if rec := f.local(http.MethodPost, path, form); rec.Code != 403 {
				t.Errorf("CSRF status %d", rec.Code)
			}
			form.Set("csrf_token", csrf)
			checkUnchanged()
			for _, bad := range [][]string{nil, {"invalid"}, {strings.Repeat("z", 64)}, {strings.ToUpper(rev)}, {rev, rev}} {
				if bad == nil {
					form.Del("target_revision")
				} else {
					form["target_revision"] = bad
				}
				if rec := f.local(http.MethodPost, path, form); rec.Code != 400 {
					t.Errorf("invalid form %v status=%d", bad, rec.Code)
				}
				checkUnchanged()
			}
			if rec := f.local(http.MethodPost, path+"?target_revision="+rev, formWithoutTargetRevision(form)); rec.Code != 400 {
				t.Errorf("query-only revision %d", rec.Code)
			}
			checkUnchanged()
			form.Set("target_revision", rev)
			if tc.action == "privileges/always-allow" {
				form.Set("password", "wrong-fixture")
				if rec := f.local(http.MethodPost, path, form); rec.Code != 302 {
					t.Errorf("bad password response %d", rec.Code)
				}
				checkUnchanged()
				form.Set("password", "testpass")
			}
			if _, err := store.DB().Exec("CREATE TRIGGER fixture_reject_target BEFORE INSERT ON activity WHEN NEW.action='" + tc.audit + "' AND NEW.success=1 BEGIN SELECT RAISE(ABORT,'fixture'); END"); err != nil {
				t.Fatal(err)
			}
			if rec := f.local(http.MethodPost, path, form); rec.Code != 500 {
				t.Errorf("audit failure response %d", rec.Code)
			}
			checkUnchanged()
			if _, err := store.DB().Exec("DROP TRIGGER fixture_reject_target"); err != nil {
				t.Fatal(err)
			}
			if rec := f.local(http.MethodPost, path, form); rec.Code != 302 {
				t.Fatalf("fresh mutation response %d", rec.Code)
			}
			after := targetFixture(t, store)
			switch tc.action {
			case "edit":
				if after.DisplayName != "Old configuration" || !after.Enabled {
					t.Fatal("fresh edit not committed")
				}
			case "toggle":
				if after.Enabled {
					t.Fatal("fresh restriction not committed")
				}
			case "privileges/always-allow":
				if after.PrivilegePolicy != "always_allow" {
					t.Fatal("confirmed policy not saved")
				}
			}
			a, err := store.GetPrivilegeApproval(ctx, "test-target")
			if err != nil || a != nil {
				t.Fatalf("approval not cleared: %+v %v", a, err)
			}
			if rec := f.local(http.MethodPost, path, form); rec.Code != 302 || rec.Header().Get("Location") != tc.page {
				t.Errorf("replay not rejected %d", rec.Code)
			}
			if got := targetFixture(t, store); got.ConfigRevision() != after.ConfigRevision() {
				t.Fatal("replay changed current target")
			}
			var count int
			if err := store.DB().QueryRow("SELECT COUNT(*) FROM activity WHERE action=? AND success=1", tc.audit).Scan(&count); err != nil || count != 1 {
				t.Fatalf("success audit count %d %v", count, err)
			}
		})
	}
}

func formWithoutTargetRevision(form url.Values) url.Values {
	copy := make(url.Values, len(form))
	for k, v := range form {
		if k != "target_revision" {
			copy[k] = v
		}
	}
	return copy
}

func TestTargetRestrictionWithUnreadableTaskAndUnavailableRevision(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	defer store.Close()
	f := adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	if _, err := store.DB().Exec("INSERT INTO project_tasks(target_id,project_id,task_name,argv_json,timeout,enabled) VALUES ('test-target','test-proj','broken','not-json',30,1)"); err != nil {
		t.Fatal(err)
	}
	form := targetRevisionForm(t, &f, "/targets", "toggle")
	if rec := f.local(http.MethodPost, "/targets/test-target/toggle", form); rec.Code != 302 || targetFixture(t, store).Enabled {
		t.Fatalf("metadata restriction failed %d", rec.Code)
	}
	form = targetRevisionForm(t, &f, "/targets", "toggle")
	if rec := f.local(http.MethodPost, "/targets/test-target/toggle", form); rec.Code != 500 || targetFixture(t, store).Enabled {
		t.Fatalf("invalid expansion %d", rec.Code)
	}
	if _, err := store.DB().Exec("UPDATE project_tasks SET argv_json='[\"fixture\"]' WHERE task_name='broken'"); err != nil {
		t.Fatal(err)
	}
	if rec := f.local(http.MethodPost, "/targets/test-target/toggle", form); rec.Code != 302 || !targetFixture(t, store).Enabled {
		t.Fatalf("healthy expansion %d", rec.Code)
	}
	if _, err := store.DB().Exec("UPDATE targets SET port='not-a-port' WHERE id='test-target'"); err != nil {
		t.Fatal(err)
	}
	get := f.local(http.MethodGet, "/targets", nil)
	if get.Code != 200 || !strings.Contains(get.Body.String(), "Target configuration unavailable. Review Registry diagnostics.") || !strings.Contains(get.Body.String(), `name="target_revision" value=""`) {
		t.Fatalf("unreadable row hidden or offered a mutation: %d", get.Code)
	}
	if rec := f.local(http.MethodPost, "/targets/test-target/toggle", form); rec.Code != 500 {
		t.Errorf("unreadable target toggle response: %d", rec.Code)
	}
}

func TestTargetInvalidEditRetainsOriginalRevision(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	defer store.Close()
	f := adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	form := targetRevisionForm(t, &f, "/targets/test-target/edit", "edit")
	orig := form.Get("target_revision")
	form.Set("host", "")
	rec := f.local(http.MethodPost, "/targets/test-target/edit", form)
	if rec.Code != 422 || formTargetRevision(rec.Body.String()) != orig {
		t.Fatalf("invalid edit lost precondition: %d", rec.Code)
	}
	newer := targetFixture(t, store)
	newer.Enabled = false
	newer.Host = "192.0.2.79"
	if err := store.UpdateTarget(context.Background(), newer); err != nil {
		t.Fatal(err)
	}
	form.Set("host", "127.0.0.1")
	form.Set("csrf_token", extractCSRFToken(rec.Body.String()))
	if rec := f.local(http.MethodPost, "/targets/test-target/edit", form); rec.Code != 302 {
		t.Fatalf("stale retry response: %d", rec.Code)
	}
	if got := targetFixture(t, store); got.ConfigRevision() != newer.ConfigRevision() {
		t.Fatal("stale invalid form retry overwrote current state")
	}
}
