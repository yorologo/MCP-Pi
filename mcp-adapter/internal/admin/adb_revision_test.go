package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"mcp-gateway-adapter/internal/registry"
	"mcp-gateway-adapter/internal/remote"
)

func TestADBStaleFormCannotReactivateRevokedAccess(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	ctx := context.Background()
	const selector = "adb-Fixture._adb-tls-connect._tcp"
	target := registry.Target{ID: "phone", Platform: registry.AndroidADBPlatform, User: "shell", PrivilegePolicy: "never", Enabled: true, ADBSerial: selector, ADBEnabled: true}
	if err := store.AddTarget(ctx, target); err != nil {
		t.Fatal(err)
	}
	old, err := store.GetTargetRecord(ctx, target.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	path := "/targets/phone/adb"
	rev := old.ConfigRevision()
	rec := httptest.NewRecorder()
	srv.handleTargetADB(rec, adminPostForm(path, url.Values{"adb_serial": {selector}, "target_revision": {rev}}), target.ID)
	if rec.Code != http.StatusFound {
		t.Fatalf("disable status=%d body=%s", rec.Code, rec.Body.String())
	}
	disabled, err := store.GetTargetRecord(ctx, target.ID, false)
	if err != nil || disabled.ADBEnabled || disabled.ADBSerial != selector {
		t.Fatalf("disable did not preserve selector: %+v %v", disabled, err)
	}
	rec = httptest.NewRecorder()
	srv.handleTargetADB(rec, adminPostForm(path, url.Values{"adb_serial": {selector}, "adb_enabled": {"on"}, "target_revision": {rev}}), target.ID)
	got, err := store.GetTargetRecord(ctx, target.ID, false)
	if err != nil || got.ADBEnabled || got.ConfigRevision() != disabled.ConfigRevision() {
		t.Fatalf("stale form changed revoked ADB access: status=%d enabled=%v err=%v", rec.Code, got.ADBEnabled, err)
	}
}

func adbTestTargetRevision(t *testing.T, store *registry.Store, id string) string {
	t.Helper()
	current, err := store.GetTargetRecord(context.Background(), id, true)
	if err != nil {
		t.Fatal(err)
	}
	return current.ConfigRevision()
}

func TestADBRevisionFormsAndConflictAreTransparent(t *testing.T) {
	for _, lang := range []string{"en", "es", "pt"} {
		t.Run(lang, func(t *testing.T) {
			srv, store := setupTestAdminServer(t)
			ctx := context.Background()
			const selector = "adb-Fixture._adb-tls-connect._tcp"
			target := registry.Target{ID: "phone", Platform: registry.AndroidADBPlatform, User: "shell", PrivilegePolicy: "never", Enabled: true, ADBSerial: selector, ADBEnabled: true}
			if err := store.AddTarget(ctx, target); err != nil {
				t.Fatal(err)
			}
			if err := store.SetSetting(ctx, "admin_language", lang); err != nil {
				t.Fatal(err)
			}
			f := adminHTTPFixture{srv: srv}
			f.login(t, "testpass")
			page := "/targets/phone/edit"
			action := "/targets/phone/adb"
			get := f.local(http.MethodGet, page, nil)
			rev := adbTestTargetRevision(t, store, "phone")
			if get.Code != 200 || strings.Count(get.Body.String(), "name=\"target_revision\" value=\""+rev+"\"") < 2 {
				t.Fatal("ADB form has no exact displayed revision")
			}
			form := url.Values{"csrf_token": {extractCSRFToken(get.Body.String())}, "target_revision": {rev}, "adb_serial": {selector}}
			if rec := f.local(http.MethodPost, action, form); rec.Code != 302 {
				t.Fatalf("disable status=%d", rec.Code)
			}
			form.Set("adb_enabled", "on")
			if rec := f.local(http.MethodPost, action, form); rec.Code != 302 || rec.Header().Get("Location") != page {
				t.Fatalf("stale status=%d", rec.Code)
			}
			get = f.local(http.MethodGet, page, nil)
			if !strings.Contains(get.Body.String(), translateAdmin(lang, "Target configuration changed in another request. Review current values before retrying.")) {
				t.Fatal("localized conflict missing")
			}
			after, err := store.GetTargetRecord(ctx, "phone", true)
			if err != nil || after.ADBEnabled {
				t.Fatalf("stale save changed access %+v %v", after, err)
			}
			var success, conflict int
			if err := store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='configure_adb' AND success=1").Scan(&success); err != nil {
				t.Fatal(err)
			}
			if err := store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='configure_adb' AND success=0 AND error_code='TARGET_CONFIG_CONFLICT'").Scan(&conflict); err != nil || success != 1 || conflict != 1 {
				t.Fatalf("audit success=%d conflict=%d err=%v", success, conflict, err)
			}
			for _, bad := range []url.Values{
				{"csrf_token": {extractCSRFToken(get.Body.String())}, "adb_serial": {selector}, "adb_enabled": {"on"}},
				{"csrf_token": {extractCSRFToken(get.Body.String())}, "adb_serial": {selector}, "adb_enabled": {"on"}, "target_revision": {after.ConfigRevision(), rev}},
			} {
				if rec := f.local(http.MethodPost, action, bad); rec.Code != http.StatusBadRequest {
					t.Fatalf("ambiguous revision accepted: %d", rec.Code)
				}
			}
			form.Set("csrf_token", extractCSRFToken(get.Body.String()))
			form.Set("target_revision", after.ConfigRevision())
			if rec := f.local(http.MethodPost, action, form); rec.Code != 302 {
				t.Fatalf("fresh enable status=%d", rec.Code)
			}
			list := f.local(http.MethodGet, "/targets", nil)
			if !strings.Contains(list.Body.String(), translateAdmin(lang, "Enabled — connection not verified")) {
				t.Fatal("list confuses configured with verified state")
			}
		})
	}
}

func TestADBInventorySelectionRejectsStaleTargetAndWithholdsChangedProbe(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	ctx := context.Background()
	target := registry.Target{ID: "phone", Platform: registry.AndroidADBPlatform, User: "shell", PrivilegePolicy: "never", Enabled: true}
	if err := store.AddTarget(ctx, target); err != nil {
		t.Fatal(err)
	}
	const selector = "adb-Fixture._adb-tls-connect._tcp"
	path := "/targets/phone/adb/inventory"
	probe := func(context.Context) ([]remote.ADBCandidate, error) {
		return []remote.ADBCandidate{{Selector: selector, Model: "FixtureModel"}}, nil
	}
	rec := httptest.NewRecorder()
	srv.handleADBInventory(rec, adminPostForm(path, url.Values{}), target.ID, probe)
	rev := adbTestTargetRevision(t, store, target.ID)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), selector) || formTargetRevision(rec.Body.String()) != rev {
		t.Fatalf("selection missing observed revision: %d", rec.Code)
	}
	current, err := store.GetTargetRecord(ctx, target.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	current.DisplayName = "Recently renamed"
	if err := store.UpdateTarget(ctx, current); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	srv.handleTargetADB(rec, adminPostForm("/targets/phone/adb", url.Values{"adb_serial": {selector}, "target_revision": {rev}}), target.ID)
	after, err := store.GetTargetRecord(ctx, target.ID, true)
	if err != nil || after.ADBSerial != "" || after.ADBEnabled || after.DisplayName != current.DisplayName {
		t.Fatalf("stale enrollment changed target: %+v %v", after, err)
	}
	rec = httptest.NewRecorder()
	srv.handleADBInventory(rec, adminPostForm(path, url.Values{}), target.ID, func(ctx context.Context) ([]remote.ADBCandidate, error) {
		current.DisplayName = "Another revision"
		if err := store.UpdateTarget(ctx, current); err != nil {
			t.Fatal(err)
		}
		return probe(ctx)
	})
	if rec.Code != http.StatusServiceUnavailable || strings.Contains(rec.Body.String(), selector) || !strings.Contains(rec.Body.String(), "ADB inventory access changed.") {
		t.Fatalf("inventory escaped changed Target: %d", rec.Code)
	}
}

func TestADBRevocationWithUnreadableIndependentTask(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	ctx := context.Background()
	const selector = "adb-Fixture._adb-tls-connect._tcp"
	target := registry.Target{ID: "phone", Platform: "android-termux", Host: "192.0.2.20", Port: 8022, User: "worker", PrivilegePolicy: "never", Enabled: true, ADBSerial: selector, ADBEnabled: true}
	if err := store.AddTarget(ctx, target); err != nil {
		t.Fatal(err)
	}
	if err := store.AddProject(ctx, registry.Project{ID: "workspace", TargetID: "phone", Root: "/fixture"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().Exec("INSERT INTO project_tasks(target_id,project_id,task_name,argv_json,timeout,enabled) VALUES ('phone','workspace','broken','not-json',30,1)"); err != nil {
		t.Fatal(err)
	}
	path := "/targets/phone/adb"
	form := url.Values{"target_revision": {adbTestTargetRevision(t, store, target.ID)}, "adb_serial": {selector}}
	rec := httptest.NewRecorder()
	srv.handleTargetADB(rec, adminPostForm(path, form), target.ID)
	after, err := store.GetTargetRecord(ctx, target.ID, true)
	if rec.Code != 302 || err != nil || after.ADBEnabled || after.Host != target.Host {
		t.Fatalf("revocation status=%d target=%+v err=%v", rec.Code, after, err)
	}
	form.Set("target_revision", after.ConfigRevision())
	form.Set("adb_enabled", "on")
	rec = httptest.NewRecorder()
	srv.handleTargetADB(rec, adminPostForm(path, form), target.ID)
	after, err = store.GetTargetRecord(ctx, target.ID, true)
	if rec.Code != 500 || err != nil || after.ADBEnabled {
		t.Fatalf("expanded invalid inventory: %d %+v %v", rec.Code, after, err)
	}
}

func TestADBIntentConflictRenderedInOperatorLanguage(t *testing.T) {
	for _, lang := range []string{"en", "es", "pt"} {
		t.Run(lang, func(t *testing.T) {
			srv, store := setupTestAdminServer(t)
			ctx := context.Background()
			target := registry.Target{ID: "phone", Platform: registry.AndroidADBPlatform, User: "shell", PrivilegePolicy: "never", Enabled: true, ADBSerial: "adb-Fixture._adb-tls-connect._tcp", ADBEnabled: true}
			if err := store.AddTarget(ctx, target); err != nil {
				t.Fatal(err)
			}
			if err := store.SetSetting(ctx, "admin_language", lang); err != nil {
				t.Fatal(err)
			}
			f := adminHTTPFixture{srv: srv}
			f.login(t, "testpass")
			page := "/targets/phone/edit"
			get := f.local(http.MethodGet, page, nil)
			rev := adbTestTargetRevision(t, store, "phone")
			// Change the reviewed configuration in the same commit as the diagnostic
			// intent; the Core must reject before any local ADB daemon inventory.
			if _, err := store.DB().Exec("CREATE TRIGGER rename_adb_on_intent AFTER INSERT ON activity WHEN NEW.action='ANDROID_STATUS_ATTEMPT' BEGIN UPDATE targets SET display_name='Reviewed configuration changed' WHERE id='phone'; END"); err != nil {
				t.Fatal(err)
			}
			post := f.local(http.MethodPost, "/targets/phone/adb/test", url.Values{"csrf_token": {extractCSRFToken(get.Body.String())}, "target_revision": {rev}})
			if post.Code != 302 || post.Header().Get("Location") != page {
				t.Fatalf("redirect %d %q", post.Code, post.Header().Get("Location"))
			}
			get = f.local(http.MethodGet, page, nil)
			message := "Target configuration changed during Android diagnostic. Review current Target and access before retrying."
			translated := translateAdmin(lang, message)
			if lang != "en" && translated == message {
				t.Fatal("missing translation")
			}
			if !strings.Contains(get.Body.String(), translated) || !strings.Contains(get.Body.String(), translateAdmin(lang, "No ADB inventory request was started.")) || strings.Contains(get.Body.String(), translateAdmin(lang, "ADB daemon reports Wi-Fi transport for Target '%s'. Peer identity, TLS and boot are not independently verified.")) {
				t.Fatalf("missing localized conflict %s", lang)
			}
			var n int
			if err := store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='ANDROID_STATUS' AND success=0 AND error_code='ADB_CONFIG_CONFLICT' AND json_extract(detail,'$.not_started')=1").Scan(&n); err != nil || n != 1 {
				t.Fatalf("missing terminal audit %d %v", n, err)
			}
		})
	}
}
