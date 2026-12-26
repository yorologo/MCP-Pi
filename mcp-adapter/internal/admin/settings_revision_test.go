package admin

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

var settingsRevisionInput = regexp.MustCompile(`name="settings_revision" value="([^"]+)"`)

func formSettingsRevision(body string) string {
	if m := settingsRevisionInput.FindStringSubmatch(body); len(m) == 2 {
		return m[1]
	}
	return "legacy-page-without-revision"
}
func settingsFixtureForm(t *testing.T, f *adminHTTPFixture) url.Values {
	t.Helper()
	rec := f.local(http.MethodGet, "/settings", nil)
	if rec.Code != 200 {
		t.Fatalf("settings GET %d", rec.Code)
	}
	return url.Values{"csrf_token": {extractCSRFToken(rec.Body.String())}, "settings_revision": {formSettingsRevision(rec.Body.String())}, "default_timeout": {"30"}, "max_output_bytes": {"262144"}, "max_file_read_bytes": {"1048576"}, "max_write_bytes": {"262144"}, "max_diff_bytes": {"65536"}, "activity_retention": {"5000"}, "admin_timezone": {"UTC"}}
}
func TestStaleOperationalSettingsDoNotRestoreOldLimits(t *testing.T) {
	for _, tc := range []struct{ key, next string }{
		{"default_timeout", "10"}, {"max_output_bytes", "2048"}, {"max_file_read_bytes", "4096"}, {"max_write_bytes", "4096"}, {"max_diff_bytes", "1024"}, {"activity_retention", "1000"}, {"admin_timezone", "America/Mexico_City"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			srv, store := setupTestAdminServer(t)
			t.Cleanup(func() { _ = store.Close() })
			f := &adminHTTPFixture{srv: srv}
			f.login(t, "testpass")
			form := settingsFixtureForm(t, f)
			if err := store.SetSetting(context.Background(), tc.key, tc.next); err != nil {
				t.Fatal(err)
			}
			rec := f.local(http.MethodPost, "/settings", form)
			if rec.Code != 302 {
				t.Errorf("expected refresh redirect, got %d", rec.Code)
			}
			value, err := store.GetSetting(context.Background(), tc.key, "")
			if err != nil || value != tc.next {
				t.Errorf("stale form restored %s=%q, want %q (err %v)", tc.key, value, tc.next, err)
			}
			var count int
			if err = store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='update_settings' AND success=1").Scan(&count); err != nil || count != 0 {
				t.Errorf("stale form recorded success: %d %v", count, err)
			}
		})
	}
}
func TestOperationalSettingsRevisionRecheckedAfterAttempt(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	t.Cleanup(func() { _ = store.Close() })
	f := &adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	form := settingsFixtureForm(t, f)
	form.Set("admin_timezone", "America/Mexico_City")
	if _, err := store.DB().Exec("CREATE TRIGGER drift_settings AFTER INSERT ON activity WHEN NEW.action='update_settings_attempt' BEGIN UPDATE settings SET value='2048' WHERE key='max_write_bytes'; END"); err != nil {
		t.Fatal(err)
	}
	rec := f.local(http.MethodPost, "/settings", form)
	if rec.Code != 302 {
		t.Errorf("status=%d", rec.Code)
	}
	got, err := store.GetSetting(context.Background(), "max_write_bytes", "")
	if err != nil || got != "2048" {
		t.Errorf("post-attempt drift overwritten: %q %v", got, err)
	}
	got, err = store.GetSetting(context.Background(), "admin_timezone", "")
	if err != nil || got != "UTC" {
		t.Errorf("partial stale edit: %q %v", got, err)
	}
	rec = f.local(http.MethodGet, "/settings", nil)
	if !strings.Contains(rec.Body.String(), "Review the current settings before retrying.") {
		t.Error("missing warning")
	}
}

func TestOperationalSettingsRevisionInvalidAndValidationReplay(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	t.Cleanup(func() { _ = store.Close() })
	f := &adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	for _, tc := range []struct {
		name string
		revs []string
	}{
		{"missing", nil}, {"malformed", []string{"not-a-revision"}}, {"duplicate", []string{strings.Repeat("a", 64), strings.Repeat("b", 64)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			form := settingsFixtureForm(t, f)
			if tc.revs == nil {
				form.Del("settings_revision")
			} else {
				form["settings_revision"] = tc.revs
			}
			form.Set("max_write_bytes", "98765")
			rec := f.local(http.MethodPost, "/settings", form)
			if rec.Code != 302 {
				t.Errorf("status=%d", rec.Code)
			}
			got, err := store.GetSetting(context.Background(), "max_write_bytes", "")
			if err != nil || got != "262144" {
				t.Fatalf("invalid revision changed limit: %q %v", got, err)
			}
		})
	}
	form := settingsFixtureForm(t, f)
	old := form.Get("settings_revision")
	form.Set("default_timeout", "invalid")
	rec := f.local(http.MethodPost, "/settings", form)
	if rec.Code != 422 || formSettingsRevision(rec.Body.String()) != old {
		t.Fatal("invalid form lost original revision")
	}
	if err := store.SetSetting(context.Background(), "max_write_bytes", "2048"); err != nil {
		t.Fatal(err)
	}
	rec = f.local(http.MethodPost, "/settings", form)
	if rec.Code != 302 {
		t.Fatalf("stale invalid form minted a fresh precondition: %d", rec.Code)
	}
	form.Set("default_timeout", "30")
	rec = f.local(http.MethodPost, "/settings", form)
	if rec.Code != 302 {
		t.Fatal("stale correction did not refresh")
	}
	got, err := store.GetSetting(context.Background(), "max_write_bytes", "")
	if err != nil || got != "2048" {
		t.Fatalf("stale correction changed new limit: %q %v", got, err)
	}
}
