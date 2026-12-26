package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestInvalidFileLimitsCanBeRepairedThroughSettings(t *testing.T) {
	for _, lang := range []string{"en", "es", "pt"} {
		t.Run(lang, func(t *testing.T) {
			srv, store := setupTestAdminServer(t)
			ctx := context.Background()
			for key, val := range map[string]string{"max_file_read_bytes": "fixture-corrupt-value", "max_write_bytes": "10485761", "max_diff_bytes": "0", "admin_language": lang} {
				if err := store.SetSetting(ctx, key, val); err != nil {
					t.Fatal(err)
				}
			}
			user, err := store.GetAdminUser(ctx, "admin")
			if err != nil {
				t.Fatal(err)
			}
			const csrf = "fixture-csrf"
			cookie, err := srv.sessionMgr.Encode(SessionData{Username: "admin", CSRFToken: csrf, LastActive: time.Now(), CredentialBinding: srv.sessionMgr.CredentialBinding("admin", user.PasswordHash)})
			if err != nil {
				t.Fatal(err)
			}
			call := func(method string, form url.Values) *httptest.ResponseRecorder {
				req := httptest.NewRequest(method, "/settings", strings.NewReader(form.Encode()))
				req.Host = "127.0.0.1:8080"
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.AddCookie(&http.Cookie{Name: DefaultSessionCookie, Value: cookie})
				rec := httptest.NewRecorder()
				srv.Handler().ServeHTTP(rec, req)
				return rec
			}
			rec := call(http.MethodGet, nil)
			body := rec.Body.String()
			warning := map[string]string{"en": "Invalid file limits must be corrected before affected file tools can run.", "es": "Los límites de archivo inválidos deben corregirse antes de usar las herramientas afectadas.", "pt": "Os limites de arquivo inválidos devem ser corrigidos antes de usar as ferramentas afetadas."}[lang]
			if rec.Code != 200 || !strings.Contains(body, warning) || strings.Contains(body, "fixture-corrupt-value") || strings.Contains(body, "10485761") {
				t.Errorf("invalid settings not safely repairable: status=%d warning=%t", rec.Code, strings.Contains(body, warning))
			}
			for _, field := range []string{"max_file_read_bytes", "max_write_bytes", "max_diff_bytes"} {
				if !strings.Contains(body, `name="`+field+`" value=""`) {
					t.Errorf("missing blank invalid input %s", field)
				}
			}
			form := url.Values{"settings_revision": {formSettingsRevision(body)}, "csrf_token": {csrf}, "default_timeout": {"30"}, "max_output_bytes": {"262144"}, "max_file_read_bytes": {"1048576"}, "max_write_bytes": {"262144"}, "max_diff_bytes": {"65536"}, "activity_retention": {"5000"}, "admin_timezone": {"UTC"}}
			bad := call(http.MethodPost, url.Values{"csrf_token": {"wrong"}})
			if bad.Code != http.StatusForbidden {
				t.Fatalf("invalid CSRF=%d", bad.Code)
			}
			// A rejected repair must keep the original settings unchanged and
			// return a usable form rather than falling back to a 500 page.
			form.Set("max_diff_bytes", "10485761")
			rec = call(http.MethodPost, form)
			if rec.Code != http.StatusUnprocessableEntity {
				t.Fatalf("invalid repair POST=%d", rec.Code)
			}
			if actual, err := store.GetSetting(ctx, "max_diff_bytes", ""); err != nil || actual != "0" {
				t.Fatalf("rejected update persisted %q %v", actual, err)
			}
			form.Set("max_diff_bytes", "65536")
			rec = call(http.MethodPost, form)
			if rec.Code != 302 {
				t.Fatalf("repair POST=%d", rec.Code)
			}
			for _, key := range []string{"max_file_read_bytes", "max_write_bytes", "max_diff_bytes"} {
				actual, err := store.GetSetting(ctx, key, "")
				if err != nil || actual != form.Get(key) {
					t.Fatalf("setting %s=%q %v", key, actual, err)
				}
			}
			rec = call(http.MethodGet, nil)
			if rec.Code != 200 || strings.Contains(rec.Body.String(), warning) {
				t.Fatalf("warning remained after correction: %d", rec.Code)
			}
		})
	}
}
