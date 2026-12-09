package admin

import (
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
)

type adminHTTPFixture struct {
	srv    *Server
	cookie *http.Cookie
}

func (f *adminHTTPFixture) request(method, path string, form url.Values, remote string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
	req.Host = "127.0.0.1:8080"
	req.RemoteAddr = remote
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	if f.cookie != nil {
		req.AddCookie(f.cookie)
	}
	rec := httptest.NewRecorder()
	f.srv.Handler().ServeHTTP(rec, req)
	if cookie := extractCookie(rec.Result(), DefaultSessionCookie); cookie != nil {
		f.cookie = cookie
	}
	return rec
}
func (f *adminHTTPFixture) local(method, path string, form url.Values) *httptest.ResponseRecorder {
	return f.request(method, path, form, "127.0.0.1:43210", nil)
}
func (f *adminHTTPFixture) login(t *testing.T, password string) {
	t.Helper()
	rec := f.local(http.MethodGet, "/login", nil)
	csrf := extractCSRFToken(rec.Body.String())
	if rec.Code != http.StatusOK || csrf == "" {
		t.Fatalf("login form unavailable: %d", rec.Code)
	}
	rec = f.local(http.MethodPost, "/login", url.Values{"username": {"admin"}, "password": {password}, "csrf_token": {csrf}})
	if rec.Code != http.StatusFound || f.cookie == nil {
		t.Fatalf("login failed: %d", rec.Code)
	}
}

func TestLocaleCatalogCoversEveryMarkedTemplateString(t *testing.T) {
	re := regexp.MustCompile(`tr\(("(?:[^"\\]|\\.)*")\)`)
	for _, lang := range []string{"es", "pt"} {
		if len(adminTranslations[lang]) == 0 {
			t.Fatalf("empty catalog %s", lang)
		}
		for key := range adminTranslations["es"] {
			if adminTranslations[lang][key] == "" {
				t.Errorf("%s missing %q", lang, key)
			}
		}
		if len(adminTranslations[lang]) != len(adminTranslations["es"]) {
			t.Errorf("catalog key mismatch %s", lang)
		}
	}
	err := fs.WalkDir(templatesFS, "templates", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		raw, err := fs.ReadFile(templatesFS, path)
		if err != nil {
			return err
		}
		for _, match := range re.FindAllStringSubmatch(string(raw), -1) {
			var key string
			if err := json.Unmarshal([]byte(match[1]), &key); err != nil {
				t.Fatal(err)
			}
			for _, lang := range []string{"es", "pt"} {
				if adminTranslations[lang][key] == "" {
					t.Errorf("%s missing %q in %s", lang, key, path)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if translateAdmin("unsupported", "technical.raw_code") != "technical.raw_code" {
		t.Fatal("unsafe fallback")
	}
}

func TestLanguageChoiceDuringSetupPersistsOnlyAfterAuthentication(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	ctx := context.Background()
	if _, err := store.DB().Exec("UPDATE admin_users SET enabled=0"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srv.cfg.BootstrapTokenFile, []byte("fixture-bootstrap\n"), 0600); err != nil {
		t.Fatal(err)
	}
	f := &adminHTTPFixture{srv: srv}
	rec := f.local(http.MethodGet, "/setup", nil)
	csrf := extractCSRFToken(rec.Body.String())
	if rec.Code != http.StatusOK || csrf == "" || !strings.Contains(rec.Body.String(), "English") {
		t.Fatal("initial language picker missing")
	}
	rec = f.local(http.MethodPost, "/language", url.Values{"admin_language": {"es"}, "return_to": {"/setup"}})
	if rec.Code != http.StatusForbidden {
		t.Fatal("anonymous language POST without CSRF allowed")
	}
	rec = f.local(http.MethodPost, "/language", url.Values{"admin_language": {"es"}, "return_to": {"/setup"}, "csrf_token": {csrf}})
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/setup" {
		t.Fatalf("language selection status=%d", rec.Code)
	}
	if lang, _ := store.GetSetting(ctx, "admin_language", ""); lang != "en" {
		t.Fatal("anonymous request changed global locale")
	}
	rec = f.local(http.MethodGet, "/setup", nil)
	csrf = extractCSRFToken(rec.Body.String())
	if rec.Header().Get("Content-Language") != "es" || !strings.Contains(rec.Body.String(), "Configuración inicial del administrador") || !strings.Contains(rec.Body.String(), `<html lang="es"`) {
		t.Fatalf("setup not localized: %d", rec.Code)
	}
	password := "fixture-setup-password"
	rec = f.local(http.MethodPost, "/setup", url.Values{"bootstrap_token": {"fixture-bootstrap"}, "password": {password}, "password_confirm": {password}, "csrf_token": {csrf}})
	if rec.Code != http.StatusFound {
		t.Fatalf("bootstrap failed: %d", rec.Code)
	}
	if lang, _ := store.GetSetting(ctx, "admin_language", ""); lang != "en" {
		t.Fatal("language unexpectedly committed before login")
	}
	f.login(t, password)
	if lang, _ := store.GetSetting(ctx, "admin_language", ""); lang != "es" {
		t.Fatalf("setup locale not persisted: %q", lang)
	}
	rec = f.local(http.MethodGet, "/settings", nil)
	csrf = extractCSRFToken(rec.Body.String())
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Language") != "es" || !strings.Contains(rec.Body.String(), "Idioma de la interfaz") {
		t.Fatal("settings not localized")
	}
	rec = f.local(http.MethodPost, "/language", url.Values{"admin_language": {"xx"}, "csrf_token": {csrf}})
	if rec.Code != http.StatusBadRequest {
		t.Fatal("unsupported language accepted")
	}
	rec = f.local(http.MethodPost, "/language", url.Values{"admin_language": {"pt"}, "csrf_token": {csrf}})
	if rec.Code != http.StatusFound {
		t.Fatalf("language update %d", rec.Code)
	}
	if lang, _ := store.GetSetting(ctx, "admin_language", ""); lang != "pt" {
		t.Fatal("Portuguese not saved")
	}
	// Fresh browser sees the persisted preference without any cookie or JS.
	fresh := &adminHTTPFixture{srv: srv}
	rec = fresh.local(http.MethodGet, "/login", nil)
	if rec.Header().Get("Content-Language") != "pt" || !strings.Contains(rec.Body.String(), "Acesso autenticado obrigatório") {
		t.Fatal("new browser did not inherit global locale")
	}
	rec = f.local(http.MethodGet, "/settings", nil)
	csrf = extractCSRFToken(rec.Body.String())
	if _, err := store.DB().Exec("CREATE TRIGGER reject_language_audit BEFORE INSERT ON activity WHEN NEW.action='admin_language_changed' BEGIN SELECT RAISE(ABORT,'audit unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	rec = f.local(http.MethodPost, "/language", url.Values{"admin_language": {"en"}, "csrf_token": {csrf}})
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatal("language mutation without audit accepted")
	}
	if lang, _ := store.GetSetting(ctx, "admin_language", ""); lang != "pt" {
		t.Fatal("language did not roll back")
	}
}

func TestLocalizedAdminPagesRenderWithStableFormValues(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	f := &adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	for _, lang := range []string{"en", "es", "pt"} {
		if err := store.SetSetting(context.Background(), "admin_language", lang); err != nil {
			t.Fatal(err)
		}
		for _, page := range []string{"/dashboard", "/targets", "/targets/test-target/edit", "/projects", "/clients", "/clients/test-client/grants", "/activity", "/settings", "/system", "/maintenance", "/settings/password", "/connections/chatgpt"} {
			rec := f.local(http.MethodGet, page, nil)
			if rec.Code != http.StatusOK || rec.Header().Get("Content-Language") != lang || !strings.Contains(rec.Body.String(), `<html lang="`+lang+`"`) {
				t.Fatalf("%s %s render status=%d", lang, page, rec.Code)
			}
			if page == "/clients/test-client/grants" && !strings.Contains(rec.Body.String(), `value="target_admin"`) {
				t.Fatalf("capability identifier was translated for %s", lang)
			}
		}
	}
}
