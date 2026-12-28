package admin

import (
	"context"
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mcp-gateway-adapter/internal/brand"
	"mcp-gateway-adapter/internal/buildinfo"
	"mcp-gateway-adapter/internal/core"
	"mcp-gateway-adapter/internal/registry"
	"mcp-gateway-adapter/internal/remote"
)

// Test configuration must mirror the appliance's 0700 private directory.
// testing.T.TempDir does not guarantee the permissions of its child directory.
func privateAdminTempDir(t testing.TB) string {
	t.Helper()
	dir, err := os.MkdirTemp(t.TempDir(), "private-")
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func setupTestAdminServer(t testing.TB) (*Server, *registry.Store) {
	t.Helper()
	ctx := context.Background()
	tempDir := privateAdminTempDir(t)
	dbPath := filepath.Join(tempDir, "registry.db")
	if err := registry.MigratePath(ctx, dbPath); err != nil {
		t.Fatalf("failed to initialize registry: %v", err)
	}
	store, err := registry.OpenStore(ctx, dbPath)
	if err != nil {
		t.Fatalf("failed to open registry: %v", err)
	}

	hash, err := GeneratePasswordHash("testpass")
	if err != nil {
		t.Fatalf("failed to hash password: %v", err)
	}
	_, err = store.DB().ExecContext(ctx, `INSERT INTO admin_users(username, password_hash, enabled) VALUES ('admin', ?, 1)`, hash)
	if err != nil {
		t.Fatalf("failed to insert admin user: %v", err)
	}

	_, _ = store.DB().ExecContext(ctx, `INSERT INTO targets(id, display_name, platform, host, port, user, privilege_policy, enabled) VALUES ('test-target', 'Test Target', 'linux', '127.0.0.1', 22, 'testuser', 'never', 1)`)
	_, _ = store.DB().ExecContext(ctx, `INSERT INTO projects(id, target_id, display_name, root, read_enabled, write_enabled, enabled) VALUES ('test-proj', 'test-target', 'Test Project', '/srv/test', 1, 0, 1)`)
	_, _ = store.DB().ExecContext(ctx, `INSERT INTO ai_clients(id, display_name, provider, protocol, enabled) VALUES ('test-client', 'Test AI Client', 'openai', 'mcp', 1)`)
	_, _ = store.DB().ExecContext(ctx, `INSERT INTO grants(client_id, target_id, project_id, capability, enabled) VALUES ('test-client', 'test-target', 'test-proj', 'read', 1)`)

	coreInstance := core.New(store, core.Config{
		GatewayVersion:     buildinfo.GatewayVersion,
		CoreAPIVersion:     buildinfo.CoreAPIVersion,
		ToolCatalogVersion: buildinfo.ToolCatalogVersion,
		MCPProtocol:        buildinfo.MCPProtocol,
		DBPath:             dbPath,
		BackupDir:          filepath.Join(tempDir, "backups"),
	})

	srv, err := NewServer(ServerConfig{
		Host:         "127.0.0.1",
		Port:         8080,
		AllowedHosts: []string{"127.0.0.1", "localhost", "testserver"},
		SecretFile:   filepath.Join(tempDir, "admin-secret"),
		ConfigDir:    tempDir,
		Store:        store,
		Core:         coreInstance,
		Version:      buildinfo.GatewayVersion,
	})
	if err != nil {
		t.Fatalf("failed to create admin server: %v", err)
	}

	return srv, store
}

func extractCookie(res *http.Response, name string) *http.Cookie {
	for _, c := range res.Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func extractCSRFToken(body string) string {
	idx := strings.Index(body, `name="csrf_token" value="`)
	if idx == -1 {
		return ""
	}
	sub := body[idx+len(`name="csrf_token" value="`):]
	end := strings.Index(sub, `"`)
	if end == -1 {
		return ""
	}
	return sub[:end]
}

func adminPostForm(target string, values url.Values) *http.Request {
	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(values.Encode()))
	req.Host = "127.0.0.1:8080"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ctx := context.WithValue(req.Context(), sessionContextKey, &SessionData{
		Username:  "admin",
		CSRFToken: "test-csrf",
	})
	return req.WithContext(ctx)
}

func TestHostHeaderSecurity(t *testing.T) {
	srv, _ := setupTestAdminServer(t)
	handler := srv.Handler()

	// 1. Untrusted host should be rejected with 403 Forbidden
	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	req.Host = "evil.attacker.com"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for untrusted Host header, got %d", rec.Code)
	}

	// 2. Allowed host should succeed
	req = httptest.NewRequest(http.MethodGet, "/login", nil)
	req.Host = "127.0.0.1:8080"
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for allowed Host header, got %d", rec.Code)
	}
}

func TestSecurityHeadersPresent(t *testing.T) {
	srv, _ := setupTestAdminServer(t)
	handler := srv.Handler()

	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	req.Host = "127.0.0.1:8080"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	headers := []string{
		"Content-Security-Policy",
		"X-Content-Type-Options",
		"X-Frame-Options",
		"Referrer-Policy",
		"Permissions-Policy",
		"Cache-Control",
	}

	for _, h := range headers {
		if rec.Header().Get(h) == "" {
			t.Errorf("missing expected security header %s", h)
		}
	}

	if rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Errorf("expected X-Frame-Options: DENY, got %s", rec.Header().Get("X-Frame-Options"))
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("expected X-Content-Type-Options: nosniff, got %s", rec.Header().Get("X-Content-Type-Options"))
	}
}

func TestUnauthenticatedAccessRedirects(t *testing.T) {
	srv, _ := setupTestAdminServer(t)
	handler := srv.Handler()

	protectedURLs := []string{"/dashboard", "/targets", "/projects", "/clients", "/activity", "/settings", "/maintenance"}
	for _, u := range protectedURLs {
		req := httptest.NewRequest(http.MethodGet, u, nil)
		req.Host = "127.0.0.1:8080"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusFound {
			t.Errorf("expected redirect 302 for %s, got %d", u, rec.Code)
		}
		loc := rec.Header().Get("Location")
		if !strings.HasPrefix(loc, "/login") {
			t.Errorf("expected redirect to /login for %s, got %s", u, loc)
		}
	}
}

func TestLoginAndSessionLifecycle(t *testing.T) {
	srv, _ := setupTestAdminServer(t)
	handler := srv.Handler()

	// 1. GET /login to get initial CSRF token and cookie
	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	req.Host = "127.0.0.1:8080"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /login returned %d", rec.Code)
	}

	cookie := extractCookie(rec.Result(), "mcp_admin_session")
	csrfToken := extractCSRFToken(rec.Body.String())
	if csrfToken == "" {
		t.Fatal("failed to extract CSRF token from login page")
	}

	// 2. Failed login attempt (wrong password)
	form := url.Values{
		"username":   {"admin"},
		"password":   {"wrongpassword"},
		"csrf_token": {csrfToken},
	}
	req = httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Host = "127.0.0.1:8080"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("failed login attempt expected status 200 re-render, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Invalid username or password") {
		t.Error("expected error message in body for failed login")
	}

	// 3. Successful login attempt
	form.Set("password", "testpass")
	req = httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Host = "127.0.0.1:8080"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("successful login expected 302 redirect, got %d", rec.Code)
	}
	if rec.Header().Get("Location") != "/dashboard" {
		t.Fatalf("expected redirect to /dashboard, got %s", rec.Header().Get("Location"))
	}

	authCookie := extractCookie(rec.Result(), "mcp_admin_session")
	if authCookie == nil {
		t.Fatal("expected session cookie to be set on successful login")
	}

	// 4. Access authenticated dashboard
	req = httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	req.Host = "127.0.0.1:8080"
	req.AddCookie(authCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /dashboard with auth cookie failed with status %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "Dashboard") {
		t.Error("dashboard page content missing 'Dashboard'")
	}
	if !strings.Contains(body, "admin") {
		t.Error("dashboard does not display logged in user")
	}

	// 5. Test CSRF rejection on mutating endpoint without token
	toggleForm := url.Values{}
	req = httptest.NewRequest(http.MethodPost, "/settings/toggle-writes", strings.NewReader(toggleForm.Encode()))
	req.Host = "127.0.0.1:8080"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(authCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for POST without CSRF token, got %d", rec.Code)
	}

	// 6. Test valid mutating request with CSRF token
	dashCSRF := extractCSRFToken(body)
	if dashCSRF == "" {
		t.Fatal("could not extract CSRF token from dashboard")
	}
	toggleForm.Set("csrf_token", dashCSRF)
	toggleForm.Set("expected", "false")
	toggleForm.Set("desired", "true")

	req = httptest.NewRequest(http.MethodPost, "/settings/toggle-writes", strings.NewReader(toggleForm.Encode()))
	req.Host = "127.0.0.1:8080"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(authCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("expected 302 Found for valid CSRF settings toggle, got %d", rec.Code)
	}
}

func TestAdminPagesRender(t *testing.T) {
	srv, _ := setupTestAdminServer(t)
	handler := srv.Handler()

	// Perform login to get auth cookie
	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	req.Host = "127.0.0.1:8080"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	cookie := extractCookie(rec.Result(), "mcp_admin_session")
	csrfToken := extractCSRFToken(rec.Body.String())

	form := url.Values{
		"username":   {"admin"},
		"password":   {"testpass"},
		"csrf_token": {csrfToken},
	}
	req = httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Host = "127.0.0.1:8080"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	authCookie := extractCookie(rec.Result(), "mcp_admin_session")

	pages := []struct {
		url     string
		content string
	}{
		{"/targets", "Test Target"},
		{"/targets/test-target/edit", "Test Target"},
		{"/projects", "Test Project"},
		{"/clients", "Test AI Client"},
		{"/clients/test-client/grants", "Test Project"},
		{"/activity", "Activity Audit Log"},
		{"/settings", "Settings"},
		{"/maintenance", "Maintenance"},
		{"/system", "System & Diagnostics"},
	}

	for _, p := range pages {
		req = httptest.NewRequest(http.MethodGet, p.url, nil)
		req.Host = "127.0.0.1:8080"
		req.AddCookie(authCookie)
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Errorf("GET %s returned code %d", p.url, rec.Code)
		}
		body := rec.Body.String()
		if !strings.Contains(html.UnescapeString(body), p.content) {
			t.Errorf("GET %s body missing '%s'", p.url, p.content)
		}
		if strings.Contains(body, ">True<") {
			t.Errorf("GET %s rendered boolean True as presentation text", p.url)
		}
	}
}

func TestActivityAttemptFilterAndBadge(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	if _, err := store.DB().ExecContext(context.Background(), `
INSERT INTO activity(actor, action, success, detail)
VALUES ('admin', 'update_settings_attempt', 1, 'attempt-row')
`); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	srv.handleActivity(rec, adminTestRequest(http.MethodGet, "/activity?result=attempt"))
	if rec.Code != http.StatusOK {
		t.Fatalf("attempt filter returned %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "update_settings_attempt") || !strings.Contains(body, ">ATTEMPT<") {
		t.Fatalf("attempt row was not rendered with neutral ATTEMPT result: %s", body)
	}
}

func TestDashboardDistinguishesCoreHealthFromTransport(t *testing.T) {
	srv, _ := setupTestAdminServer(t)
	rec := httptest.NewRecorder()
	srv.handleDashboard(rec, adminTestRequest(http.MethodGet, "/dashboard"))
	if rec.Code != http.StatusOK {
		t.Fatalf("dashboard status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "Local Core") || !strings.Contains(body, "AVAILABLE") || !strings.Contains(body, "does not test the MCP listener") {
		t.Fatalf("dashboard did not report in-process Core readiness: %s", body)
	}
}

func TestTargetCreateRedirectsToSecuritySetup(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	rec := httptest.NewRecorder()
	srv.handleTargetAdd(rec, adminPostForm("/targets/add", url.Values{
		"id":               {"new-target"},
		"display_name":     {"New Target"},
		"platform":         {"linux"},
		"host":             {"127.0.0.2"},
		"port":             {"22"},
		"user":             {"tester"},
		"privilege_policy": {"never"},
		"enabled":          {"on"},
	}))
	if rec.Code != http.StatusFound {
		t.Fatalf("target create status=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Location"); got != "/targets/new-target/edit" {
		t.Fatalf("target create redirect=%q want edit onboarding", got)
	}
	if _, err := store.GetTarget(context.Background(), "new-target", true); err != nil {
		t.Fatalf("created Target missing after redirect: %v", err)
	}
}

func TestInvalidFormsPreserveSubmittedValues(t *testing.T) {
	t.Run("target add", func(t *testing.T) {
		srv, _ := setupTestAdminServer(t)
		rec := httptest.NewRecorder()
		srv.handleTargetAdd(rec, adminPostForm("/targets/add", url.Values{
			"id": {"new-target"}, "display_name": {"Keep Target Name"}, "platform": {"linux"},
			"port": {"22"}, "host": {""}, "user": {"tester"}, "enabled": {"on"},
		}))
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("target invalid form status=%d body=%s", rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		if !strings.Contains(body, `value="new-target"`) || !strings.Contains(body, `value="Keep Target Name"`) {
			t.Fatalf("target submitted values were lost: %s", body)
		}
	})

	t.Run("project edit", func(t *testing.T) {
		srv, store := setupTestAdminServer(t)
		rec := httptest.NewRecorder()
		srv.handleProjectSubroutes(rec, adminPostForm("/projects/test-target/test-proj/edit", url.Values{
			"display_name": {"Changed Project"}, "root": {""}, "read": {"on"}, "enabled": {"on"}, "project_revision": {currentProjectFixture(t, store).ConfigRevision()},
		}))
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("project invalid form status=%d body=%s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), `value="Changed Project"`) {
			t.Fatalf("project submitted values were lost: %s", rec.Body.String())
		}
	})

	t.Run("client edit", func(t *testing.T) {
		srv, store := setupTestAdminServer(t)
		client, err := store.GetClient(context.Background(), "test-client")
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		srv.handleClientSubroutes(rec, adminPostForm("/clients/test-client/edit", url.Values{
			"client_revision": {client.ConfigRevision()}, "display_name": {""}, "provider": {"Keep Provider"}, "protocol": {"mcp"}, "notes": {"Keep Notes"}, "enabled": {"on"},
		}))
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("client invalid form status=%d body=%s", rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		if !strings.Contains(body, `value="Keep Provider"`) || !strings.Contains(body, "Keep Notes") {
			t.Fatalf("client submitted values were lost: %s", body)
		}
	})

	t.Run("settings", func(t *testing.T) {
		srv, store := setupTestAdminServer(t)
		snapshot, err := store.OperationalSettings(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		srv.handleSettings(rec, adminPostForm("/settings", url.Values{
			"settings_revision":   {snapshot.Revision},
			"default_timeout":     {"oops"},
			"max_output_bytes":    {"333333"},
			"max_file_read_bytes": {"444444"},
			"max_write_bytes":     {"555555"},
			"max_diff_bytes":      {"65536"},
			"activity_retention":  {"4321"},
			"admin_timezone":      {"UTC"},
		}))
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("settings invalid form status=%d body=%s", rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		for _, want := range []string{`value="oops"`, `value="333333"`, `value="4321"`} {
			if !strings.Contains(body, want) {
				t.Fatalf("settings submitted value %s was lost: %s", want, body)
			}
		}
	})
}

func TestGrantFormPreservesScopeAndFiltersProjectsByTarget(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	client, err := store.GetClient(context.Background(), "test-client")
	if err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	srv.handleClientGrants(rec, adminPostForm("/clients/test-client/grants/add", url.Values{
		"target_id":  {"test-target"},
		"project_id": {"*"},
		"capability": {"target_admin"},
		"enabled":    {"on"},
	}), client, []string{"add"})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid grant status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{
		`value="test-target" selected`,
		`value="*" selected`,
		`name="capability" value="target_admin" class="mt-1 rounded" data-grant-capability checked`,
		`data-target-id="test-target"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("grant form did not preserve/filter context %q: %s", want, body)
		}
	}
}

func TestDuplicateGrantValidationPreservesFormAndReturns422(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	client, err := store.GetClient(context.Background(), "test-client")
	if err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	srv.handleClientGrants(rec, adminPostForm("/clients/test-client/grants/add", url.Values{
		"target_id":  {"test-target"},
		"project_id": {"test-proj"},
		"capability": {"read"},
		"enabled":    {"on"},
	}), client, []string{"add"})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("duplicate grant status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "duplicate grant already exists") ||
		!strings.Contains(body, `name="capability" value="read" class="mt-1 rounded" data-grant-capability checked`) {
		t.Fatalf("duplicate grant validation did not preserve useful context: %s", body)
	}
}

func TestEffectiveAccessPreservesSelections(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	client, err := store.GetClient(context.Background(), "test-client")
	if err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	srv.handleClientGrants(rec, adminPostForm("/clients/test-client/grants/check", url.Values{
		"target_id":  {"test-target"},
		"project_id": {"test-proj"},
		"tool_name":  {"read_file"},
	}), client, []string{"check"})
	if rec.Code != http.StatusOK {
		t.Fatalf("effective access status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{
		`value="test-target" selected`,
		`value="test-proj" data-target-id="test-target" selected`,
		`value="read_file" selected`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("effective access selection %q was not preserved: %s", want, body)
		}
	}
}

func TestEffectiveRunCommandAccessRequiresConcreteScopeAndPreservesPrivilege(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	client, err := store.GetClient(context.Background(), "test-client")
	if err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	srv.handleClientGrants(rec, adminPostForm("/clients/test-client/grants/check", url.Values{
		"target_id":  {"*"},
		"project_id": {"*"},
		"tool_name":  {"run_command"},
		"privilege":  {"required"},
	}), client, []string{"check"})
	if rec.Code != http.StatusOK {
		t.Fatalf("effective run_command access status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{
		"value=\"run_command\" selected",
		"value=\"required\" selected",
		"CONCRETE_SCOPE_REQUIRED",
		"DENIED",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("effective run_command result missing %q: %s", want, body)
		}
	}
}

func TestMalformedFormFailsClosedBeforeCSRF(t *testing.T) {
	srv, _ := setupTestAdminServer(t)
	handler := srv.Handler()

	get := httptest.NewRequest(http.MethodGet, "/login", nil)
	get.Host = "127.0.0.1:8080"
	getRec := httptest.NewRecorder()
	handler.ServeHTTP(getRec, get)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /login returned %d", getRec.Code)
	}
	cookie := extractCookie(getRec.Result(), "mcp_admin_session")
	csrfToken := extractCSRFToken(getRec.Body.String())
	if cookie == nil || csrfToken == "" {
		t.Fatal("failed to establish session/CSRF fixture")
	}

	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("username=admin&bad=%ZZ"))
	req.Host = "127.0.0.1:8080"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-CSRF-Token", csrfToken)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed form with valid CSRF header returned %d, want 400", rec.Code)
	}
}

func TestProjectTaskAdminCRUD(t *testing.T) {
	srv, store := setupTestAdminServer(t)

	rec := httptest.NewRecorder()
	srv.handleProjectSubroutes(rec, adminPostForm("/projects/test-target/test-proj/task-add", url.Values{
		"project_revision": {currentProjectFixture(t, store).ConfigRevision()},
		"task_name":        {"verify"},
		"argv_json":        {`["go","test","./..."]`},
		"timeout":          {"75"},
		"task_enabled":     {"on"},
	}))
	if rec.Code != http.StatusFound {
		t.Fatalf("task add status=%d body=%s", rec.Code, rec.Body.String())
	}
	project, err := store.GetProject(context.Background(), "test-target", "test-proj", true)
	if err != nil {
		t.Fatal(err)
	}
	task, ok := project.Tasks["verify"]
	if !ok || !task.Enabled || task.Timeout != 75 || len(task.Argv) != 3 || task.Argv[1] != "test" {
		t.Fatalf("unexpected task after Admin add: %+v", task)
	}

	rec = httptest.NewRecorder()
	srv.handleProjectSubroutes(rec, adminPostForm("/projects/test-target/test-proj/task-update", url.Values{
		"project_revision": {project.ConfigRevision()},
		"task_revision":    {task.ConfigRevision("test-target", "test-proj", "verify")},
		"task_name":        {"verify"},
		"argv_json":        {`["go","vet","./..."]`},
		"timeout":          {"45"},
	}))
	if rec.Code != http.StatusFound {
		t.Fatalf("task update status=%d body=%s", rec.Code, rec.Body.String())
	}
	project, err = store.GetProject(context.Background(), "test-target", "test-proj", true)
	if err != nil {
		t.Fatal(err)
	}
	task = project.Tasks["verify"]
	if task.Enabled || task.Timeout != 45 || task.Argv[1] != "vet" {
		t.Fatalf("unexpected task after Admin update: %+v", task)
	}

	rec = httptest.NewRecorder()
	srv.handleProjectSubroutes(rec, adminPostForm("/projects/test-target/test-proj/task-delete", url.Values{
		"project_revision": {project.ConfigRevision()},
		"task_revision":    {task.ConfigRevision("test-target", "test-proj", "verify")},
		"task_name":        {"verify"},
	}))
	if rec.Code != http.StatusFound {
		t.Fatalf("task delete status=%d body=%s", rec.Code, rec.Body.String())
	}
	project, err = store.GetProject(context.Background(), "test-target", "test-proj", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := project.Tasks["verify"]; exists {
		t.Fatal("Admin delete left task in Registry")
	}
}

func TestInitialAdminWebSetupIsOneTimeAndReenablesDisabledAdmin(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	if _, err := store.DB().ExecContext(context.Background(), "UPDATE admin_users SET enabled=0 WHERE username='admin'"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srv.cfg.BootstrapTokenFile, []byte("bootstrap-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	srv.handleSetup(rec, adminPostForm("/setup", url.Values{
		"bootstrap_token":  {"bootstrap-secret"},
		"password":         {"new-password"},
		"password_confirm": {"new-password"},
	}))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login" {
		t.Fatalf("setup status=%d location=%q body=%s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}

	adminUser, err := store.GetAdminUser(context.Background(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	if adminUser == nil || !adminUser.Enabled {
		t.Fatalf("bootstrap did not leave an enabled admin: %+v", adminUser)
	}
	if _, err := os.Stat(srv.cfg.BootstrapTokenFile); !os.IsNotExist(err) {
		t.Fatalf("bootstrap token was not deleted: %v", err)
	}

	rec = httptest.NewRecorder()
	srv.handleSetup(rec, httptest.NewRequest(http.MethodGet, "/setup", nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login" {
		t.Fatalf("setup remained available after admin creation: status=%d location=%q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestInitialAdminWebSetupRejectsExpiredToken(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	if _, err := store.DB().ExecContext(context.Background(), "DELETE FROM admin_users"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srv.cfg.BootstrapTokenFile, []byte("expired-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	expired := time.Now().Add(-bootstrapTokenTTL - time.Minute)
	if err := os.Chtimes(srv.cfg.BootstrapTokenFile, expired, expired); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	srv.handleSetup(rec, httptest.NewRequest(http.MethodGet, "/setup", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expired setup token status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestMiniAdminBrand(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	defer store.Close()
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		req := httptest.NewRequest(method, "http://localhost/static/mini-web.svg", nil)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != 200 || rec.Header().Get("Content-Type") != "image/svg+xml" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("Mini asset %s: %d %v", method, rec.Code, rec.Header())
		}
		if method == http.MethodGet && rec.Body.String() != string(brand.Icon()) {
			t.Fatal("wrong image")
		}
		if method == http.MethodHead && rec.Body.Len() != 0 {
			t.Fatal("HEAD returned body")
		}
	}
	req := httptest.NewRequest(http.MethodGet, "http://localhost/login", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `src="/static/mini-web.svg"`) || !strings.Contains(rec.Body.String(), `rel="icon"`) {
		t.Fatalf("login Mini branding missing: %d", rec.Code)
	}
}

func TestAdminFormBoundedAndMiniRevalidation(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	defer store.Close()
	handler := srv.Handler()
	for _, length := range []int64{(1 << 20) + 1, -1} {
		req := httptest.NewRequest(http.MethodPost, "http://localhost/login", strings.NewReader("x="+strings.Repeat("a", 1<<20)))
		req.ContentLength = length
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("length=%d status=%d", length, rec.Code)
		}
	}
	req := httptest.NewRequest(http.MethodPost, "http://localhost/login", strings.NewReader("x=1"))
	req.Header.Set("Content-Type", "multipart/form-data; boundary=x")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("multipart=%d", rec.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "http://localhost/static/mini-web.svg", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	etag := rec.Header().Get("ETag")
	if rec.Code != 200 || etag == "" || rec.Header().Get("Set-Cookie") != "" {
		t.Fatalf("mini: %d %v", rec.Code, rec.Header())
	}
	req.Header.Set("If-None-Match", etag)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 304 || rec.Body.Len() != 0 || rec.Header().Get("Set-Cookie") != "" {
		t.Fatalf("revalidation: %d", rec.Code)
	}
	req.Host = "untrusted.invalid"
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("host guard: %d", rec.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "http://localhost/login", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if !strings.Contains(rec.Header().Get("Cache-Control"), "no-store") {
		t.Fatal("sensitive page cache weakened")
	}
}

func TestDashboardFirstStepsForEmptyConfiguration(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	if _, err := store.DB().Exec("DELETE FROM grants; DELETE FROM projects; DELETE FROM targets; DELETE FROM ai_clients;"); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	srv.handleDashboard(rec, adminTestRequest(http.MethodGet, "/dashboard"))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "First steps") || !strings.Contains(rec.Body.String(), "Check Effective Access") {
		t.Fatalf("missing onboarding: %d %s", rec.Code, rec.Body.String())
	}
}

func TestDashboardDistinguishesAttemptAndFailure(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	if _, err := store.DB().ExecContext(context.Background(), `INSERT INTO activity(actor,action,success,detail,error_code) VALUES ('admin','update_settings_attempt',1,'attempt',''),('client','run_command',0,'command failed','COMMAND_EXIT_NONZERO')`); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	srv.handleDashboard(rec, adminTestRequest(http.MethodGet, "/dashboard"))
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, ">ATTEMPT<") || !strings.Contains(body, ">FAILED<") || !strings.Contains(body, "COMMAND_EXIT_NONZERO") {
		t.Fatalf("misleading activity presentation: %d %s", rec.Code, body)
	}
}

func TestADBTargetOnboardingUsesSeparateIdentityAndNoSSHActions(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	rec := httptest.NewRecorder()
	srv.handleTargetAdd(rec, adminPostForm("/targets/add", url.Values{"id": {"phone"}, "platform": {"android-adb"}, "privilege_policy": {"never"}, "enabled": {"on"}}))
	if rec.Code != http.StatusFound {
		t.Fatalf("add status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	srv.handleTargetADB(rec, adminPostForm("/targets/phone/adb", url.Values{"adb_serial": {"adb-SERIAL1-Abc123._adb-tls-connect._tcp"}, "adb_enabled": {"on"}, "target_revision": {adbTestTargetRevision(t, store, "phone")}}), "phone")
	if rec.Code != http.StatusFound {
		t.Fatalf("configure status=%d body=%s", rec.Code, rec.Body.String())
	}
	target, err := store.GetTarget(context.Background(), "phone", true)
	if err != nil || target.ADBSerial != "adb-SERIAL1-Abc123._adb-tls-connect._tcp" || target.Host != "" {
		t.Fatalf("target=%+v err=%v", target, err)
	}
	rec = httptest.NewRecorder()
	srv.handleTargetEdit(rec, adminTestRequest(http.MethodGet, "/targets/phone/edit"), "phone")
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, "Android Wi-Fi diagnostics") || !strings.Contains(body, "adb-SERIAL1-Abc123._adb-tls-connect._tcp") || strings.Contains(body, "Find moved Target") {
		t.Fatalf("invalid ADB onboarding: %d %s", rec.Code, body)
	}
	for _, route := range []string{"/targets/phone/rediscover", "/targets/phone/ssh/trust", "/targets/phone/privileges/always-allow"} {
		rec = httptest.NewRecorder()
		srv.handleTargetSubroutes(rec, adminPostForm(route, url.Values{}))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("route=%s status=%d", route, rec.Code)
		}
	}
	rec = httptest.NewRecorder()
	srv.handleProjectAdd(rec, adminTestRequest(http.MethodGet, "/projects/add"))
	if strings.Contains(rec.Body.String(), `value="phone"`) {
		t.Fatal("ADB target exposed as SSH Project")
	}
}

func TestADBConfigurationOnlyOnAndroidAndIndependentOfTarget(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	ctx := context.Background()
	target := registry.Target{ID: "android", Platform: "android-termux", Host: "192.0.2.20", Port: 8022, User: "worker", PrivilegePolicy: "never", Enabled: true}
	if err := store.AddTarget(ctx, target); err != nil {
		t.Fatal(err)
	}
	const selector = "adb-SERIAL1-Abc123._adb-tls-connect._tcp"
	rec := httptest.NewRecorder()
	srv.handleTargetEdit(rec, adminTestRequest(http.MethodGet, "/targets/android/edit"), "android")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Save ADB configuration") || !strings.Contains(rec.Body.String(), "Administrative Privileges") {
		t.Fatalf("missing independent controls %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	srv.handleTargetEdit(rec, adminTestRequest(http.MethodGet, "/targets/test-target/edit"), "test-target")
	if strings.Contains(rec.Body.String(), "Save ADB configuration") {
		t.Fatal("ADB controls on non-Android")
	}
	rec = httptest.NewRecorder()
	srv.handleTargetSubroutes(rec, adminPostForm("/targets/test-target/adb", url.Values{"adb_serial": {selector}, "adb_enabled": {"on"}}))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("non-Android configure status=%d", rec.Code)
	}
	rec = httptest.NewRecorder()
	srv.handleTargetSubroutes(rec, adminPostForm("/targets/android/adb", url.Values{"adb_serial": {selector}, "adb_enabled": {"on"}, "target_revision": {adbTestTargetRevision(t, store, "android")}}))
	if rec.Code != http.StatusFound {
		t.Fatalf("enable status=%d body=%s", rec.Code, rec.Body.String())
	}
	current, err := store.GetTargetRecord(ctx, "android", true)
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	srv.handleTargetEdit(rec, adminPostForm("/targets/android/edit", url.Values{"target_revision": {current.ConfigRevision()}, "platform": {"android-termux"}, "host": {"192.0.2.20"}, "port": {"8022"}, "user": {"worker"}, "enabled": {"on"}, "privilege_policy": {"never"}, "display_name": {"Phone"}}), "android")
	if rec.Code != http.StatusFound {
		t.Fatalf("ordinary edit status=%d", rec.Code)
	}
	got, err := store.GetTarget(ctx, target.ID, false)
	if err != nil || !got.ADBEnabled || got.ADBSerial != selector {
		t.Fatalf("ordinary edit lost ADB %+v %v", got, err)
	}
	rec = httptest.NewRecorder()
	srv.handleTargetSubroutes(rec, adminPostForm("/targets/android/adb", url.Values{"adb_serial": {selector}, "target_revision": {adbTestTargetRevision(t, store, "android")}}))
	if rec.Code != http.StatusFound {
		t.Fatalf("disable status=%d", rec.Code)
	}
	got, err = store.GetTarget(ctx, target.ID, false)
	if err != nil || got.ADBEnabled || got.Host != target.Host {
		t.Fatalf("disable changed SSH %+v %v", got, err)
	}
}

func TestADBConfigurationRequiresAuthenticationAndCSRF(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	ctx := context.Background()
	if err := store.AddTarget(ctx, registry.Target{ID: "phone", Platform: registry.AndroidADBPlatform, User: "shell", PrivilegePolicy: "never", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	handler := srv.Handler()
	request := func(method, path string, form url.Values, cookie *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		req.Host = "127.0.0.1:8080"
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	rec := request(http.MethodGet, "/login", nil, nil)
	cookie := extractCookie(rec.Result(), "mcp_admin_session")
	csrf := extractCSRFToken(rec.Body.String())
	if rec.Code != http.StatusOK || cookie == nil || csrf == "" {
		t.Fatal("login fixture unavailable")
	}
	form := url.Values{"adb_serial": {"adb-SERIAL1-Abc123._adb-tls-connect._tcp"}, "adb_enabled": {"on"}, "csrf_token": {csrf}}
	rec = request(http.MethodPost, "/targets/phone/adb", form, cookie)
	if rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), "/login") {
		t.Fatalf("anonymous request status=%d location=%q", rec.Code, rec.Header().Get("Location"))
	}
	rec = request(http.MethodPost, "/login", url.Values{"username": {"admin"}, "password": {"testpass"}, "csrf_token": {csrf}}, cookie)
	authCookie := extractCookie(rec.Result(), "mcp_admin_session")
	if rec.Code != http.StatusFound || authCookie == nil {
		t.Fatal("authentication fixture failed")
	}
	form.Del("csrf_token")
	rec = request(http.MethodPost, "/targets/phone/adb", form, authCookie)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF status=%d", rec.Code)
	}
	target, err := store.GetTarget(ctx, "phone", false)
	if err != nil || target.ADBEnabled || target.ADBSerial != "" {
		t.Fatalf("unauthorized request changed target %+v %v", target, err)
	}
	rec = request(http.MethodGet, "/targets/phone/edit", nil, authCookie)
	csrf = extractCSRFToken(rec.Body.String())
	if rec.Code != http.StatusOK || csrf == "" {
		t.Fatal("authenticated form unavailable")
	}
	form.Set("csrf_token", csrf)
	form.Set("target_revision", formTargetRevision(rec.Body.String()))
	rec = request(http.MethodPost, "/targets/phone/adb", form, authCookie)
	if rec.Code != http.StatusFound {
		t.Fatalf("authorized request status=%d", rec.Code)
	}
	target, err = store.GetTarget(ctx, "phone", false)
	if err != nil || !target.ADBEnabled {
		t.Fatalf("authorized configuration failed %+v %v", target, err)
	}
}

func TestADBInventoryIsExplicitTransientAndAudited(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	ctx := context.Background()
	if err := store.AddTarget(ctx, registry.Target{ID: "phone", Platform: registry.AndroidADBPlatform, User: "shell", PrivilegePolicy: "never", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	const selector = "adb-PrivateFixture._adb-tls-connect._tcp"
	const model = "PrivateFixtureModel"
	const registered = "adb-RegisteredFixture._adb-tls-connect._tcp"
	if err := store.AddTarget(ctx, registry.Target{ID: "reserved-phone", Platform: registry.AndroidADBPlatform, User: "shell", PrivilegePolicy: "never", ADBSerial: registered, Enabled: false}); err != nil {
		t.Fatal(err)
	}

	calls := 0
	probe := func(context.Context) ([]remote.ADBCandidate, error) {
		calls++
		return []remote.ADBCandidate{{Selector: selector, Model: model}, {Selector: registered, Model: "ReservedModel"}}, nil
	}
	req := adminPostForm("/targets/phone/adb/inventory", url.Values{})
	rec := httptest.NewRecorder()
	srv.handleADBInventory(rec, req, "phone", probe)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), selector) || !strings.Contains(rec.Body.String(), model) || !strings.Contains(rec.Body.String(), "ADB remains disabled") {
		t.Fatalf("inventory response %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), registered) || strings.Contains(rec.Body.String(), "ReservedModel") {
		t.Fatal("reserved selector offered for enrollment")
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("inventory response cacheable")
	}
	target, err := store.GetTarget(ctx, "phone", false)
	if err != nil || target.ADBEnabled || target.ADBSerial != "" {
		t.Fatalf("inventory mutated Target %+v %v", target, err)
	}
	session, err := json.Marshal(getSession(req))
	if err != nil || strings.Contains(string(session), selector) || strings.Contains(string(session), model) {
		t.Fatal("inventory persisted in session")
	}
	var n int
	if err := store.DB().QueryRow("SELECT COUNT(*) FROM activity WHERE detail LIKE ? OR detail LIKE ?", "%"+selector+"%", "%"+model+"%").Scan(&n); err != nil || n != 0 {
		t.Fatalf("inventory persisted in Activity n=%d err=%v", n, err)
	}
	if err := store.DB().QueryRow("SELECT COUNT(*) FROM activity WHERE action IN ('adb_inventory_attempt','adb_inventory')").Scan(&n); err != nil || n != 2 {
		t.Fatalf("audit n=%d err=%v", n, err)
	}
	rec = httptest.NewRecorder()
	srv.handleADBInventory(rec, adminTestRequest(http.MethodGet, "/targets/phone/adb/inventory"), "phone", probe)
	if rec.Code != http.StatusMethodNotAllowed || calls != 1 {
		t.Fatal("GET triggered inventory")
	}
	rec = httptest.NewRecorder()
	srv.handleADBInventory(rec, adminPostForm("/targets/test-target/adb/inventory", url.Values{}), "test-target", probe)
	if rec.Code != http.StatusBadRequest || calls != 1 {
		t.Fatal("Linux Target triggered inventory")
	}
	if _, err := store.DB().Exec("CREATE TRIGGER reject_inventory BEFORE INSERT ON activity WHEN NEW.action='adb_inventory' BEGIN SELECT RAISE(ABORT,'audit unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	srv.handleADBInventory(rec, adminPostForm("/targets/phone/adb/inventory", url.Values{}), "phone", probe)
	if rec.Code != http.StatusServiceUnavailable || strings.Contains(rec.Body.String(), selector) || calls != 2 {
		t.Fatalf("inventory escaped failed audit %d", rec.Code)
	}
	if _, err := store.DB().Exec("DROP TRIGGER reject_inventory; CREATE TRIGGER reject_inventory BEFORE INSERT ON activity WHEN NEW.action='adb_inventory_attempt' BEGIN SELECT RAISE(ABORT,'audit unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	srv.handleADBInventory(rec, adminPostForm("/targets/phone/adb/inventory", url.Values{}), "phone", probe)
	if rec.Code != http.StatusServiceUnavailable || calls != 2 {
		t.Fatal("inventory executed without required audit")
	}
}

func TestADBInventoryWithheldWhenGatewayDisabledDuringProbe(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	ctx := context.Background()
	if err := store.AddTarget(ctx, registry.Target{ID: "phone", Platform: registry.AndroidADBPlatform, User: "shell", PrivilegePolicy: "never", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	srv.handleADBInventory(rec, adminPostForm("/targets/phone/adb/inventory", url.Values{}), "phone", func(context.Context) ([]remote.ADBCandidate, error) {
		if err := store.SetSetting(ctx, "gateway_enabled", "false"); err != nil {
			t.Fatal(err)
		}
		return []remote.ADBCandidate{{Selector: "adb-PrivateFixture._adb-tls-connect._tcp", Model: "PrivateFixtureModel"}}, nil
	})
	if rec.Code != http.StatusServiceUnavailable || strings.Contains(rec.Body.String(), "PrivateFixture") {
		t.Fatalf("revoked inventory returned %d %s", rec.Code, rec.Body.String())
	}
}

func TestWebPasswordChangeRevokesOldCookiesAndRequiresAudit(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	ctx := context.Background()
	handler := srv.Handler()
	request := func(method, path string, form url.Values, cookie *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		req.Host = "127.0.0.1:8080"
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	login := func(password string) *http.Cookie {
		rec := request(http.MethodGet, "/login", nil, nil)
		cookie := extractCookie(rec.Result(), DefaultSessionCookie)
		token := extractCSRFToken(rec.Body.String())
		rec = request(http.MethodPost, "/login", url.Values{"username": {"admin"}, "password": {password}, "csrf_token": {token}}, cookie)
		if rec.Code != http.StatusFound {
			t.Fatalf("login status=%d", rec.Code)
		}
		cookie = extractCookie(rec.Result(), DefaultSessionCookie)
		if cookie == nil {
			t.Fatal("missing auth cookie")
		}
		return cookie
	}
	cookie := login("testpass")
	second := login("testpass")
	rec := request(http.MethodGet, "/settings/password", nil, cookie)
	csrf := extractCSRFToken(rec.Body.String())
	if rec.Code != http.StatusOK || csrf == "" {
		t.Fatalf("password form %d", rec.Code)
	}
	next := "fixture-long-new-password"
	form := url.Values{"current_password": {"wrong"}, "new_password": {next}, "password_confirm": {next}, "csrf_token": {csrf}}
	rec = request(http.MethodPost, "/settings/password", form, cookie)
	if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), next) {
		t.Fatal("wrong password accepted or echoed")
	}
	form.Set("current_password", "testpass")
	form.Del("csrf_token")
	rec = request(http.MethodPost, "/settings/password", form, cookie)
	if rec.Code != http.StatusForbidden {
		t.Fatal("missing CSRF accepted")
	}
	form.Set("csrf_token", csrf)
	if _, err := store.DB().Exec("CREATE TRIGGER reject_password_audit BEFORE INSERT ON activity WHEN NEW.action='admin_password_change' BEGIN SELECT RAISE(ABORT,'audit unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	rec = request(http.MethodPost, "/settings/password", form, cookie)
	if rec.Code != http.StatusConflict {
		t.Fatalf("failed audit response %d", rec.Code)
	}
	old, err := store.GetAdminUser(ctx, "admin")
	if err != nil || !CheckPasswordHash(old.PasswordHash, "testpass") {
		t.Fatal("failed audit mutated credential")
	}
	if _, err := store.DB().Exec("DROP TRIGGER reject_password_audit"); err != nil {
		t.Fatal(err)
	}
	rec = request(http.MethodPost, "/settings/password", form, cookie)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login" {
		t.Fatalf("change response %d", rec.Code)
	}
	for _, oldCookie := range []*http.Cookie{cookie, second} {
		rec = request(http.MethodGet, "/settings", nil, oldCookie)
		if rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), "/login") {
			t.Fatalf("old cookie accepted %d", rec.Code)
		}
	}
	newCookie := login(next)
	rec = request(http.MethodGet, "/settings", nil, newCookie)
	if rec.Code != http.StatusOK {
		t.Fatal("new credential cannot access Admin")
	}
	var n int
	if err := store.DB().QueryRow("SELECT COUNT(*) FROM activity WHERE action='admin_password_change' AND success=1").Scan(&n); err != nil || n != 1 {
		t.Fatalf("audit n=%d err=%v", n, err)
	}
	if err := store.DB().QueryRow("SELECT COUNT(*) FROM activity WHERE detail LIKE ? OR detail LIKE ?", "%"+next+"%", "%testpass%").Scan(&n); err != nil || n != 0 {
		t.Fatal("credential leaked into activity")
	}
	// CLI recovery and account disable revoke session cookies too.
	if err := store.SetAdminPassword(ctx, "admin", old.PasswordHash); err != nil {
		t.Fatal(err)
	}
	rec = request(http.MethodGet, "/settings", nil, newCookie)
	if rec.Code != http.StatusFound {
		t.Fatal("CLI recovery did not invalidate session")
	}
}

func TestSecuritySwitchRejectsStaleAndAmbiguousRequests(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	ctx := context.Background()
	post := func(expected, desired string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		srv.handleSettingsToggleWrites(rec, adminPostForm("/settings/toggle-writes", url.Values{"expected": {expected}, "desired": {desired}}))
		return rec
	}
	if rec := post("", ""); rec.Code != http.StatusBadRequest {
		t.Fatal("ambiguous toggle accepted")
	}
	if rec := post("false", "true"); rec.Code != http.StatusFound {
		t.Fatalf("enable status=%d", rec.Code)
	}
	if rec := post("false", "true"); rec.Code != http.StatusFound {
		t.Fatalf("stale status=%d", rec.Code)
	}
	enabled, err := store.GetRequiredBoolSetting(ctx, "writes_enabled")
	if err != nil || !enabled {
		t.Fatal("stale enable inverted state")
	}
	if _, err := store.DB().Exec("CREATE TRIGGER reject_switch BEFORE INSERT ON activity WHEN NEW.action='toggle_writes' BEGIN SELECT RAISE(ABORT,'audit unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if rec := post("true", "false"); rec.Code != http.StatusInternalServerError {
		t.Fatal("unaudited mutation accepted")
	}
	enabled, err = store.GetRequiredBoolSetting(ctx, "writes_enabled")
	if err != nil || !enabled {
		t.Fatal("failed audit changed state")
	}
}

func TestEffectiveAccessRegistryCorruptionIsUnavailable(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	f := &adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	rec := f.local(http.MethodGet, "/clients/test-client/grants", nil)
	csrf := extractCSRFToken(rec.Body.String())
	if rec.Code != http.StatusOK || csrf == "" {
		t.Fatal("missing access fixture")
	}
	if _, err := store.DB().Exec("INSERT INTO project_tasks(target_id,project_id,task_name,argv_json,timeout,enabled) VALUES ('test-target','test-proj','bad','{',30,1)"); err != nil {
		t.Fatal(err)
	}
	rec = f.local(http.MethodPost, "/clients/test-client/grants/check", url.Values{"target_id": {"test-target"}, "project_id": {"test-proj"}, "tool_name": {"read_file"}, "csrf_token": {csrf}})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), ">ALLOWED</div>") || !strings.Contains(rec.Body.String(), "Reachability and execution are not verified.") {
		t.Fatalf("independent read configuration status=%d", rec.Code)
	}
	if _, err := store.DB().Exec("INSERT INTO grants(client_id,target_id,project_id,capability,enabled) VALUES ('test-client','test-target','test-proj','tasks',1)"); err != nil {
		t.Fatal(err)
	}
	rec = f.local(http.MethodPost, "/clients/test-client/grants/check", url.Values{"target_id": {"test-target"}, "project_id": {"test-proj"}, "tool_name": {"run_task"}, "csrf_token": {csrf}})
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "Required administrative data is unavailable") || strings.Contains(rec.Body.String(), "PROJECT_NOT_FOUND") {
		t.Fatalf("registry failure status=%d body=%s", rec.Code, rec.Body.String())
	}
	var count int
	if err := store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='check_effective_access' AND error_code='STORE_ERROR' AND success=0").Scan(&count); err != nil || count != 1 {
		t.Fatalf("store audit %d %v", count, err)
	}
}

func TestADBInventoryAmbiguityIsVisibleAndWithheld(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	ctx := context.Background()
	if err := store.AddTarget(ctx, registry.Target{ID: "phone", Platform: registry.AndroidADBPlatform, User: "shell", PrivilegePolicy: "never", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	const message = "ADB inventory contains conflicting transport identities. No devices are shown; review the trusted local daemon."
	const private = "PrivateAmbiguousFixture"
	for _, lang := range []string{"en", "es", "pt"} {
		if err := store.SetSetting(ctx, "admin_language", lang); err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		req := adminPostForm("/targets/phone/adb/inventory", url.Values{})
		srv.handleADBInventory(rec, req, "phone", func(context.Context) ([]remote.ADBCandidate, error) {
			return []remote.ADBCandidate{{Selector: "adb-" + private + "._adb-tls-connect._tcp", Model: private}}, remote.NewError("ADB_IDENTITY_AMBIGUOUS", private, -1)
		})
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Cache-Control") != "no-store" || !strings.Contains(rec.Body.String(), translateAdmin(lang, message)) || strings.Contains(rec.Body.String(), private) || strings.Contains(rec.Body.String(), "id=\"adb-choice\"") {
			t.Errorf("%s ambiguous inventory not explained/withheld (status=%d)", lang, rec.Code)
		}
		target, err := store.GetTarget(ctx, "phone", false)
		if err != nil || target.ADBEnabled || target.ADBSerial != "" {
			t.Fatalf("target changed: %+v %v", target, err)
		}
	}
	var n int
	if err := store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='adb_inventory' AND success=0 AND error_code='ADB_IDENTITY_AMBIGUOUS'").Scan(&n); err != nil || n != 3 {
		t.Fatalf("audit n=%d err=%v", n, err)
	}
	if err := store.DB().QueryRow("SELECT count(*) FROM activity WHERE detail LIKE ?", "%"+private+"%").Scan(&n); err != nil || n != 0 {
		t.Fatalf("inventory retained n=%d err=%v", n, err)
	}
}

func TestMalformedAdminFlagBlocksWebLoginSessionAndSetup(t *testing.T) {
	for _, lang := range []string{"en", "es", "pt"} {
		t.Run(lang, func(t *testing.T) {
			srv, store := setupTestAdminServer(t)
			if err := store.SetSetting(context.Background(), "admin_language", lang); err != nil {
				t.Fatal(err)
			}
			f := adminHTTPFixture{srv: srv}
			f.login(t, "testpass")
			other := adminHTTPFixture{srv: srv}
			form := other.local(http.MethodGet, "/login", nil)
			csrf := extractCSRFToken(form.Body.String())
			if form.Code != http.StatusOK || csrf == "" {
				t.Fatal("fixture unavailable")
			}
			if _, err := store.DB().Exec("UPDATE admin_users SET enabled=CAST('1' AS BLOB) WHERE username='admin'"); err != nil {
				t.Fatal(err)
			}
			if got := f.local(http.MethodGet, "/dashboard", nil); got.Code != http.StatusServiceUnavailable {
				t.Errorf("malformed existing session status=%d", got.Code)
			}
			if got := other.local(http.MethodPost, "/login", url.Values{"username": {"admin"}, "password": {"testpass"}, "csrf_token": {csrf}}); got.Code == http.StatusFound {
				t.Errorf("malformed Admin login redirected to authenticated page: %s", got.Header().Get("Location"))
			}
			for _, path := range []string{"/login", "/setup"} {
				got := other.local(http.MethodGet, path, nil)
				if got.Code != http.StatusServiceUnavailable || !strings.Contains(got.Body.String(), translateAdmin(lang, adminEnrollmentRecoveryMessage)) {
					t.Errorf("malformed enrollment %s status=%d", path, got.Code)
				}
			}
		})
	}
}

func TestHealthyAdminCanLoginDespiteUnrelatedMalformedFlag(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	if _, err := store.DB().Exec("INSERT INTO admin_users(username,password_hash,enabled) VALUES ('other','fixture-other',CAST('1' AS BLOB))"); err != nil {
		t.Fatal(err)
	}
	f := adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	if got := f.local(http.MethodGet, "/dashboard", nil); got.Code != http.StatusOK {
		t.Errorf("healthy Admin blocked: %d", got.Code)
	}
}
