package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/flosch/pongo2/v6"

	"mcp-gateway-adapter/internal/core"
	"mcp-gateway-adapter/internal/registry"
)

func adminTestRequest(method, target string) *http.Request {
	return adminTestRequestAs(method, target, "admin")
}

func adminTestRequestAs(method, target, username string) *http.Request {
	req := httptest.NewRequest(method, target, nil)
	req.Host = "127.0.0.1:8080"
	ctx := context.WithValue(req.Context(), sessionContextKey, &SessionData{
		Username:  username,
		CSRFToken: "test-csrf",
	})
	return req.WithContext(ctx)
}

func TestTargetRediscoveryWithoutPinnedIdentityDoesNotMutateTarget(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	before, err := store.GetTarget(context.Background(), "test-target", true)
	if err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	srv.handleTargetRediscover(rec, adminTestRequest(http.MethodPost, "/targets/test-target/rediscover"), "test-target")
	if rec.Code != http.StatusFound {
		t.Fatalf("rediscovery returned %d want 302: %s", rec.Code, rec.Body.String())
	}

	after, err := store.GetTarget(context.Background(), "test-target", true)
	if err != nil {
		t.Fatal(err)
	}
	if after.Host != before.Host || after.Port != before.Port {
		t.Fatalf("failed rediscovery mutated endpoint: before=%s:%d after=%s:%d", before.Host, before.Port, after.Host, after.Port)
	}
}

func TestGrantProjectScopeRenderingHandlesDuplicateProjectIDs(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	ctx := context.Background()
	sqlText := "INSERT INTO targets(id, display_name, platform, host, port, user, privilege_policy, enabled) VALUES ('target-b', 'Target B', 'linux', '127.0.0.2', 22, 'user', 'never', 1);" +
		"INSERT INTO projects(id, target_id, display_name, root, read_enabled, write_enabled, enabled) VALUES ('test-proj', 'target-b', 'Duplicate Project', '/srv/other', 1, 0, 1);"
	if _, err := store.DB().ExecContext(ctx, sqlText); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	access := map[string]interface{}{
		"allowed":    true,
		"target_id":  "target-b",
		"project_id": "test-proj",
		"tool_name":  "read_file",
		"message":    "Allowed by current policy.",
	}
	if !srv.renderClientGrants(rec, adminTestRequest(http.MethodGet, "/clients/test-client/grants"), registry.Client{ID: "test-client"}, nil, access) {
		t.Fatal("renderClientGrants failed")
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("render returned %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{
		"data-project-select=\"grant-project\"",
		"data-project-select=\"check-project\"",
		"value=\"test-proj\" data-target-id=\"test-target\"",
		"value=\"test-proj\" data-target-id=\"target-b\" selected",
		"value=\"read_file\" selected",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("grants render missing %q", want)
		}
	}
}

func TestTemplateDataPreservesIntegerSemantics(t *testing.T) {
	type sample struct {
		Count   int   `json:"count"`
		GrantID int64 `json:"grant_id"`
	}
	got, ok := toTemplateData(sample{Count: 30, GrantID: 15}).(map[string]any)
	if !ok {
		t.Fatalf("unexpected converted type %T", toTemplateData(sample{}))
	}
	if _, ok := got["count"].(int64); !ok {
		t.Fatalf("count type=%T want int64", got["count"])
	}
	if _, ok := got["grant_id"].(int64); !ok {
		t.Fatalf("grant_id type=%T want int64", got["grant_id"])
	}
}

func TestActivityLiveURLsAndPolling(t *testing.T) {
	srv, _ := setupTestAdminServer(t)

	rec := httptest.NewRecorder()
	srv.handleActivity(rec, adminTestRequest(http.MethodGet, "/activity?actor=admin"))
	if rec.Code != http.StatusOK {
		t.Fatalf("activity returned %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, `value="admin"`) {
		t.Fatalf("activity filter value was not rendered as a scalar: %s", body)
	}
	if !strings.Contains(body, "/activity?actor=admin&amp;live=1") {
		t.Fatalf("LIVE URL does not preserve filters and enable live mode: %s", body)
	}

	rec = httptest.NewRecorder()
	srv.handleActivity(rec, adminTestRequest(http.MethodGet, "/activity?actor=admin&live=1&page=2"))
	if rec.Code != http.StatusOK {
		t.Fatalf("live activity returned %d: %s", rec.Code, rec.Body.String())
	}
	body = rec.Body.String()
	for _, want := range []string{
		"Matching the last audit rows only:",
		"Pause LIVE",
		`hx-trigger="every 10s"`,
		`hx-get="/activity?actor=admin&amp;live=1"`,
		`name="live" value="1"`,
		`href="/activity?actor=admin"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("live activity missing %q", want)
		}
	}
}

func TestActivityTimezoneAndLowercaseResultFilter(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	ctx := context.Background()
	if err := store.SetSetting(ctx, "admin_timezone", "America/Mexico_City"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().ExecContext(ctx, `
INSERT INTO activity(timestamp, actor, action, success, detail)
VALUES
('2026-09-27 04:00:00', 'admin', 'FILTER_PASS_MARKER', 1, 'pass-row'),
('2026-09-27 04:01:00', 'admin', 'FILTER_DENY_MARKER', 0, 'deny-row')
`); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	srv.handleActivity(rec, adminTestRequest(http.MethodGet, "/activity?result=failed"))
	if rec.Code != http.StatusOK {
		t.Fatalf("activity returned %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "FILTER_DENY_MARKER") || strings.Contains(body, "FILTER_PASS_MARKER") {
		t.Fatalf("lowercase result filter was not applied correctly")
	}
	if !strings.Contains(body, "Timestamp (America/Mexico_City)") {
		t.Fatalf("configured time zone not rendered")
	}
	if !strings.Contains(body, "2026-09-26 22:01:00") {
		t.Fatalf("UTC timestamp was not localized: %s", body)
	}
}

func TestActivityRejectsInvalidFilters(t *testing.T) {
	srv, _ := setupTestAdminServer(t)

	for _, target := range []string{
		"/activity?result=maybe",
		"/activity?from=2026-09-27T05%3A00&to=2026-09-27T04%3A00",
	} {
		rec := httptest.NewRecorder()
		srv.handleActivity(rec, adminTestRequest(http.MethodGet, target))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s returned %d want 400: %s", target, rec.Code, rec.Body.String())
		}
	}
}

func TestTimezoneValidationFailsClosed(t *testing.T) {
	if _, err := validateAdminTimezone("Not/A_Real_Zone"); err == nil {
		t.Fatal("expected invalid IANA time zone to be rejected")
	}
	if _, err := validateAdminTimezone(""); err == nil {
		t.Fatal("expected empty time zone to be rejected")
	}
}

func TestMaintenanceUsesRealContractsAndNoWebRollback(t *testing.T) {
	srv, _ := setupTestAdminServer(t)
	rec := httptest.NewRecorder()
	srv.handleMaintenance(rec, adminTestRequest(http.MethodGet, "/maintenance"))
	if rec.Code != http.StatusOK {
		t.Fatalf("maintenance returned %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "mcp-golang") || strings.Contains(body, "/maintenance/rollback") {
		t.Fatalf("maintenance still exposes stale contract or web rollback")
	}
	for _, want := range []string{
		"No diagnostic run requested",
		"go-sdk",
		"sudo /home/mcp-gateway/mcp-gateway/install.sh --rollback",
		"Run Safe Maintenance",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("maintenance missing %q", want)
		}
	}
}

func TestMaintenanceBackupUsesAuthenticatedAdminActor(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	rec := httptest.NewRecorder()
	srv.handleMaintenanceBackup(rec, adminTestRequestAs(http.MethodPost, "/maintenance/backup", "operator"))

	if rec.Code != http.StatusFound {
		t.Fatalf("maintenance backup returned %d: %s", rec.Code, rec.Body.String())
	}

	items, err := store.ListActivity(context.Background(), 20, 0, registry.ActivityFilter{
		Actor:  "operator",
		Action: "REGISTRY_BACKUP",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(items) == 0 || !items[0].Success {
		t.Fatalf("expected successful backup audited as authenticated admin actor, got %+v", items)
	}
	var outcome struct {
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal([]byte(items[0].Detail), &outcome); err != nil || outcome.RequestID == "" {
		t.Fatalf("missing generated request ID: %+v %v", outcome, err)
	}
	attempts, err := store.ListActivity(context.Background(), 20, 0, registry.ActivityFilter{Actor: "operator", Action: "REGISTRY_BACKUP_ATTEMPT"})
	if err != nil || len(attempts) != 1 || !attempts[0].Success {
		t.Fatalf("missing attempt: %+v %v", attempts, err)
	}
	var attempt struct {
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal([]byte(attempts[0].Detail), &attempt); err != nil || attempt.RequestID != outcome.RequestID {
		t.Fatalf("wrong correlation: %+v %v", attempt, err)
	}
}

func TestMaintenanceRendersExactFailedDoctorResultAndCanonicalBackupDirectory(t *testing.T) {
	srv, _ := setupTestAdminServer(t)
	dir := srv.cfg.Core.BackupDirectory()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fixture-backup.db"), []byte("synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "fixture-backup.db"), filepath.Join(dir, "symlink.db")); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	srv.renderMaintenance(rec, adminTestRequest(http.MethodPost, "/maintenance/doctor"), core.Response{OK: false, Result: map[string]any{"status": "ERROR", "checks": []core.DoctorCheck{{Name: "Target exact fixture", Passed: false, Message: "Failure from this run", Severity: "error", Required: true}}}}, true)
	body := rec.Body.String()
	for _, want := range []string{"Target exact fixture", "Failure from this run", "ERROR", "Results of this run", "fixture-backup.db", "integrity not checked here"} {
		if rec.Code != http.StatusOK || !strings.Contains(body, want) {
			t.Fatalf("missing %s status=%d body=%s", want, rec.Code, body)
		}
	}
	if strings.Contains(body, "symlink.db") {
		t.Fatal("symlink presented as backup")
	}
}

func TestSystemDisplaysEffectiveConfigAndRemainsAvailableWhenGatewayDisabled(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	if err := store.SetSetting(context.Background(), "gateway_enabled", "false"); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	srv.handleSystem(rec, adminTestRequest(http.MethodGet, "/system"))
	body := rec.Body.String()
	for _, want := range []string{fmt.Sprintf("sqlite (schema v%d)", registry.SchemaVersion), "127.0.0.1:8080", "testserver", "Service status", "mcp-gateway-admin.service", "Deployment verification", "Not verified"} {
		if rec.Code != http.StatusOK || !strings.Contains(body, want) {
			t.Fatalf("missing %s status=%d body=%s", want, rec.Code, body)
		}
	}
}

func TestWebBackupVerificationUsesCanonicalPrivateFile(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	ctx := context.Background()
	// Create an actual SQLite backup of the synthetic Registry.
	resp := srv.cfg.Core.GatewayBackup(ctx, "fixture", "admin", "")
	if !resp.OK {
		t.Fatalf("backup fixture failed %+v", resp)
	}
	result := resp.Result.(map[string]any)
	path := result["backup_path"].(string)
	name := filepath.Base(path)
	verify := func(filename string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		srv.handleMaintenanceVerifyBackup(rec, adminPostForm("/maintenance/verify-backup", url.Values{"backup": {filename}}))
		return rec
	}
	rec := verify(name)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "SQLite integrity verified") || !strings.Contains(rec.Body.String(), result["sha256"].(string)) {
		t.Fatalf("verification failed %d %s", rec.Code, rec.Body.String())
	}
	dir := srv.cfg.Core.BackupDirectory()
	if err := os.Symlink(path, filepath.Join(dir, "link.db")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bad.db"), []byte("not SQLite"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"../registry.db", path, "link.db", "missing.db", ""} {
		if rec := verify(bad); rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid path accepted %q %d", bad, rec.Code)
		}
	}
	if rec := verify("bad.db"); rec.Code != http.StatusUnprocessableEntity || strings.Contains(rec.Body.String(), "SQLite integrity verified") {
		t.Fatal("corrupt backup accepted")
	}
	if _, err := store.DB().Exec("CREATE TRIGGER reject_verify BEFORE INSERT ON activity WHEN NEW.action='verify_backup' BEGIN SELECT RAISE(ABORT,'audit unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if rec := verify(name); rec.Code != http.StatusServiceUnavailable || strings.Contains(rec.Body.String(), result["sha256"].(string)) {
		t.Fatal("verification result disclosed without final audit")
	}
}

func TestRecentExecutionSummaryIsOnDemandAndPrivate(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	ctx := context.Background()
	if _, err := store.DB().ExecContext(ctx, `INSERT INTO activity(actor,action,success,detail,error_code,duration_ms) VALUES ('fixture-agent','RUN_COMMAND',0,'private-summary-marker','SSH_TIMEOUT',40)`); err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "es", "pt"} {
		if err := store.SetSetting(ctx, "admin_language", lang); err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		srv.handleActivitySummary(rec, adminTestRequest(http.MethodGet, "/activity/summary"))
		body := rec.Body.String()
		if rec.Code != http.StatusOK || !strings.Contains(body, "fixture-agent") || !strings.Contains(body, "p95 40 ms") || strings.Contains(body, "private-summary-marker") || strings.Contains(body, "hx-trigger=\"every") {
			t.Fatalf("invalid summary for %s: %d %s", lang, rec.Code, body)
		}
	}
}

func TestActivityLiveIsBoundedWithoutHistoricalCount(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	ctx := context.Background()
	if _, err := store.DB().ExecContext(ctx, `INSERT INTO activity(actor,action,success,detail) VALUES ('old-live-fixture','RUN_COMMAND',1,'old-live-marker')`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().ExecContext(ctx, `WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<1000)
 INSERT INTO activity(actor,action,success,detail) SELECT 'recent-live-fixture','RUN_COMMAND',1,'recent-live-marker' FROM n`); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	srv.handleActivity(rec, adminTestRequest(http.MethodGet, "/activity?actor=old-live-fixture&live=1"))
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "old-live-marker") || !strings.Contains(rec.Body.String(), "No matching activity in the recent window.") {
		t.Fatalf("live view not bounded: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	srv.handleActivity(rec, adminTestRequest(http.MethodGet, "/activity?actor=old-live-fixture"))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "old-live-marker") || !strings.Contains(rec.Body.String(), "Page 1 of 1") {
		t.Fatalf("full history no longer accessible: %d", rec.Code)
	}
}

func TestLiveActivityExpiredSessionDoesNotRedirectFragment(t *testing.T) {
	srv, _ := setupTestAdminServer(t)
	f := &adminHTTPFixture{srv: srv}
	rec := f.request(http.MethodGet, "/activity?live=1", nil, "127.0.0.1:43210", map[string]string{"HX-Request": "true"})
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("Location") != "" {
		t.Fatalf("expired fragment status=%d", rec.Code)
	}
	rec = f.local(http.MethodGet, "/activity?live=1", nil)
	if rec.Code != http.StatusFound {
		t.Fatalf("ordinary navigation did not redirect %d", rec.Code)
	}
	f.login(t, "testpass")
	rec = f.request(http.MethodGet, "/activity?live=1", nil, "127.0.0.1:43210", map[string]string{"HX-Request": "true"})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "activity-refresh-warning") {
		t.Fatalf("authenticated fragment unavailable %d", rec.Code)
	}
}

func TestCreationFailureRetainsNonSecretFormAndDoesNotReportSuccess(t *testing.T) {
	for _, tc := range []struct {
		name, path, action string
		values             url.Values
	}{
		{"target", "/targets/add", "add_target", url.Values{"id": {"test-target"}, "display_name": {"fixture-retry-name"}, "platform": {"linux"}, "host": {"127.0.0.1"}, "user": {"testuser"}, "port": {"22"}, "privilege_policy": {"never"}, "enabled": {"on"}}},
		{"project", "/projects/add", "add_project", url.Values{"id": {"test-proj"}, "target_id": {"test-target"}, "display_name": {"fixture-retry-name"}, "root": {"/srv/test"}, "read": {"on"}, "enabled": {"on"}}},
		{"client", "/clients/add", "add_client", url.Values{"id": {"test-client"}, "display_name": {"fixture-retry-name"}, "protocol": {"mcp"}, "enabled": {"on"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, store := setupTestAdminServer(t)
			rec := httptest.NewRecorder()
			req := adminPostForm(tc.path, tc.values)
			switch tc.name {
			case "target":
				srv.handleTargetAdd(rec, req)
			case "project":
				srv.handleProjectAdd(rec, req)
			case "client":
				srv.handleClientAdd(rec, req)
			}
			body := rec.Body.String()
			if rec.Code != http.StatusInternalServerError || !strings.Contains(body, "fixture-retry-name") || !strings.Contains(body, "could not be saved") || strings.Contains(body, "UNIQUE constraint failed") {
				t.Fatalf("creation failure lost form or exposed internals: status=%d", rec.Code)
			}
			var n int
			if err := store.DB().QueryRow("SELECT count(*) FROM activity WHERE action=? AND success=0 AND error_code='STORE_ERROR'", tc.action).Scan(&n); err != nil || n != 1 {
				t.Fatalf("failure audit n=%d err=%v", n, err)
			}
		})
	}
}

func TestCredentialWorkBusyIsRecoverableAndNeverEchoesPassword(t *testing.T) {
	srv, _ := setupTestAdminServer(t)
	f := &adminHTTPFixture{srv: srv}
	rec := f.local(http.MethodGet, "/login", nil)
	form := url.Values{"username": {"admin"}, "password": {"testpass"}, "csrf_token": {extractCSRFToken(rec.Body.String())}}
	srv.credentialWorkMu.Lock()
	rec = f.local(http.MethodPost, "/login", form)
	srv.credentialWorkMu.Unlock()
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "5" || !strings.Contains(rec.Body.String(), "Credential verification busy") || strings.Contains(rec.Body.String(), "testpass") {
		t.Fatalf("wrong busy response %d", rec.Code)
	}
	rec = f.local(http.MethodPost, "/login", form)
	if rec.Code != http.StatusFound {
		t.Fatalf("login did not recover %d", rec.Code)
	}
}
func TestWebBootstrapAuditFailureAndResidualTokenStatus(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	if _, err := store.DB().Exec("UPDATE admin_users SET enabled=0"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srv.cfg.BootstrapTokenFile, []byte("synthetic-bootstrap-fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	f := &adminHTTPFixture{srv: srv}
	rec := f.local(http.MethodGet, "/setup", nil)
	form := url.Values{"bootstrap_token": {"synthetic-bootstrap-fixture"}, "password": {"synthetic-new-password"}, "password_confirm": {"synthetic-new-password"}, "csrf_token": {extractCSRFToken(rec.Body.String())}}
	if _, err := store.DB().Exec("CREATE TRIGGER reject_bootstrap_audit BEFORE INSERT ON activity WHEN NEW.action='admin_bootstrap' BEGIN SELECT RAISE(ABORT,'fixture'); END"); err != nil {
		t.Fatal(err)
	}
	rec = f.local(http.MethodPost, "/setup", form)
	if rec.Code != http.StatusServiceUnavailable || strings.Contains(rec.Body.String(), "synthetic-new-password") {
		t.Fatalf("bootstrap failure status=%d", rec.Code)
	}
	if enabled, err := store.HasEnabledAdmin(context.Background()); err != nil || enabled {
		t.Fatal("failed audited bootstrap enabled account")
	}
	if _, err := os.Stat(srv.cfg.BootstrapTokenFile); err != nil {
		t.Fatal("token lost on rollback")
	}
	if _, err := store.DB().Exec("DROP TRIGGER reject_bootstrap_audit"); err != nil {
		t.Fatal(err)
	}
	rec = f.local(http.MethodPost, "/setup", form)
	if rec.Code != http.StatusFound {
		t.Fatalf("bootstrap retry status=%d", rec.Code)
	}
	if _, err := os.Stat(srv.cfg.BootstrapTokenFile); !os.IsNotExist(err) {
		t.Fatal("completed bootstrap token not cleaned")
	}
	// Simulate a residual file after interruption, without repeating bootstrap.
	if err := os.WriteFile(srv.cfg.BootstrapTokenFile, []byte("synthetic-residual-fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	f.login(t, "synthetic-new-password")
	rec = f.local(http.MethodGet, "/system", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "bootstrap token cleanup pending") || strings.Contains(rec.Body.String(), "synthetic-residual-fixture") {
		t.Fatalf("residual token observation status=%d", rec.Code)
	}
	rec = f.local(http.MethodGet, "/setup", nil)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login" {
		t.Fatal("residual token reopened bootstrap")
	}
}

func TestActivityRecoversOutOfRangeFilteredPage(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	ctx := context.Background()
	for i := 1; i <= 26; i++ {
		if _, err := store.DB().ExecContext(ctx, `INSERT INTO activity(timestamp,actor,action,success,detail) VALUES (?,?,?,?,?)`, fmt.Sprintf("2026-09-27 04:%02d:00", i), "fixture-pagination", fmt.Sprintf("PAGINATION_ROW_%02d", i), 1, "fixture"); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name, url, page, mustContain, mustNotContain string
		status                                       int
	}{
		{"stale-filtered", "/activity?actor=fixture-pagination&page=999999", "Page 2 of 2", "PAGINATION_ROW_01", "No activity matches the current filters.", http.StatusOK},
		{"valid-last", "/activity?actor=fixture-pagination&page=2", "Page 2 of 2", "PAGINATION_ROW_01", "PAGINATION_ROW_26", http.StatusOK},
		{"valid-first", "/activity?actor=fixture-pagination&page=1", "Page 1 of 2", "PAGINATION_ROW_26", "PAGINATION_ROW_01", http.StatusOK},
		{"empty-filter", "/activity?actor=fixture-absent&page=50", "Page 1 of 1", "No activity matches the current filters.", "PAGINATION_ROW_01", http.StatusOK},
		{"hard-cap", "/activity?page=1000001", "", "Page number out of range.", "", http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			srv.handleActivity(rec, adminTestRequest(http.MethodGet, tc.url))
			body := rec.Body.String()
			if rec.Code != tc.status || !strings.Contains(body, tc.page) || !strings.Contains(body, tc.mustContain) || (tc.mustNotContain != "" && strings.Contains(body, tc.mustNotContain)) {
				t.Fatalf("unexpected activity response: status=%d page=%q required=%q forbidden=%q", rec.Code, tc.page, tc.mustContain, tc.mustNotContain)
			}
			if tc.name == "stale-filtered" && (!strings.Contains(body, `/activity?actor=fixture-pagination&amp;page=1`) || strings.Contains(body, `/activity?actor=fixture-pagination&amp;page=999998`)) {
				t.Fatal("previous link did not recover to correct filtered page")
			}
		})
	}
}

func TestSystemDisplaysInvalidDeploymentMetadataWithoutLosingObservations(t *testing.T) {
	srv, _ := setupTestAdminServer(t)
	home := t.TempDir()
	t.Setenv("MCP_GATEWAY_HOME", home)
	dir := filepath.Join(home, "mcp-gateway")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".deployment.json"), []byte("null"), 0600); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	srv.handleSystem(rec, adminTestRequest(http.MethodGet, "/system"))
	body := rec.Body.String()
	for _, want := range []string{"Live appliance observations", "Service status", "Not verified", "deployment record is not a JSON object"} {
		if rec.Code != http.StatusOK || !strings.Contains(body, want) {
			t.Fatalf("missing %s status=%d", want, rec.Code)
		}
	}
}

func TestSystemMemoryObservationRendersUnknownSeparatelyFromZero(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	observation, err := srv.cfg.Core.ApplianceSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "es", "pt"} {
		if err := store.SetSetting(context.Background(), "admin_language", lang); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name   string
			memory map[string]any
			want   string
		}{
			{"unknown", map[string]any{"available": false, "total_mb": nil, "available_mb": nil, "used_mb": nil}, translateAdmin(lang, "Unknown")},
			{"zero", map[string]any{"available": true, "total_mb": 172, "available_mb": 0, "used_mb": 172}, "0 " + translateAdmin(lang, "MiB free /") + " 172 " + translateAdmin(lang, "MiB total")},
			{"normal", map[string]any{"available": true, "total_mb": 172, "available_mb": 70, "used_mb": 102}, "70 " + translateAdmin(lang, "MiB free /") + " 172 " + translateAdmin(lang, "MiB total")},
		} {
			t.Run(lang+"/"+tc.name, func(t *testing.T) {
				observation["memory"] = tc.memory
				rec := httptest.NewRecorder()
				srv.render(rec, adminTestRequest(http.MethodGet, "/system"), "system.html", pongo2.Context{"observation": observation, "bootstrap_state": "Admin configured; bootstrap token absent"})
				body := rec.Body.String()
				label := translateAdmin(lang, "Memory (RAM)")
				_, row, found := strings.Cut(body, label+"</span>")
				row, _, _ = strings.Cut(row, "</div>")
				if rec.Code != http.StatusOK || !found || !strings.Contains(row, ">"+tc.want+"</span>") {
					t.Fatalf("status=%d memory row=%q want=%q; error=%q", rec.Code, row, tc.want, body[:min(len(body), 200)])
				}
			})
		}
	}
}

func TestSystemScalarObservationsRenderUnknownSeparatelyFromZero(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	observation, err := srv.cfg.Core.ApplianceSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "es", "pt"} {
		if err := store.SetSetting(context.Background(), "admin_language", lang); err != nil {
			t.Fatal(err)
		}
		unknown := translateAdmin(lang, "Unknown")
		for _, tc := range []struct {
			name                           string
			uptime, temp                   any
			load                           map[string]any
			wantUptime, wantLoad, wantTemp string
		}{
			{"unknown", nil, nil, map[string]any{"1m": nil, "5m": nil, "15m": nil}, unknown, unknown, unknown},
			{"zero", 0, 0, map[string]any{"1m": 0, "5m": 0, "15m": 0}, "0", "0.00 / 0.00 / 0.00", "0.0"},
			{"normal", 123, -2.5, map[string]any{"1m": 0.12, "5m": 1, "15m": 2}, "123", "0.12 / 1.00 / 2.00", "-2.5"},
		} {
			t.Run(lang+"/"+tc.name, func(t *testing.T) {
				observation["uptime_seconds"] = tc.uptime
				observation["cpu_load"] = tc.load
				observation["temperature_c"] = tc.temp
				rec := httptest.NewRecorder()
				srv.render(rec, adminTestRequest(http.MethodGet, "/system"), "system.html", pongo2.Context{"observation": observation, "bootstrap_state": "Admin configured; bootstrap token absent"})
				body := rec.Body.String()
				for label, want := range map[string]string{"Uptime (seconds)": tc.wantUptime, "CPU load (1 / 5 / 15 min)": tc.wantLoad, "Temperature (°C)": tc.wantTemp} {
					_, row, found := strings.Cut(body, translateAdmin(lang, label)+"</dt>")
					row, _, _ = strings.Cut(row, "</div>")
					if rec.Code != http.StatusOK || !found || row != "<dd>"+want+"</dd>" {
						t.Errorf("status=%d label=%q row=%q want=%q; response=%q", rec.Code, label, row, want, body[:min(len(body), 200)])
					}
				}
			})
		}
	}
}

func TestMaintenanceShowsClientRegistryWithoutClaimingExternalAccess(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	f := &adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	rec := f.local(http.MethodGet, "/maintenance", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("maintenance status=%d", rec.Code)
	}
	csrf := extractCSRFToken(rec.Body.String())
	if csrf == "" {
		t.Fatal("missing CSRF token")
	}
	if _, err := store.DB().Exec("UPDATE ai_clients SET enabled=0, notes='fixture-note-private' WHERE id='test-client'"); err != nil {
		t.Fatal(err)
	}
	run := func() *httptest.ResponseRecorder {
		return f.local(http.MethodPost, "/maintenance/doctor", url.Values{"scope": {"local"}, "csrf_token": {csrf}})
	}
	rec = run()
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, "Client Registry") || !strings.Contains(body, "0 enabled of 1 registered clients; external access not tested") || strings.Contains(body, "fixture-note-private") {
		t.Fatalf("client inventory was not correctly rendered: status=%d", rec.Code)
	}
	if _, err := store.DB().Exec("ALTER TABLE ai_clients RENAME TO unavailable_clients"); err != nil {
		t.Fatal(err)
	}
	rec = run()
	body = rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, "Client Registry inventory unavailable") || !strings.Contains(body, "ERROR") {
		t.Fatalf("required inventory failure was not rendered: status=%d", rec.Code)
	}
}

func TestSystemStorageObservationRendersUnknownSeparatelyFromZero(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	observation, err := srv.cfg.Core.ApplianceSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "es", "pt"} {
		if err := store.SetSetting(context.Background(), "admin_language", lang); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name    string
			storage map[string]any
			want    string
		}{
			{"unknown", map[string]any{"available": false, "root_total_gb": nil, "root_free_gb": nil}, translateAdmin(lang, "Unknown")},
			{"full", map[string]any{"available": true, "root_total_gb": 2.0, "root_free_gb": 0.0, "root_free_bytes": uint64(0)}, "0 " + translateAdmin(lang, "GiB free /") + " 2 " + translateAdmin(lang, "GiB total")},
			{"normal", map[string]any{"available": true, "root_total_gb": 2.0, "root_free_gb": 1.0}, "1 " + translateAdmin(lang, "GiB free /") + " 2 " + translateAdmin(lang, "GiB total")},
			{"small-rounded", map[string]any{"available": true, "root_total_gb": 0.0, "root_free_gb": 0.0, "root_free_bytes": uint64(204800)}, "&lt;0.01 " + translateAdmin(lang, "GiB free /") + " &lt;0.01 " + translateAdmin(lang, "GiB total")},
			{"small-full", map[string]any{"available": true, "root_total_gb": 0.0, "root_free_gb": 0.0, "root_free_bytes": uint64(0)}, "0 " + translateAdmin(lang, "GiB free /") + " &lt;0.01 " + translateAdmin(lang, "GiB total")},
		} {
			t.Run(lang+"/"+tc.name, func(t *testing.T) {
				observation["storage"] = tc.storage
				rec := httptest.NewRecorder()
				srv.render(rec, adminTestRequest(http.MethodGet, "/system"), "system.html", pongo2.Context{"observation": observation, "bootstrap_state": "Admin configured; bootstrap token absent"})
				_, row, found := strings.Cut(rec.Body.String(), translateAdmin(lang, "Root Disk Space")+"</span>")
				row, _, _ = strings.Cut(row, "</div>")
				if rec.Code != http.StatusOK || !found || !strings.Contains(row, ">"+tc.want+"</span>") {
					t.Fatalf("status=%d row=%q want=%q", rec.Code, row, tc.want)
				}
			})
		}
	}
}

func TestSystemDisplaysUnverifiedEmptyRuntimeAcrossLocales(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	home := t.TempDir()
	t.Setenv("MCP_GATEWAY_HOME", home)
	dir := filepath.Join(home, "mcp-gateway")
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0700); err != nil {
		t.Fatal(err)
	}
	const emptySHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	for name, data := range map[string]string{
		".deployment.json":  fmt.Sprintf(`{"commit":"0123456789abcdef0123456789abcdef01234567","adapter_sha256":%q,"runtime":"go-only","verified":true,"live_adapter_sha256":"forged-live-hash"}`, emptySHA),
		".deployed-git-sha": "0123456789abcdef0123456789abcdef01234567\n", "bin/mcp-gateway-adapter": "",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	f := adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	for _, lang := range []string{"en", "es", "pt"} {
		t.Run(lang, func(t *testing.T) {
			if err := store.SetSetting(context.Background(), "admin_language", lang); err != nil {
				t.Fatal(err)
			}
			rec := f.local(http.MethodGet, "/system", nil)
			body := rec.Body.String()
			if rec.Code != http.StatusOK || !strings.Contains(body, translateAdmin(lang, "Not verified")) ||
				!strings.Contains(body, translateAdmin(lang, "Service status")) ||
				!strings.Contains(body, "live adapter is invalid, changed or could not be hashed") || strings.Contains(body, emptySHA) || strings.Contains(body, "forged-live-hash") {
				t.Fatalf("incorrect system observation: status=%d lang=%s", rec.Code, lang)
			}
		})
	}
}
