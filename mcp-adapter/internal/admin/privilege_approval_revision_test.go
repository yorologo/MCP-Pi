package admin

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"mcp-gateway-adapter/internal/core"
	"mcp-gateway-adapter/internal/registry"
	"mcp-gateway-adapter/internal/remote"
)

type approvalBootFixture struct {
	remote.Transport
	boot string
}

func (f *approvalBootFixture) RunCommand(_ context.Context, _ registry.Target, _ string, _ remote.CommandOptions) (remote.CommandResult, error) {
	return remote.CommandResult{Stdout: "fixture-host\n"}, nil
}
func (f *approvalBootFixture) ProbeFacts(_ context.Context, _ registry.Target, _, _ bool, _ time.Duration) (map[string]any, error) {
	return testPrivilegeStatusResponse(f.boot).Result.(map[string]any)["facts"].(map[string]any), nil
}

func privilegeApprovalFixture(t *testing.T, policyName, lang string) (*adminHTTPFixture, *registry.Store, *approvalBootFixture) {
	t.Helper()
	srv, store := setupTestAdminServer(t)
	t.Cleanup(func() { store.Close() })
	ctx := context.Background()
	target := targetFixture(t, store)
	target.PrivilegePolicy = policyName
	if err := store.UpdateTarget(ctx, target); err != nil {
		t.Fatal(err)
	}
	if err := store.SetSetting(ctx, "shell_enabled", "true"); err != nil {
		t.Fatal(err)
	}
	if err := store.SetSetting(ctx, "admin_language", lang); err != nil {
		t.Fatal(err)
	}
	for _, capability := range []string{"target_shell", "target_admin"} {
		if _, err := store.AddGrant(ctx, registry.Grant{ClientID: "test-client", TargetID: "test-target", ProjectID: "test-proj", Capability: capability, Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	stub := &approvalBootFixture{boot: "fixture-boot-one"}
	srv.cfg.Core = core.NewWithRemote(store, core.Config{}, stub)
	f := &adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	return f, store, stub
}

var approvalScopeOption = regexp.MustCompile(`(?s)<select id="privilege-approval-scope"[^>]*>.*?<option value="([^"]+)"`)
var approvalBootInput = regexp.MustCompile(`name="approval_boot_id" value="([^"]*)"`)

func privilegeDiagnosticPage(t *testing.T, f *adminHTTPFixture) *httptest.ResponseRecorder {
	t.Helper()
	page := f.local(http.MethodGet, "/targets/test-target/edit", nil)
	if page.Code != 200 {
		t.Fatalf("target form unavailable: %d", page.Code)
	}
	body := page.Body.String()
	return f.local(http.MethodPost, "/targets/test-target/test", url.Values{"csrf_token": {extractCSRFToken(body)}, "target_revision": {formTargetRevision(body)}, "return_to": {"edit"}})
}

func privilegeApprovalForm(t *testing.T, f *adminHTTPFixture) url.Values {
	t.Helper()
	page := privilegeDiagnosticPage(t, f)
	body := page.Body.String()
	m := approvalScopeOption.FindStringSubmatch(body)
	if page.Code != 200 || len(m) != 2 {
		t.Fatalf("approval form not available: %d", page.Code)
	}
	form := url.Values{"csrf_token": {extractCSRFToken(body)}, "target_revision": {formTargetRevision(body)}, "scope": {html.UnescapeString(m[1])}}
	if v := approvalBootInput.FindStringSubmatch(body); len(v) == 2 {
		form.Set("approval_boot_id", html.UnescapeString(v[1]))
	}
	return form
}

func TestPrivilegeApprovalRejectsStaleDisplayedScope(t *testing.T) {
	for _, tc := range []struct{ name, lang, policy, sql string }{
		{"target", "en", "ask_always", "UPDATE targets SET host='192.0.2.40',user='other' WHERE id='test-target'"},
		{"project", "es", "ask_always", "UPDATE projects SET root='/new-project' WHERE target_id='test-target' AND id='test-proj'"},
		{"client", "pt", "ask_always", "UPDATE ai_clients SET display_name='replacement' WHERE id='test-client'"},
		{"grant", "en", "ask_always", "UPDATE grants SET project_id=NULL WHERE capability='target_admin' AND client_id='test-client'"},
		{"boot", "es", "ask_once_per_boot", ""},
		{"after_intent_project", "pt", "ask_always", "CREATE TRIGGER fixture_approval_race AFTER INSERT ON activity WHEN NEW.action='approve_target_privilege_attempt' BEGIN UPDATE projects SET root='/late-new-project' WHERE id='test-proj'; END"},
		{"after_intent_shell", "en", "ask_always", "CREATE TRIGGER fixture_approval_race AFTER INSERT ON activity WHEN NEW.action='approve_target_privilege_attempt' BEGIN UPDATE settings SET value='false' WHERE key='shell_enabled'; END"},
		{"after_intent_grant", "es", "ask_always", "CREATE TRIGGER fixture_approval_race AFTER INSERT ON activity WHEN NEW.action='approve_target_privilege_attempt' BEGIN UPDATE grants SET enabled=0 WHERE capability='target_admin'; END"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, store, stub := privilegeApprovalFixture(t, tc.policy, tc.lang)
			form := privilegeApprovalForm(t, f)
			if tc.sql != "" {
				if _, err := store.DB().Exec(tc.sql); err != nil {
					t.Fatal(err)
				}
			} else {
				stub.boot = "fixture-boot-two"
			}
			rec := f.local(http.MethodPost, "/targets/test-target/privileges/approve", form)
			got, err := store.GetPrivilegeApproval(context.Background(), "test-target")
			if err != nil || got != nil {
				t.Errorf("stale scope created lease: %+v %v", got, err)
			}
			if rec.Code != 302 || rec.Header().Get("Location") != "/targets/test-target/edit" {
				t.Errorf("expected conflict redirect: %d %s", rec.Code, rec.Header().Get("Location"))
			}
			var success, conflict int
			if err := store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='approve_target_privilege' AND success=1").Scan(&success); err != nil {
				t.Fatal(err)
			}
			if err := store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='approve_target_privilege' AND success=0 AND error_code='PRIVILEGE_APPROVAL_CONFLICT'").Scan(&conflict); err != nil || success != 0 || conflict != 1 {
				t.Errorf("success/conflict %d/%d err=%v", success, conflict, err)
			}
			page := f.local(http.MethodGet, "/targets/test-target/edit", nil)
			if !strings.Contains(page.Body.String(), translateAdmin(tc.lang, "Privilege approval context changed. Review the current Target boot and authorized scope before approving again.")) {
				t.Error("localized conflict missing")
			}
		})
	}
}

func TestPrivilegeApprovalFreshDisplayedScope(t *testing.T) {
	for _, name := range []string{"ask_always", "ask_once_per_boot"} {
		t.Run(name, func(t *testing.T) {
			f, store, stub := privilegeApprovalFixture(t, name, "en")
			form := privilegeApprovalForm(t, f)
			rec := f.local(http.MethodPost, "/targets/test-target/privileges/approve", form)
			got, err := store.GetPrivilegeApproval(context.Background(), "test-target")
			wantBoot := ""
			if name == "ask_once_per_boot" {
				wantBoot = stub.boot
			}
			if rec.Code != 302 || err != nil || got == nil || got.Policy != name || got.BootID != wantBoot || got.ClientID != "test-client" || got.ProjectID != "test-proj" {
				t.Fatalf("fresh approval failed: %d %+v %v", rec.Code, got, err)
			}
		})
	}
}

func TestPrivilegeApprovalRejectsMalformedRevisionAndAuditLoss(t *testing.T) {
	for _, name := range []string{"missing_target_revision", "duplicate_scope", "query_scope", "missing_boot", "duplicate_boot", "intent_audit", "outcome_audit"} {
		t.Run(name, func(t *testing.T) {
			policyName := "ask_always"
			if strings.Contains(name, "boot") {
				policyName = "ask_once_per_boot"
			}
			f, store, _ := privilegeApprovalFixture(t, policyName, "en")
			form := privilegeApprovalForm(t, f)
			ctx := context.Background()
			if err := store.SetPrivilegeApproval(ctx, "test-target", "ask_once_per_boot", "test-client", "test-proj", "existing-lease"); err != nil {
				t.Fatal(err)
			}
			before, err := store.GetPrivilegeApproval(ctx, "test-target")
			if err != nil || before == nil {
				t.Fatalf("fixture lease: %+v %v", before, err)
			}
			path := "/targets/test-target/privileges/approve"
			switch name {
			case "missing_target_revision":
				form.Del("target_revision")
			case "duplicate_scope":
				form.Add("scope", form.Get("scope"))
			case "query_scope":
				path += "?scope=" + url.QueryEscape(form.Get("scope"))
				form.Del("scope")
			case "missing_boot":
				form.Del("approval_boot_id")
			case "duplicate_boot":
				form.Add("approval_boot_id", "other")
			case "intent_audit", "outcome_audit":
				action := "approve_target_privilege_attempt"
				if name == "outcome_audit" {
					action = "approve_target_privilege"
				}
				if _, err := store.DB().Exec("CREATE TRIGGER reject_approval_audit BEFORE INSERT ON activity WHEN NEW.action='" + action + "' AND NEW.success=1 BEGIN SELECT RAISE(ABORT,'fixture audit failure'); END"); err != nil {
					t.Fatal(err)
				}
			}
			rec := f.local(http.MethodPost, path, form)
			after, err := store.GetPrivilegeApproval(ctx, "test-target")
			if err != nil || after == nil || *after != *before {
				t.Fatalf("existing lease changed: before=%+v after=%+v %v", before, after, err)
			}
			want := http.StatusBadRequest
			if name == "intent_audit" {
				want = http.StatusServiceUnavailable
			} else if name == "outcome_audit" {
				// Existing transactional Store mutation error contract.
				want = http.StatusInternalServerError
			}
			if rec.Code != want {
				t.Fatalf("status=%d want %d body=%s", rec.Code, want, rec.Body.String())
			}
		})
	}
}

func TestPrivilegeApprovalUnavailableBootDisablesFormAndRejectsPost(t *testing.T) {
	f, store, stub := privilegeApprovalFixture(t, "ask_once_per_boot", "en")
	stub.boot = ""
	form := privilegeApprovalForm(t, f)
	rec := privilegeDiagnosticPage(t, f)
	if !strings.Contains(rec.Body.String(), "class=\"btn-primary\" disabled") {
		t.Error("approval button was not disabled without boot identity")
	}
	form.Set("approval_boot_id", "guessed-boot")
	rec = f.local(http.MethodPost, "/targets/test-target/privileges/approve", form)
	if got, err := store.GetPrivilegeApproval(context.Background(), "test-target"); err != nil || got != nil || rec.Code != http.StatusFound {
		t.Fatalf("unavailable boot approval: %d %+v %v", rec.Code, got, err)
	}
}
