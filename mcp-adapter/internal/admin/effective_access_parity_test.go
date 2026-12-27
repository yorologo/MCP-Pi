package admin

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"mcp-gateway-adapter/internal/core"
)

func TestEffectiveAccessMatchesConcreteRuntimeReadGate(t *testing.T) {
	for _, tool := range []string{"read_file", "file_stat", "list_directory", "search"} {
		t.Run(tool, func(t *testing.T) {
			srv, store := setupTestAdminServer(t)
			t.Cleanup(func() { store.Close() })
			if _, err := store.DB().Exec("UPDATE projects SET read_enabled=0 WHERE target_id='test-target' AND id='test-proj'"); err != nil {
				t.Fatal(err)
			}
			f := &adminHTTPFixture{srv: srv}
			f.login(t, "testpass")
			path := "/clients/test-client/grants"
			page := f.local(http.MethodGet, path, nil)
			rec := f.local(http.MethodPost, path+"/check", url.Values{"csrf_token": {extractCSRFToken(page.Body.String())}, "target_id": {"test-target"}, "project_id": {"test-proj"}, "tool_name": {tool}})
			args := map[string]any{"target": "test-target", "project": "test-proj", "relative_path": "fixture", "pattern": "fixture"}
			got := srv.cfg.Core.Invoke(context.Background(), core.Invocation{ClientID: "test-client", RequestID: "parity-fixture"}, tool, args)
			if got["ok"] != false || !strings.Contains(got["error"].(map[string]any)["message"].(string), "Read capability is disabled") {
				t.Fatalf("runtime read gate not reproduced: %#v", got)
			}
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), ">DENIED</div>") || strings.Contains(rec.Body.String(), ">ALLOWED</div>") {
				t.Errorf("Admin check disagrees with runtime read gate: status=%d allowed=%v runtime=%v", rec.Code, strings.Contains(rec.Body.String(), ">ALLOWED</div>"), got["error"])
			}
		})
	}
}

func TestEffectiveAccessRejectsIncompleteRuntimeScope(t *testing.T) {
	for _, tc := range []struct{ tool, target, project string }{
		{"read_file", "*", "*"}, {"read_file", "test-target", "*"}, {"target_status", "*", "*"}, {"write_file", "*", "*"},
	} {
		t.Run(tc.tool+"/"+tc.target+"/"+tc.project, func(t *testing.T) {
			srv, store := setupTestAdminServer(t)
			t.Cleanup(func() { store.Close() })
			if _, err := store.DB().Exec("UPDATE grants SET capability='*',target_id=NULL,project_id=NULL WHERE client_id='test-client'"); err != nil {
				t.Fatal(err)
			}
			if err := store.SetSetting(context.Background(), "writes_enabled", "true"); err != nil {
				t.Fatal(err)
			}
			f := &adminHTTPFixture{srv: srv}
			f.login(t, "testpass")
			path := "/clients/test-client/grants"
			page := f.local(http.MethodGet, path, nil)
			rec := f.local(http.MethodPost, path+"/check", url.Values{"csrf_token": {extractCSRFToken(page.Body.String())}, "target_id": {tc.target}, "project_id": {tc.project}, "tool_name": {tc.tool}})
			args := map[string]any{"relative_path": "fixture", "content": "fixture"}
			if tc.target != "*" {
				args["target"] = tc.target
			}
			if tc.project != "*" {
				args["project"] = tc.project
			}
			got := srv.cfg.Core.Invoke(context.Background(), core.Invocation{ClientID: "test-client", RequestID: "scope-fixture"}, tc.tool, args)
			if got["ok"] != false || got["error"].(map[string]any)["code"] != "INVALID_ARGUMENTS" {
				t.Fatalf("runtime scope not reproduced: %#v", got)
			}
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), ">DENIED</div>") || strings.Contains(rec.Body.String(), ">ALLOWED</div>") {
				t.Errorf("Admin check accepted incomplete scope: status=%d allowed=%v runtime=%v", rec.Code, strings.Contains(rec.Body.String(), ">ALLOWED</div>"), got["error"])
			}
		})
	}
}

func TestEffectiveAccessReportsOnlyApplicableScope(t *testing.T) {
	for _, tc := range []struct{ tool, sql, want string }{
		{"health", "UPDATE targets SET enabled=0 WHERE id='test-target'", "health @ * / *"},
		{"target_status", "UPDATE projects SET enabled=0 WHERE id='test-proj' AND target_id='test-target'", "target_status @ test-target / *"},
		{"read_file", "UPDATE projects SET read_enabled=1 WHERE id='test-proj' AND target_id='test-target'", "read_file @ test-target / test-proj"},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			srv, store := setupTestAdminServer(t)
			t.Cleanup(func() { store.Close() })
			if _, err := store.DB().Exec(tc.sql); err != nil {
				t.Fatal(err)
			}
			f := &adminHTTPFixture{srv: srv}
			f.login(t, "testpass")
			path := "/clients/test-client/grants"
			page := f.local(http.MethodGet, path, nil)
			rec := f.local(http.MethodPost, path+"/check", url.Values{"csrf_token": {extractCSRFToken(page.Body.String())}, "target_id": {"test-target"}, "project_id": {"test-proj"}, "tool_name": {tc.tool}})
			body := rec.Body.String()
			if rec.Code != 200 || !strings.Contains(body, ">ALLOWED</div>") || !strings.Contains(body, tc.want) || !strings.Contains(body, "Reachability and execution are not verified.") {
				t.Fatalf("scope/config evidence not truthful: status %d allowed %v scope %v", rec.Code, strings.Contains(body, ">ALLOWED</div>"), strings.Contains(body, tc.want))
			}
			if tc.tool == "health" {
				got := srv.cfg.Core.Invoke(context.Background(), core.Invocation{ClientID: "test-client", RequestID: "scope-fixture"}, "health", nil)
				if got["ok"] != true {
					t.Fatalf("runtime gateway scope: %#v", got)
				}
			}
		})
	}
}

func TestEffectiveAccessRejectedReadGateLocalized(t *testing.T) {
	for _, lang := range []string{"es", "pt"} {
		t.Run(lang, func(t *testing.T) {
			srv, store := setupTestAdminServer(t)
			t.Cleanup(func() { store.Close() })
			if _, err := store.DB().Exec("UPDATE projects SET read_enabled=0 WHERE id='test-proj' AND target_id='test-target'"); err != nil {
				t.Fatal(err)
			}
			if err := store.SetSetting(context.Background(), "admin_language", lang); err != nil {
				t.Fatal(err)
			}
			f := &adminHTTPFixture{srv: srv}
			f.login(t, "testpass")
			path := "/clients/test-client/grants"
			page := f.local(http.MethodGet, path, nil)
			rec := f.local(http.MethodPost, path+"/check", url.Values{"csrf_token": {extractCSRFToken(page.Body.String())}, "target_id": {"test-target"}, "project_id": {"test-proj"}, "tool_name": {"read_file"}})
			localized := translateAdmin(lang, "Read capability is disabled for this project")
			if rec.Code != 200 || localized == "Read capability is disabled for this project" || !strings.Contains(rec.Body.String(), localized) || !strings.Contains(rec.Body.String(), ">"+translateAdmin(lang, "DENIED")+"</div>") {
				t.Fatalf("missing localized denied evidence: %d", rec.Code)
			}
		})
	}
}
