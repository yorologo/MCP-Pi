package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/flosch/pongo2/v6"
	"mcp-gateway-adapter/internal/core"
	"mcp-gateway-adapter/internal/registry"
)

func TestTargetBackendBudgetReasonRemainsVisibleWithElevatedLogin(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	target := registry.Target{ID: "test-target", Platform: "linux", PrivilegePolicy: "always_allow", PrivilegeUser: "alternate"}
	for _, lang := range []string{"en", "es", "pt"} {
		t.Run(lang, func(t *testing.T) {
			if err := store.SetSetting(context.Background(), "admin_language", lang); err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				name, reason string
				ready        bool
			}{
				{"budget", "Privilege backend verification budget exhausted", false},
				{"cancelled", "Privilege backend verification cancelled", false},
				{"ready", "", true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					facts := map[string]any{
						"probe_status": "ok",
						"privilege": map[string]any{
							"current_level": "root", "maximum_level": "root", "backend": "privileged-ssh",
							"backend_ready": tc.ready, "transport_already_elevated": true, "backend_reason": tc.reason,
						},
					}
					view := targetPrivilegeStatusView(target, nil, nil, core.Response{OK: true, Result: map[string]any{"facts": facts}})
					rec := httptest.NewRecorder()
					srv.renderStatus(rec, adminFormRequest(http.MethodGet, "/targets/test-target/edit", nil), "target_form.html", pongo2.Context{
						"target": target, "is_edit": true, "privilege_status": view, "section": "targets",
					}, http.StatusOK)
					body := rec.Body.String()
					translated := translateAdmin(lang, tc.reason)
					if tc.reason != "" && lang != "en" && translated == tc.reason {
						t.Errorf("missing %s translation", lang)
					}
					if rec.Code != http.StatusOK || rec.Header().Get("Content-Language") != lang ||
						strings.Contains(body, "PRIVILEGE_SETUP_REQUIRED") == tc.ready ||
						(!tc.ready && !strings.Contains(body, translated)) {
						t.Errorf("selected backend warning incorrect in %s: status=%d; warning=%v reason visible=%v", lang, rec.Code, strings.Contains(body, "PRIVILEGE_SETUP_REQUIRED"), strings.Contains(body, translated))
					}
				})
			}
		})
	}
}
