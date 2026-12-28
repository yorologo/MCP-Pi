package admin

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"mcp-gateway-adapter/internal/core"
)

func TestMaintenanceSecurityUpdateEvidenceLocalizedAndBounded(t *testing.T) {
	for _, lang := range []string{"en", "es", "pt"} {
		t.Run(lang, func(t *testing.T) {
			data := map[string]any{"security_updates": strings.Repeat("PrivateLogFixture", 5000), "security_updates_evidence": core.SecurityUpdatesEvidence{LogState: "observed_text", ConfigurationState: "present"}}
			got := maintenanceSecurityUpdatesEvidenceMessage(lang, data)
			const msg = "Update log: %s. Configuration: %s. Effective update policy, automatic reboot, service state and installation were not verified."
			want := fmt.Sprintf(translateAdmin(lang, msg), translateAdmin(lang, "Log text observed"), translateAdmin(lang, "File present"))
			if got != want || strings.Contains(got, "PrivateLogFixture") || len(got) > 500 || lang != "en" && translateAdmin(lang, msg) == msg {
				t.Fatalf("incorrect evidence message: %q", got)
			}
			if maintenanceSecurityUpdatesEvidenceMessage(lang, map[string]any{"security_updates": "legacy"}) != "" {
				t.Fatal("invented observation without evidence")
			}
		})
	}
}

func TestAdminMaintenanceShowsUnverifiedUpdateEvidence(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	f := adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	for _, lang := range []string{"en", "es", "pt"} {
		t.Run(lang, func(t *testing.T) {
			if err := store.SetSetting(context.Background(), "admin_language", lang); err != nil {
				t.Fatal(err)
			}
			get := f.local(http.MethodGet, "/maintenance", nil)
			post := f.local(http.MethodPost, "/maintenance/repair", url.Values{"csrf_token": {extractCSRFToken(get.Body.String())}})
			if post.Code != http.StatusFound {
				t.Fatalf("maintenance POST=%d %s", post.Code, post.Body.String())
			}
			get = f.local(http.MethodGet, "/maintenance", nil)
			msg := translateAdmin(lang, "Update log: %s. Configuration: %s. Effective update policy, automatic reboot, service state and installation were not verified.")
			suffix := strings.Split(msg, "%s")[2]
			if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), suffix) {
				t.Fatalf("missing localized limitation in %s", lang)
			}
		})
	}
}
