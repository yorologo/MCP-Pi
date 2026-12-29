package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/flosch/pongo2/v6"
	"mcp-gateway-adapter/internal/registry"
)

func TestADBGuidePrerequisiteGates(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	ctx := context.Background()
	target := registry.Target{ID: "phone", Platform: registry.AndroidADBPlatform, Enabled: true}
	const executable = "Present; execution not verified"
	const reachable = "TCP reachable; daemon identity not verified"
	for _, tc := range []struct {
		name, exec, socket, phase string
		start, pair               bool
	}{
		{"missing", "Not found in Admin service PATH", "Unavailable / not verified", "missing", false, false},
		{"invalid", "Not a regular executable", reachable, "missing", false, false},
		{"not started", executable, "Unavailable / not verified", "start", true, false},
		{"observed", executable, reachable, "review", true, true},
	} {
		for _, lang := range []string{"en", "es", "pt"} {
			t.Run(tc.name+"/"+lang, func(t *testing.T) {
				if err := store.SetSetting(ctx, "admin_language", lang); err != nil {
					t.Fatal(err)
				}
				rows := []connectionPrerequisite{{"ADB host executable", tc.exec, "adb"}, {"ADB local socket", tc.socket, "127.0.0.1:5037"}}
				phase := adbGuidePhase(rows)
				if phase != tc.phase {
					t.Fatalf("phase=%s want %s", phase, tc.phase)
				}
				rec := httptest.NewRecorder()
				srv.render(rec, adminTestRequest(http.MethodGet, "/targets/phone/edit"), "target_form.html", pongo2.Context{"target": target, "is_edit": true, "section": "targets", "adb_prerequisites": rows, "adb_guide_phase": phase})
				page := rec.Body.String()
				if rec.Code != http.StatusOK || !strings.Contains(page, translateAdmin(lang, "Server terminal (Raspberry Pi or other appliance), not Termux on your phone")) || strings.Contains(page, `id="adb-start-command"`) != tc.start || strings.Contains(page, `id="adb-pair-command"`) != tc.pair || strings.Contains(page, `id="adb-guide-blocked"`) == tc.pair || strings.Contains(page, `name="pairing_code"`) || (tc.start && !strings.Contains(page, "adb -L tcp:localhost:5037 start-server")) || strings.Contains(page, "adb -L tcp:127.0.0.1:5037 start-server") {
					t.Fatalf("unexpected guide: %d %s", rec.Code, page)
				}
			})
		}
	}
	if adbGuidePhase(nil) != "missing" {
		t.Fatal("absent observations must fail closed")
	}
}
