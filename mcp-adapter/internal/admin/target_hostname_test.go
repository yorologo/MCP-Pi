package admin

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/flosch/pongo2/v6"
	"net/http/httptest"

	"mcp-gateway-adapter/internal/core"
	"mcp-gateway-adapter/internal/remote"
)

func TestTargetConnectionReportsIncompleteHostname(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	defer store.Close()
	shim := filepath.Join(t.TempDir(), "ssh")
	srv.cfg.Core = core.NewWithRemote(store, core.Config{DBPath: store.Path(), BackupDir: filepath.Join(t.TempDir(), "backups")}, &remote.SSHTransport{SSHBinary: shim, IdentityFile: "/tmp/fixture-key", DefaultTimeout: time.Second, MaxOutputBytes: remote.CommandOutputHardLimit})
	f := &adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	for _, lang := range []string{"en", "es", "pt"} {
		t.Run(lang, func(t *testing.T) {
			if err := store.SetSetting(context.Background(), "admin_language", lang); err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct{ name, output, reason string }{
				{"empty", ":", "Remote hostname output is empty or invalid"},
				{"truncated", "head -c 300000 /dev/zero | tr '\\000' x", "Remote hostname output was truncated"},
				{"valid", "printf 'fixture-pc\\r\\n'", ""},
			} {
				t.Run(tc.name, func(t *testing.T) {
					if err := os.WriteFile(shim, []byte("#!/bin/sh\nfor last; do :; done\nif [ \"$last\" = hostname ]; then "+tc.output+"; else exit 7; fi\n"), 0700); err != nil {
						t.Fatal(err)
					}
					rec := f.local(http.MethodGet, "/targets", nil)
					csrf := extractCSRFToken(rec.Body.String())
					if csrf == "" {
						t.Fatal("missing target form")
					}
					rec = f.local(http.MethodPost, "/targets/test-target/test", url.Values{"csrf_token": {csrf}, "target_revision": {formTargetRevision(rec.Body.String())}})
					if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/targets" {
						t.Fatalf("test redirect %d %q", rec.Code, rec.Header().Get("Location"))
					}
					rec = f.local(http.MethodGet, "/targets", nil)
					body := html.UnescapeString(rec.Body.String())
					want := fmt.Sprintf(translateAdmin(lang, "Connection test passed for Target '%s'."), "test-target")
					if tc.reason != "" {
						translatedReason := translateAdmin(lang, tc.reason)
						if lang != "en" && translatedReason == tc.reason {
							t.Error("reason translation missing")
						}
						want = fmt.Sprintf(translateAdmin(lang, "Connection test failed for Target '%s': %s"), "test-target", translatedReason)
					}
					// Apostrophes are escaped by the Admin rendering pipeline.
					if rec.Code != http.StatusOK || rec.Header().Get("Content-Language") != lang || !strings.Contains(body, want) {
						t.Errorf("missing connection outcome in %s/%s", lang, tc.name)
					}
					if tc.reason != "" && strings.Contains(body, fmt.Sprintf(translateAdmin(lang, "Connection test passed for Target '%s'."), "test-target")) {
						t.Error("false success banner")
					}
					if tc.reason != "" {
						reason := translateAdmin(lang, tc.reason)
						if !strings.Contains(body, reason) {
							t.Errorf("missing reason %q", tc.reason)
						}
						rec = f.local(http.MethodPost, "/maintenance/doctor", url.Values{"csrf_token": {extractCSRFToken(body)}, "scope": {"targets"}})
						if rec.Code != http.StatusOK || rec.Header().Get("Content-Language") != lang || !strings.Contains(rec.Body.String(), reason) || !strings.Contains(rec.Body.String(), "Target test-target") {
							t.Errorf("Doctor did not render localized failed observation, status=%d", rec.Code)
						}
						target, err := store.GetTarget(context.Background(), "test-target", false)
						if err != nil {
							t.Fatal(err)
						}
						response := srv.cfg.Core.TargetStatus(context.Background(), "", "test-target")
						view := targetPrivilegeStatusView(target, nil, nil, response)
						if view["ok"] != false {
							t.Fatal("false privilege readiness")
						}
						rec = httptest.NewRecorder()
						srv.renderStatus(rec, adminFormRequest(http.MethodGet, "/targets/test-target/edit", nil), "target_form.html", pongo2.Context{"target": target, "is_edit": true, "privilege_status": view}, http.StatusOK)
						if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), reason) {
							t.Errorf("privilege view missing localized diagnostic, status=%d", rec.Code)
						}
					}
				})
			}
		})
	}
}
