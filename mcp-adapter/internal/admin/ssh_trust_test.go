package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mcp-gateway-adapter/internal/discovery"
)

func TestSSHTrustSeparatesLocalPinAndAuditFromReachability(t *testing.T) {
	const key = "AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	const oldKey = "AAAAC3NzaC1lZDI1NTE5AAAAIBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ"
	pin := "test-target ssh-ed25519 " + key + "\n"
	other := "other ssh-ed25519 " + oldKey + "\n"
	oldPin := "test-target ssh-ed25519 " + oldKey + "\n"
	fp := discovery.ParseKnownHostsLine(pin).Fingerprint
	oldFP := discovery.ParseKnownHostsLine(oldPin).Fingerprint

	for _, tc := range []struct {
		name, initial, fingerprint, replace, rejectAudit, wantFile string
		status                                                     int
		probes, attempts, outcomes                                 int
		success                                                    bool
	}{
		{"pin-disconnects-after-scan", other, fp, "", "", other + pin, 302, 1, 1, 1, true},
		{"already-pinned", pin + other, fp, "", "", pin + other, 302, 1, 1, 1, true},
		{"explicit-replacement", oldPin + other, fp, "1", "", other + pin, 302, 1, 1, 1, true},
		{"replacement-not-authorized", oldPin + other, fp, "", "", oldPin + other, 302, 1, 1, 1, false},
		{"fingerprint-mismatch", other, oldFP, "", "", other, 302, 1, 1, 1, false},
		{"unreachable-before-confirmation", other, fp, "", "", other, 302, 1, 1, 1, false},
		{"partial-scan-rejected", other, fp, "", "", other, 302, 1, 1, 1, false},
		{"scan-output-limit", other, fp, "", "", other, 302, 1, 1, 1, false},
		{"intent-unavailable", other, fp, "", "trust_target_ssh_identity_attempt", other, 503, 0, 0, 0, false},
		{"outcome-unavailable-after-pin", other, fp, "", "trust_target_ssh_identity", other + pin, 503, 1, 1, 0, false},
		{"outcome-unavailable-after-rejection", other, oldFP, "", "trust_target_ssh_identity", other, 503, 1, 1, 0, false},
		{"marked-rule", "@revoked " + pin + other, fp, "1", "", "@revoked " + pin + other, 302, 0, 1, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, store := setupTestAdminServer(t)
			t.Cleanup(func() { _ = store.Close() })
			dir := t.TempDir()
			path := filepath.Join(dir, "known_hosts")
			srv.cfg.Discovery = discovery.NewTargetDiscovery(path)
			if err := os.WriteFile(path, []byte(tc.initial), 0600); err != nil {
				t.Fatal(err)
			}
			probe := filepath.Join(dir, "probed")
			shim := "#!/bin/sh\nif [ -e '" + probe + "' ]; then printf x >> '" + probe + "'; exit 1; fi\nprintf x >> '" + probe + "'\nprintf '%s\\n' 'fixture.test ssh-ed25519 " + key + "'\n"
			if tc.name == "unreachable-before-confirmation" {
				shim = "#!/bin/sh\nprintf x >> '" + probe + "'\nexit 1\n"
			}
			if tc.name == "partial-scan-rejected" {
				shim += "exit 2\n"
			}
			if tc.name == "scan-output-limit" {
				flood := filepath.Join(dir, "flood")
				if err := os.WriteFile(flood, []byte(strings.Repeat("# synthetic-line\n", 5000)), 0600); err != nil {
					t.Fatal(err)
				}
				shim += "/bin/cat '" + flood + "'\n"
			}
			if err := os.WriteFile(filepath.Join(dir, "ssh-keyscan"), []byte(shim), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir)
			if tc.rejectAudit != "" {
				if _, err := store.DB().Exec("CREATE TRIGGER reject_trust_audit BEFORE INSERT ON activity WHEN NEW.action='" + tc.rejectAudit + "' BEGIN SELECT RAISE(ABORT,'audit blocked'); END"); err != nil {
					t.Fatal(err)
				}
			}
			user, err := store.GetAdminUser(context.Background(), "admin")
			if err != nil {
				t.Fatal(err)
			}
			csrf := "fixture-csrf"
			value, err := srv.sessionMgr.Encode(SessionData{Username: "admin", CSRFToken: csrf, LastActive: time.Now(), CredentialBinding: srv.sessionMgr.CredentialBinding("admin", user.PasswordHash)})
			if err != nil {
				t.Fatal(err)
			}
			target := targetFixture(t, store)
			pins := strings.Repeat("0", 64)
			if local, err := srv.cfg.Discovery.InspectPinnedIdentity(targetDiscoveryConfig(target)); err == nil {
				pins = local.PinRevision
			}
			request := func(token string) (rec *httptest.ResponseRecorder, panicValue any) {
				req := httptest.NewRequest(http.MethodPost, "/targets/test-target/ssh/trust", strings.NewReader(url.Values{"csrf_token": {token}, "fingerprint": {tc.fingerprint}, "replace": {tc.replace}, "target_revision": {target.ConfigRevision()}, "pin_revision": {pins}}.Encode()))
				req.Host = "127.0.0.1:8080"
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.AddCookie(&http.Cookie{Name: DefaultSessionCookie, Value: value})
				rec = httptest.NewRecorder()
				defer func() { panicValue = recover() }()
				srv.Handler().ServeHTTP(rec, req)
				return
			}
			if rec, p := request("invalid"); p != nil || rec.Code != http.StatusForbidden {
				t.Fatalf("invalid CSRF: status=%d panic=%v", rec.Code, p)
			}
			if b, err := os.ReadFile(path); err != nil || string(b) != tc.initial {
				t.Fatal("invalid CSRF modified pins")
			}
			rec, p := request(csrf)
			if p != nil || rec.Code != tc.status {
				t.Errorf("status=%d want=%d panic=%v body=%s", rec.Code, tc.status, p, rec.Body.String())
			}
			if b, err := os.ReadFile(path); err != nil || string(b) != tc.wantFile {
				t.Errorf("pin state=%q error=%v want=%q", b, err, tc.wantFile)
			}
			b, err := os.ReadFile(probe)
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if len(b) != tc.probes {
				t.Errorf("probes=%d want=%d", len(b), tc.probes)
			}
			var attempts, outcomes int
			if err := store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='trust_target_ssh_identity_attempt'").Scan(&attempts); err != nil {
				t.Fatal(err)
			}
			if err := store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='trust_target_ssh_identity'").Scan(&outcomes); err != nil {
				t.Fatal(err)
			}
			if attempts != tc.attempts || outcomes != tc.outcomes {
				t.Errorf("audit=%d/%d want=%d/%d", attempts, outcomes, tc.attempts, tc.outcomes)
			}
			if tc.outcomes == 1 {
				var success bool
				if err := store.DB().QueryRow("SELECT success FROM activity WHERE action='trust_target_ssh_identity'").Scan(&success); err != nil || success != tc.success {
					t.Errorf("audit success=%v error=%v want=%v", success, err, tc.success)
				}
			}
			if tc.status == 503 {
				if tc.name == "outcome-unavailable-after-pin" && !strings.Contains(rec.Body.String(), "Pinned SSH identity verified locally") {
					t.Errorf("missing local outcome: %s", rec.Body.String())
				}
				return
			}
			cookie := extractCookie(rec.Result(), DefaultSessionCookie)
			if cookie == nil {
				t.Fatal("missing session cookie")
			}
			session, err := srv.sessionMgr.Decode(cookie.Value)
			if err != nil || len(session.Flashes) != 1 {
				t.Fatalf("bad session flashes: %+v %v", session, err)
			}
			if tc.success {
				if session.Flashes[0].Category != "success" || !strings.Contains(session.Flashes[0].Message, "verified locally") {
					t.Errorf("incorrect success: %+v", session.Flashes)
				}
			} else if session.Flashes[0].Category != "danger" {
				t.Errorf("incorrect failure: %+v", session.Flashes)
			}
			if tc.name == "partial-scan-rejected" || tc.name == "scan-output-limit" {
				reason := "SSH host-key scan failed"
				if tc.name == "scan-output-limit" {
					reason = "SSH host-key scan exceeded its output limit"
				}
				if !strings.Contains(session.Flashes[0].Message, reason) {
					t.Errorf("partial scan reason absent: %+v", session.Flashes)
				}
				// A fresh edit page must show the scan failure, not an untrusted
				// fingerprint that could be confirmed from partial output.
				if err := os.Remove(probe); err != nil {
					t.Fatal(err)
				}
				req := httptest.NewRequest(http.MethodGet, "/targets/test-target/edit", nil)
				req.Host = "127.0.0.1:8080"
				req.AddCookie(&http.Cookie{Name: DefaultSessionCookie, Value: cookie.Value})
				page := httptest.NewRecorder()
				srv.Handler().ServeHTTP(page, req)
				if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Remote identity not checked") {
					t.Errorf("edit page did not distinguish local pins from live identity: status=%d", page.Code)
				}
				if _, err := os.Stat(probe); !os.IsNotExist(err) {
					t.Fatal("opening edit triggered keyscan")
				}
				form := url.Values{"csrf_token": {extractCSRFToken(page.Body.String())}, "target_revision": {formTargetRevision(page.Body.String())}}
				req = httptest.NewRequest(http.MethodPost, "/targets/test-target/ssh/inspect", strings.NewReader(form.Encode()))
				req.Host = "127.0.0.1:8080"
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.AddCookie(&http.Cookie{Name: DefaultSessionCookie, Value: cookie.Value})
				page = httptest.NewRecorder()
				srv.Handler().ServeHTTP(page, req)
				if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "SSH identity inspection is unavailable") || !strings.Contains(page.Body.String(), reason) || strings.Contains(page.Body.String(), fp) {
					t.Errorf("explicit inspection did not expose incomplete identity scan correctly: status=%d", page.Code)
				}
			}
		})
	}
}
