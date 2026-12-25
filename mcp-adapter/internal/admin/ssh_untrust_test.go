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

func TestSSHUntrustReportsLocalOutcomeAndRequiresAudit(t *testing.T) {
	for _, scenario := range []string{"success", "intent-failure", "outcome-failure", "marked-rule"} {
		t.Run(scenario, func(t *testing.T) {
			srv, store := setupTestAdminServer(t)
			t.Cleanup(func() { _ = store.Close() })
			dir := t.TempDir()
			path := filepath.Join(dir, "known_hosts")
			srv.cfg.Discovery = discovery.NewTargetDiscovery(path)
			// Synthetic public key data, not taken from any device.
			pin := "test-target ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
			other := strings.Replace(pin, "test-target", "other", 1)
			if scenario == "marked-rule" {
				pin = "@revoked " + pin
			}
			original := pin + other
			if err := os.WriteFile(path, []byte(original), 0600); err != nil {
				t.Fatal(err)
			}
			// The operation is local; an SSH probe would be both unnecessary and misleading.
			probe := filepath.Join(dir, "probed")
			shim := "#!/bin/sh\n: > '" + probe + "'\nexit 1\n"
			if err := os.WriteFile(filepath.Join(dir, "ssh-keyscan"), []byte(shim), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir)
			if scenario == "intent-failure" || scenario == "outcome-failure" {
				action := "remove_trusted_key"
				if scenario == "intent-failure" {
					action += "_attempt"
				}
				if _, err := store.DB().Exec("CREATE TRIGGER reject_untrust_audit BEFORE INSERT ON activity WHEN NEW.action='" + action + "' BEGIN SELECT RAISE(ABORT,'audit blocked'); END"); err != nil {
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
			request := func(token string) *httptest.ResponseRecorder {
				req := httptest.NewRequest(http.MethodPost, "/targets/test-target/ssh/untrust", strings.NewReader(url.Values{"csrf_token": {token}}.Encode()))
				req.Host = "127.0.0.1:8080"
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.AddCookie(&http.Cookie{Name: DefaultSessionCookie, Value: value})
				rec := httptest.NewRecorder()
				srv.Handler().ServeHTTP(rec, req)
				return rec
			}
			if rec := request("invalid"); rec.Code != http.StatusForbidden {
				t.Fatalf("invalid CSRF got %d", rec.Code)
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != original {
				t.Fatal("CSRF rejection changed known_hosts")
			}
			rec := request(csrf)
			wantContent := other
			if scenario == "intent-failure" || scenario == "marked-rule" {
				wantContent = original
			}
			got, err := os.ReadFile(path)
			if err != nil || string(got) != wantContent {
				t.Fatalf("unexpected pin state: %q %v", got, err)
			}
			if _, err := os.Stat(probe); !os.IsNotExist(err) {
				t.Fatalf("untrust performed remote probe: %v", err)
			}
			var attempts, outcomes int
			if err := store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='remove_trusted_key_attempt'").Scan(&attempts); err != nil {
				t.Fatal(err)
			}
			if err := store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='remove_trusted_key'").Scan(&outcomes); err != nil {
				t.Fatal(err)
			}
			wantAttempts, wantOutcomes := 1, 1
			if scenario == "intent-failure" {
				wantAttempts, wantOutcomes = 0, 0
			}
			if scenario == "outcome-failure" {
				wantOutcomes = 0
			}
			if attempts != wantAttempts || outcomes != wantOutcomes {
				t.Fatalf("audit attempt/outcome=%d/%d, want %d/%d", attempts, outcomes, wantAttempts, wantOutcomes)
			}
			if scenario == "intent-failure" || scenario == "outcome-failure" {
				if rec.Code != http.StatusServiceUnavailable {
					t.Fatalf("audit failure status=%d body=%s", rec.Code, rec.Body.String())
				}
				if scenario == "outcome-failure" && !strings.Contains(rec.Body.String(), "Pinned SSH identity removed") {
					t.Fatalf("unconfirmed outcome not explicit: %s", rec.Body.String())
				}
				return
			}
			if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/targets/test-target/edit" {
				t.Fatalf("untrust status=%d location=%q", rec.Code, rec.Header().Get("Location"))
			}
			cookie := extractCookie(rec.Result(), DefaultSessionCookie)
			if cookie == nil {
				t.Fatal("missing session cookie")
			}
			session, err := srv.sessionMgr.Decode(cookie.Value)
			if err != nil || len(session.Flashes) != 1 {
				t.Fatalf("bad session flashes: %+v %v", session, err)
			}
			wantSuccess := scenario == "success"
			if wantSuccess && !strings.Contains(session.Flashes[0].Message, "Pinned SSH identity removed") || !wantSuccess && session.Flashes[0].Category != "danger" {
				t.Fatalf("incorrect feedback: %+v", session.Flashes)
			}
			var success bool
			if err := store.DB().QueryRow("SELECT success FROM activity WHERE action='remove_trusted_key' ORDER BY id DESC LIMIT 1").Scan(&success); err != nil || success != wantSuccess {
				t.Fatalf("incorrect outcome audit success=%v err=%v", success, err)
			}
		})
	}
}
