package admin

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"mcp-gateway-adapter/internal/discovery"
)

func syntheticSSHKey(value byte) string {
	wire := append([]byte{0, 0, 0, 11}, []byte("ssh-ed25519")...)
	wire = append(wire, 0, 0, 0, 32)
	wire = append(wire, bytes.Repeat([]byte{value}, 32)...)
	return base64.StdEncoding.EncodeToString(wire)
}

var pinRevisionField = regexp.MustCompile(`name="pin_revision" value="([^"]+)"`)

func TestSSHTrustRejectsStaleDisplayedConfigurationAndPins(t *testing.T) {
	for _, tc := range []struct{ mode, lang string }{{"target changed", "en"}, {"pin changed", "en"}, {"target changed", "es"}, {"pin changed", "es"}, {"pin changed", "pt"}} {
		mode := tc.mode
		t.Run(mode+"/"+tc.lang, func(t *testing.T) {
			srv, store := setupTestAdminServer(t)
			t.Cleanup(func() { store.Close() })
			if err := store.SetSetting(context.Background(), "admin_language", tc.lang); err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			path := filepath.Join(dir, "known_hosts")
			probe := filepath.Join(dir, "probe")
			pinA := "test-target ssh-ed25519 " + syntheticSSHKey(1) + "\n"
			pinB := "test-target ssh-ed25519 " + syntheticSSHKey(2) + "\n"
			pinC := "fixture.test ssh-ed25519 " + syntheticSSHKey(3)
			expected := discovery.ParseKnownHostsLine(pinC).Fingerprint
			if err := os.WriteFile(path, []byte(pinA), 0600); err != nil {
				t.Fatal(err)
			}
			shim := "#!/bin/sh\nprintf x >> '" + probe + "'\nprintf '%s\\n' '" + pinC + "'\n"
			if err := os.WriteFile(filepath.Join(dir, "ssh-keyscan"), []byte(shim), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			srv.cfg.Discovery = discovery.NewTargetDiscovery(path)
			f := &adminHTTPFixture{srv: srv}
			f.login(t, "testpass")
			page := f.local(http.MethodGet, "/targets/test-target/edit", nil)
			oldRev := formTargetRevision(page.Body.String())
			inspect := f.local(http.MethodPost, "/targets/test-target/ssh/inspect", url.Values{"csrf_token": {extractCSRFToken(page.Body.String())}, "target_revision": {oldRev}})
			if inspect.Code != 200 || !strings.Contains(inspect.Body.String(), expected) {
				t.Fatalf("inspection unavailable %d", inspect.Code)
			}
			m := pinRevisionField.FindStringSubmatch(inspect.Body.String())
			if len(m) != 2 || !validConfigRevision(m[1]) {
				t.Fatal("missing reviewed pin revision")
			}
			pinRev := m[1]
			want := pinA
			if mode == "target changed" {
				if _, err := store.DB().Exec("UPDATE targets SET host='192.0.2.95' WHERE id='test-target'"); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.WriteFile(path, []byte(pinB), 0600); err != nil {
					t.Fatal(err)
				}
				want = pinB
			}
			before, _ := os.ReadFile(probe)
			rec := f.local(http.MethodPost, "/targets/test-target/ssh/trust", url.Values{"csrf_token": {extractCSRFToken(inspect.Body.String())}, "target_revision": {oldRev}, "pin_revision": {pinRev}, "fingerprint": {expected}, "replace": {"1"}})
			after, _ := os.ReadFile(probe)
			got, err := os.ReadFile(path)
			if err != nil || string(got) != want || len(after) != len(before) {
				t.Fatalf("stale confirmation changed pin or contacted endpoint: status=%d before=%d after=%d pin=%q err=%v", rec.Code, len(before), len(after), got, err)
			}

			if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/targets/test-target/edit" {
				t.Fatalf("wrong stale form result %d", rec.Code)
			}
			code := "TARGET_CONFIG_CONFLICT"
			message := "Target configuration changed in another request. Review current values before retrying."
			if mode == "pin changed" {
				code = "SSH_PIN_CONFLICT"
				message = discovery.ErrPinRevisionChanged.Error()
			}
			var n, success int
			if err := store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='trust_target_ssh_identity' AND success=0 AND error_code=?", code).Scan(&n); err != nil || n != 1 {
				t.Fatalf("conflict audit %d %v", n, err)
			}
			if err := store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='trust_target_ssh_identity' AND success=1").Scan(&success); err != nil || success != 0 {
				t.Fatalf("false success audit %d %v", success, err)
			}
			page = f.local(http.MethodGet, "/targets/test-target/edit", nil)
			if !strings.Contains(page.Body.String(), translateAdmin(tc.lang, message)) || strings.Contains(page.Body.String(), "presented-fingerprint") {
				t.Fatal("stale observation or missing warning")
			}
		})
	}
}

func TestSSHTrustWithholdsChangedContextDuringConfirmationScan(t *testing.T) {
	for _, mode := range []string{"target changed", "pin changed"} {
		t.Run(mode, func(t *testing.T) {
			srv, store := setupTestAdminServer(t)
			t.Cleanup(func() { store.Close() })
			dir := t.TempDir()
			path := filepath.Join(dir, "known_hosts")
			probe := filepath.Join(dir, "probe")
			started := filepath.Join(dir, "started")
			release := filepath.Join(dir, "release")
			pinA := "test-target ssh-ed25519 " + syntheticSSHKey(1) + "\n"
			pinB := "test-target ssh-ed25519 " + syntheticSSHKey(2) + "\n"
			pinC := "fixture.test ssh-ed25519 " + syntheticSSHKey(3)
			expected := discovery.ParseKnownHostsLine(pinC).Fingerprint
			if err := os.WriteFile(path, []byte(pinA), 0600); err != nil {
				t.Fatal(err)
			}
			shim := "#!/bin/sh\nif [ -f '" + probe + "' ]; then printf x > '" + started + "'; while [ ! -f '" + release + "' ]; do sleep 0.02; done; fi\nprintf x >> '" + probe + "'\nprintf '%s\\n' '" + pinC + "'\n"
			if err := os.WriteFile(filepath.Join(dir, "ssh-keyscan"), []byte(shim), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			srv.cfg.Discovery = discovery.NewTargetDiscovery(path)
			f := &adminHTTPFixture{srv: srv}
			f.login(t, "testpass")
			page := f.local(http.MethodGet, "/targets/test-target/edit", nil)
			oldRev := formTargetRevision(page.Body.String())
			inspect := f.local(http.MethodPost, "/targets/test-target/ssh/inspect", url.Values{"csrf_token": {extractCSRFToken(page.Body.String())}, "target_revision": {oldRev}})
			if inspect.Code != 200 || !strings.Contains(inspect.Body.String(), expected) {
				t.Fatalf("inspection failed %d", inspect.Code)
			}
			m := pinRevisionField.FindStringSubmatch(inspect.Body.String())
			if len(m) != 2 {
				t.Fatal("missing pin revision")
			}
			form := url.Values{"csrf_token": {extractCSRFToken(inspect.Body.String())}, "target_revision": {oldRev}, "pin_revision": {m[1]}, "fingerprint": {expected}, "replace": {"1"}}
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- f.local(http.MethodPost, "/targets/test-target/ssh/trust", form) }()
			defer os.WriteFile(release, []byte("x"), 0600)
			found := false
			for i := 0; i < 100; i++ {
				if _, err := os.Stat(started); err == nil {
					found = true
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if !found {
				t.Fatal("confirmation scan did not start")
			}
			want := pinA
			if mode == "target changed" {
				if _, err := store.DB().Exec("UPDATE targets SET host='192.0.2.96' WHERE id='test-target'"); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.WriteFile(path, []byte(pinB), 0600); err != nil {
					t.Fatal(err)
				}
				want = pinB
			}
			if err := os.WriteFile(release, []byte("x"), 0600); err != nil {
				t.Fatal(err)
			}
			select {
			case rec := <-done:
				if rec.Code != 302 {
					t.Fatalf("confirmation status %d", rec.Code)
				}
			case <-time.After(4 * time.Second):
				t.Fatal("confirmation did not finish")
			}
			got, err := os.ReadFile(path)
			if err != nil || string(got) != want {
				t.Fatalf("in-flight confirmation changed pin: %q %v", got, err)
			}
			var success int
			if err := store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='trust_target_ssh_identity' AND success=1").Scan(&success); err != nil || success != 0 {
				t.Fatalf("false success %d %v", success, err)
			}
			code := "TARGET_CONFIG_CONFLICT"
			if mode == "pin changed" {
				code = "SSH_PIN_CONFLICT"
			}
			var failures int
			if err := store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='trust_target_ssh_identity' AND success=0 AND error_code=?", code).Scan(&failures); err != nil || failures != 1 {
				t.Fatalf("missing in-flight conflict audit %d %v", failures, err)
			}
		})
	}
}

func TestSSHTrustRequiresSingleReviewedRevisions(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	t.Cleanup(func() { store.Close() })
	dir := t.TempDir()
	probe := filepath.Join(dir, "probe")
	if err := os.WriteFile(filepath.Join(dir, "ssh-keyscan"), []byte("#!/bin/sh\nprintf x >> '"+probe+"'\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	srv.cfg.Discovery = discovery.NewTargetDiscovery(filepath.Join(dir, "known_hosts"))
	f := &adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	page := f.local(http.MethodGet, "/targets/test-target/edit", nil)
	csrf := extractCSRFToken(page.Body.String())
	rev := formTargetRevision(page.Body.String())
	pins, err := srv.cfg.Discovery.InspectPinnedIdentity(targetDiscoveryConfig(targetFixture(t, store)))
	if err != nil {
		t.Fatal(err)
	}
	for _, form := range []url.Values{
		{"csrf_token": {csrf}, "pin_revision": {pins.PinRevision}, "fingerprint": {"SHA256:fixture"}},
		{"csrf_token": {csrf}, "target_revision": {rev}, "fingerprint": {"SHA256:fixture"}},
		{"csrf_token": {csrf}, "target_revision": {rev, rev}, "pin_revision": {pins.PinRevision}, "fingerprint": {"SHA256:fixture"}},
		{"csrf_token": {csrf}, "target_revision": {rev}, "pin_revision": {pins.PinRevision, pins.PinRevision}, "fingerprint": {"SHA256:fixture"}},
		{"csrf_token": {csrf}, "target_revision": {rev}, "pin_revision": {pins.PinRevision}, "fingerprint": {"SHA256:fixture"}},
	} {
		rec := f.local(http.MethodPost, "/targets/test-target/ssh/trust", form)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("ambiguous review accepted %d", rec.Code)
		}
	}
	if _, err := os.Stat(probe); !os.IsNotExist(err) {
		t.Fatal("unreviewed trust contacted endpoint")
	}
}
