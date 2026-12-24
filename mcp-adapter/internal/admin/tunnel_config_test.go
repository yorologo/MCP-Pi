package admin

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestTunnelEnvRejectsAmbiguousSyntaxAndPreservesOtherAssignments(t *testing.T) {
	original := []byte("# fixture\nCONTROL_PLANE_TUNNEL_ID=fixture-old-id\nCONTROL_PLANE_API_KEY=fixture-old-key\nMCP_EXTRA_HEADERS=\"X-Header: file:/fixture\"\nLOG_LEVEL=debug\n")
	doc, err := parseTunnelEnv(original)
	if err != nil {
		t.Fatal(err)
	}
	updated, err := doc.updated("", "fixture-new-key")
	if err != nil {
		t.Fatal(err)
	}
	expected := bytes.Replace(original, []byte("fixture-old-key"), []byte("fixture-new-key"), 1)
	if !bytes.Equal(updated, expected) {
		t.Fatal("unrelated tunnel settings changed")
	}
	for _, raw := range []string{
		"CONTROL_PLANE_API_KEY=a\nCONTROL_PLANE_API_KEY=b\n",
		"CONTROL_PLANE_API_KEY=\"multi\nline\"\n",
		"CONTROL_PLANE_API_KEY=a\\\nCONTROL_PLANE_TUNNEL_ID=b\n",
		"export CONTROL_PLANE_API_KEY=bad\n",
		"CONTROL_PLANE_API_KEY=bad\x00\n",
		"CONTROL_PLANE_API_KEY=bad\r\n",
		"# comment\\\nCONTROL_PLANE_API_KEY=bad\n",
	} {
		if _, err := parseTunnelEnv([]byte(raw)); err == nil {
			t.Fatal("ambiguous environment syntax accepted")
		}
	}
	for _, bad := range []string{"line\nINJECTED=1", " space", "\x00", "a;command", strings.Repeat("a", 4097)} {
		if _, err := doc.updated("", bad); err == nil {
			t.Fatal("invalid credential syntax accepted")
		}
	}
	if _, err := newTunnelEnv().updated("fixture-id", ""); err == nil {
		t.Fatal("incomplete first configuration accepted")
	}
}

func TestTunnelPrivateFilesRejectSymlinksPermissiveModesAndStaleWrites(t *testing.T) {
	dirPath := privateAdminTempDir(t)
	dir, err := openPrivateTunnelDir(dirPath)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	previous, err := readTunnelEnv(dir)
	if err != nil {
		t.Fatal(err)
	}
	data, err := previous.updated("fixture-id", "fixture-key")
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := replaceTunnelEnv(context.Background(), dir, previous, data); !changed || err != nil {
		t.Fatalf("first write failed: %v", err)
	}
	path := filepath.Join(dirPath, tunnelEnvFilename)
	info, err := os.Lstat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("private file mode incorrect")
	}
	if changed, err := replaceTunnelEnv(context.Background(), dir, previous, data); changed || err == nil {
		t.Fatal("stale create overwrote existing file")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readTunnelEnv(dir); err == nil {
		t.Fatal("insecure file accepted")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, path); err != nil {
		t.Fatal(err)
	}
	if _, err := readTunnelEnv(dir); err == nil {
		t.Fatal("symlink accepted")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(outside, path); err == nil {
		if _, err := readTunnelEnv(dir); err == nil {
			t.Fatal("hard link accepted")
		}
	}
	if err := os.Chmod(dirPath, 0755); err != nil {
		t.Fatal(err)
	}
	if opened, err := openPrivateTunnelDir(dirPath); err == nil {
		opened.Close()
		t.Fatal("nonprivate directory accepted")
	}
}

func TestConfidentialTunnelAccessRejectsForwardingClaims(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/connections/chatgpt", nil)
	req.RemoteAddr = "192.0.2.10:1234"
	req.Header.Set("X-Forwarded-Proto", "https")
	if confidentialAdminRequest(req) {
		t.Fatal("spoofed TLS accepted")
	}
	req.RemoteAddr = "127.0.0.1:1234"
	if confidentialAdminRequest(req) {
		t.Fatal("forwarded local proxy accepted")
	}
	req.Header.Del("X-Forwarded-Proto")
	if !confidentialAdminRequest(req) {
		t.Fatal("trusted loopback rejected")
	}
	req.Host = "lan.example"
	if confidentialAdminRequest(req) {
		t.Fatal("nonlocal Host accepted")
	}
	direct := httptest.NewRequest(http.MethodGet, "https://lan.example/connections/chatgpt", nil)
	if !confidentialAdminRequest(direct) {
		t.Fatal("direct TLS rejected")
	}
}

func TestChatGPTWebConfigurationIsWriteOnlyAuthenticatedAndAudited(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	path := filepath.Join(srv.cfg.ConfigDir, tunnelEnvFilename)
	original := []byte("CONTROL_PLANE_TUNNEL_ID=fixture-old-id\nCONTROL_PLANE_API_KEY=fixture-old-key\nLOG_LEVEL=debug\n")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	f := &adminHTTPFixture{srv: srv}
	if rec := f.local(http.MethodGet, "/connections/chatgpt", nil); rec.Code != http.StatusFound {
		t.Fatal("anonymous connector config accessible")
	}
	f.login(t, "testpass")
	rec := f.local(http.MethodGet, "/connections/chatgpt", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Save tunnel credentials") {
		t.Fatalf("config form unavailable %d", rec.Code)
	}
	revRE := regexp.MustCompile(`name="revision" value="([^"]+)"`)
	readRevision := func(body string) string {
		m := revRE.FindStringSubmatch(body)
		if len(m) != 2 {
			t.Fatal("revision missing")
		}
		return m[1]
	}
	csrf := extractCSRFToken(rec.Body.String())
	revision := readRevision(rec.Body.String())
	form := url.Values{"tunnel_id": {""}, "tunnel_key": {"fixture-new-key"}, "current_password": {"testpass"}, "revision": {revision}, "csrf_token": {csrf}}
	assertNoLeak := func(rec *httptest.ResponseRecorder) {
		for _, secret := range []string{"fixture-old-id", "fixture-old-key", "fixture-new-key", "testpass"} {
			if strings.Contains(rec.Body.String(), secret) || strings.Contains(rec.Header().Get("Location"), secret) {
				t.Fatal("credential exposed in response")
			}
		}
	}
	assertNoLeak(rec)
	checkFile := func(want []byte) {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(data, want) {
			t.Fatal("unexpected change to tunnel file")
		}
	}
	rec = f.request(http.MethodPost, "/connections/chatgpt", form, "192.0.2.2:1234", map[string]string{"X-Forwarded-Proto": "https"})
	if rec.Code != http.StatusForbidden {
		t.Fatal("LAN HTTP credential change accepted")
	}
	assertNoLeak(rec)
	checkFile(original)
	form.Del("csrf_token")
	if rec := f.local(http.MethodPost, "/connections/chatgpt", form); rec.Code != http.StatusForbidden {
		t.Fatal("missing CSRF accepted")
	}
	form.Set("csrf_token", csrf)
	form.Set("current_password", "wrong")
	if rec := f.local(http.MethodPost, "/connections/chatgpt", form); rec.Code != http.StatusForbidden {
		t.Fatal("wrong password accepted")
	}
	form.Set("current_password", "testpass")
	checkFile(original)
	if _, err := store.DB().Exec("CREATE TRIGGER reject_tunnel_attempt BEFORE INSERT ON activity WHEN NEW.action='tunnel_config_attempt' BEGIN SELECT RAISE(ABORT,'audit unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if rec := f.local(http.MethodPost, "/connections/chatgpt", form); rec.Code != http.StatusServiceUnavailable {
		t.Fatal("write without audit attempt accepted")
	}
	checkFile(original)
	if _, err := store.DB().Exec("DROP TRIGGER reject_tunnel_attempt"); err != nil {
		t.Fatal(err)
	}
	rec = f.local(http.MethodPost, "/connections/chatgpt", form)
	if rec.Code != http.StatusFound {
		t.Fatalf("configuration save failed: %d %s", rec.Code, rec.Body.String())
	}
	assertNoLeak(rec)
	changed := bytes.Replace(original, []byte("fixture-old-key"), []byte("fixture-new-key"), 1)
	checkFile(changed)
	if rec := f.local(http.MethodPost, "/connections/chatgpt", form); rec.Code != http.StatusConflict {
		t.Fatal("stale revision accepted")
	}
	rec = f.local(http.MethodGet, "/connections/chatgpt", nil)
	assertNoLeak(rec)
	form.Set("revision", readRevision(rec.Body.String()))
	form.Set("csrf_token", extractCSRFToken(rec.Body.String()))
	form.Set("tunnel_key", "fixture-other-key")
	if _, err := store.DB().Exec("CREATE TRIGGER reject_tunnel_final BEFORE INSERT ON activity WHEN NEW.action='tunnel_config_save' BEGIN SELECT RAISE(ABORT,'audit unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	rec = f.local(http.MethodPost, "/connections/chatgpt", form)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "Previous file state restored") {
		t.Fatal("final audit failure falsely reported success")
	}
	checkFile(changed)
	if strings.Contains(rec.Body.String(), "fixture-other-key") {
		t.Fatal("replacement key exposed")
	}
	var leaked int
	if err := store.DB().QueryRow("SELECT COUNT(*) FROM activity WHERE detail LIKE '%fixture-old-%' OR detail LIKE '%fixture-new-key%' OR detail LIKE '%fixture-other-key%' OR detail LIKE '%testpass%'").Scan(&leaked); err != nil || leaked != 0 {
		t.Fatal("credential leaked into audit")
	}
	sess, err := srv.sessionMgr.Decode(f.cookie.Value)
	if err != nil || sess.Pending != nil {
		t.Fatal("credential persisted in session")
	}
}

func TestTunnelRestoreInitialFileAndRejectUnrelatedReplacement(t *testing.T) {
	dir, err := openPrivateTunnelDir(privateAdminTempDir(t))
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	previous, err := readTunnelEnv(dir)
	if err != nil {
		t.Fatal(err)
	}
	data, err := previous.updated("fixture-id", "fixture-key")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := replaceTunnelEnv(context.Background(), dir, previous, data); !ok || err != nil {
		t.Fatal("fixture publication failed")
	}
	if restoreTunnelEnv(context.Background(), dir, previous, []byte("different")) {
		t.Fatal("unrelated replacement removed")
	}
	if !restoreTunnelEnv(context.Background(), dir, previous, data) {
		t.Fatal("initial state not restored")
	}
	observed, err := readTunnelEnv(dir)
	if err != nil || observed.info != nil {
		t.Fatal("initial file remains")
	}
}
