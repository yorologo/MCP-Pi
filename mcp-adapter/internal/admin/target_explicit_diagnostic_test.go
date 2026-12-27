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

	"mcp-gateway-adapter/internal/core"
	"mcp-gateway-adapter/internal/discovery"
	"mcp-gateway-adapter/internal/registry"
	"mcp-gateway-adapter/internal/remote"
)

type countedTargetDiagnostic struct {
	remote.Transport
	hostname, facts int
}

func (f *countedTargetDiagnostic) RunCommand(_ context.Context, _ registry.Target, command string, _ remote.CommandOptions) (remote.CommandResult, error) {
	if command == "hostname" {
		f.hostname++
		return remote.CommandResult{ExitCode: 0, Stdout: "fixture-host\n"}, nil
	}
	return remote.CommandResult{ExitCode: 1}, nil
}
func (f *countedTargetDiagnostic) ProbeFacts(_ context.Context, _ registry.Target, _, _ bool, _ time.Duration) (map[string]any, error) {
	f.facts++
	return testPrivilegeStatusResponse("fixture-boot").Result.(map[string]any)["facts"].(map[string]any), nil
}

func TestOpeningTargetConfigurationNeverContactsDevice(t *testing.T) {
	for _, tc := range []struct {
		name    string
		enabled bool
		invalid bool
	}{
		{"enabled GET", true, false}, {"disabled GET", false, false}, {"invalid edit POST", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, store := setupTestAdminServer(t)
			t.Cleanup(func() { store.Close() })
			target := targetFixture(t, store)
			target.Enabled = tc.enabled
			if err := store.UpdateTarget(context.Background(), target); err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			probe := filepath.Join(dir, "probes")
			shim := "#!/bin/sh\nprintf x >> '" + probe + "'\nexit 1\n"
			if err := os.WriteFile(filepath.Join(dir, "ssh-keyscan"), []byte(shim), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			srv.cfg.Discovery = discovery.NewTargetDiscovery(filepath.Join(dir, "known_hosts"))
			fake := &countedTargetDiagnostic{}
			srv.cfg.Core = core.NewWithRemote(store, core.Config{}, fake)
			f := &adminHTTPFixture{srv: srv}
			f.login(t, "testpass")
			page := "/targets/test-target/edit"
			if tc.invalid {
				rec := f.local(http.MethodGet, "/targets", nil)
				current := targetFixture(t, store)
				rec = f.local(http.MethodPost, page, url.Values{"csrf_token": {extractCSRFToken(rec.Body.String())}, "target_revision": {current.ConfigRevision()}, "platform": {"linux"}, "host": {""}, "user": {"fixture"}, "port": {"22"}, "enabled": {"on"}})
				if rec.Code != 422 {
					t.Fatalf("invalid edit status %d", rec.Code)
				}
			} else {
				rec := f.local(http.MethodGet, page, nil)
				if rec.Code != 200 {
					t.Fatalf("edit status %d", rec.Code)
				}
			}
			scans, _ := os.ReadFile(probe)
			if len(scans) > 0 || fake.hostname != 0 || fake.facts != 0 {
				t.Fatalf("unsolicited probes: keyscan=%d hostname=%d facts=%d", len(scans), fake.hostname, fake.facts)
			}
		})
	}
}

func TestTargetDiagnosticsAreExplicitAndRenderedOnce(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	t.Cleanup(func() { store.Close() })
	ctx := context.Background()
	dir := t.TempDir()
	const key = "AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	pin := "test-target ssh-ed25519 " + key + "\n"
	path := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(path, []byte(pin), 0600); err != nil {
		t.Fatal(err)
	}
	probe := filepath.Join(dir, "probes")
	shim := "#!/bin/sh\nprintf x >> '" + probe + "'\nprintf '%s\\n' 'fixture.test ssh-ed25519 " + key + "'\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh-keyscan"), []byte(shim), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	srv.cfg.Discovery = discovery.NewTargetDiscovery(path)
	fake := &countedTargetDiagnostic{}
	srv.cfg.Core = core.NewWithRemote(store, core.Config{}, fake)
	if err := store.SetPrivilegeApproval(ctx, "test-target", "ask_once_per_boot", "test-client", "test-proj", "fixture-boot"); err != nil {
		t.Fatal(err)
	}
	f := &adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	page := "/targets/test-target/edit"
	get := f.local(http.MethodGet, page, nil)
	body := get.Body.String()
	rev := formTargetRevision(body)
	fp := discovery.ParseKnownHostsLine(pin).Fingerprint
	if get.Code != 200 || !strings.Contains(body, "Remote identity not checked") || !strings.Contains(body, "Connection and privilege state not checked.") || !strings.Contains(body, fp) || !strings.Contains(body, "Revoke Cached Approval") || strings.Contains(body, "presented-fingerprint") || fake.hostname != 0 || fake.facts != 0 {
		t.Fatalf("wrong initial local evidence %d", get.Code)
	}
	scans, _ := os.ReadFile(probe)
	if len(scans) != 0 {
		t.Fatal("GET started a remote scan")
	}
	form := url.Values{"csrf_token": {extractCSRFToken(body)}, "target_revision": {rev}}
	inspect := f.local(http.MethodPost, "/targets/test-target/ssh/inspect", form)
	scans, _ = os.ReadFile(probe)
	if inspect.Code != 200 || len(scans) != 1 || fake.hostname != 0 || fake.facts != 0 || !strings.Contains(inspect.Body.String(), "presented-fingerprint") || !strings.Contains(inspect.Body.String(), "Currently presented by Target") || !strings.Contains(inspect.Body.String(), `action="/targets/test-target/edit"`) || !strings.Contains(inspect.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("explicit scan incorrectly rendered: %d scans=%d hostname=%d facts=%d", inspect.Code, len(scans), fake.hostname, fake.facts)
	}
	get = f.local(http.MethodGet, page, nil)
	scans, _ = os.ReadFile(probe)
	if len(scans) != 1 || strings.Contains(get.Body.String(), "presented-fingerprint") {
		t.Fatal("GET repeated or reused live scan")
	}
	form.Set("csrf_token", extractCSRFToken(get.Body.String()))
	form.Set("return_to", "edit")
	check := f.local(http.MethodPost, "/targets/test-target/test", form)
	scans, _ = os.ReadFile(probe)
	if check.Code != 200 || len(scans) != 1 || fake.hostname != 1 || fake.facts != 1 || !strings.Contains(check.Body.String(), "Observed level") || strings.Contains(check.Body.String(), "Connection and privilege state not checked.") || !strings.Contains(check.Body.String(), `action="/targets/test-target/edit"`) || !strings.Contains(check.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("explicit connection incorrectly rendered: %d scan=%d hostname=%d facts=%d", check.Code, len(scans), fake.hostname, fake.facts)
	}
	get = f.local(http.MethodGet, page, nil)
	if fake.hostname != 1 || fake.facts != 1 || !strings.Contains(get.Body.String(), "Connection and privilege state not checked.") {
		t.Fatal("GET repeated or reused live connection result")
	}
	if _, err := store.DB().Exec("UPDATE targets SET host='192.0.2.94' WHERE id='test-target'"); err != nil {
		t.Fatal(err)
	}
	for _, route := range []string{"/targets/test-target/ssh/inspect", "/targets/test-target/test"} {
		form.Set("csrf_token", extractCSRFToken(get.Body.String()))
		rec := f.local(http.MethodPost, route, form)
		scans, _ = os.ReadFile(probe)
		if rec.Code != 302 || len(scans) != 1 || fake.hostname != 1 || fake.facts != 1 {
			t.Fatalf("stale revision started diagnostic: %s %d", route, rec.Code)
		}
	}
	form.Del("return_to")
	rec := f.local(http.MethodPost, "/targets/test-target/test", form)
	if rec.Code != 302 || rec.Header().Get("Location") != "/targets" || fake.hostname != 1 || fake.facts != 1 {
		t.Fatal("stale list diagnostic started")
	}
	form.Del("target_revision")
	rec = f.local(http.MethodPost, "/targets/test-target/test", form)
	if rec.Code != http.StatusBadRequest || fake.hostname != 1 || fake.facts != 1 {
		t.Fatal("revision-less diagnostic started")
	}
}

func TestCachedApprovalAndPinCanBeRevokedWithUnreadableTasksWithoutContact(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	ctx := context.Background()
	t.Cleanup(func() { store.Close() })
	const key = "AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	dir := t.TempDir()
	path := filepath.Join(dir, "known_hosts")
	probe := filepath.Join(dir, "probes")
	if err := os.WriteFile(path, []byte("test-target ssh-ed25519 "+key+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ssh-keyscan"), []byte("#!/bin/sh\nprintf x >> '"+probe+"'\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	srv.cfg.Discovery = discovery.NewTargetDiscovery(path)
	fake := &countedTargetDiagnostic{}
	srv.cfg.Core = core.NewWithRemote(store, core.Config{}, fake)
	if err := store.SetPrivilegeApproval(ctx, "test-target", "ask_once_per_boot", "test-client", "test-proj", "fixture-boot"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().Exec("INSERT INTO project_tasks(target_id,project_id,task_name,argv_json,timeout,enabled) VALUES ('test-target','test-proj','broken','not-json',30,1)"); err != nil {
		t.Fatal(err)
	}
	f := &adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	page := f.local(http.MethodGet, "/targets/test-target/edit", nil)
	if page.Code != 200 || !strings.Contains(page.Body.String(), "Revoke Cached Approval") || !strings.Contains(page.Body.String(), "Remove Trust") {
		t.Fatalf("local revocation controls unavailable %d", page.Code)
	}
	form := url.Values{"csrf_token": {extractCSRFToken(page.Body.String())}}
	for _, route := range []string{"/targets/test-target/privileges/revoke", "/targets/test-target/ssh/untrust"} {
		if rec := f.local(http.MethodPost, route, form); rec.Code != 302 {
			t.Fatalf("local revocation %s: %d %s", route, rec.Code, rec.Body.String())
		}
	}
	approval, err := store.GetPrivilegeApproval(ctx, "test-target")
	pins, fileErr := os.ReadFile(path)
	scans, _ := os.ReadFile(probe)
	if err != nil || approval != nil || fileErr != nil || strings.Contains(string(pins), "test-target") || len(scans) > 0 || fake.hostname != 0 || fake.facts != 0 {
		t.Fatalf("revocation failed or contacted device; approval=%+v err=%v pinerr=%v", approval, err, fileErr)
	}
}

func TestExplicitSSHInspectionWithholdsChangedConfiguration(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	t.Cleanup(func() { store.Close() })
	dir := t.TempDir()
	started := filepath.Join(dir, "started")
	release := filepath.Join(dir, "release")
	const key = "AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	shim := "#!/bin/sh\nprintf x > '" + started + "'\nwhile [ ! -f '" + release + "' ]; do sleep 0.02; done\nprintf '%s\\n' 'fixture.test ssh-ed25519 " + key + "'\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh-keyscan"), []byte(shim), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	srv.cfg.Discovery = discovery.NewTargetDiscovery(filepath.Join(dir, "known_hosts"))
	fake := &countedTargetDiagnostic{}
	srv.cfg.Core = core.NewWithRemote(store, core.Config{}, fake)
	f := &adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	page := f.local(http.MethodGet, "/targets/test-target/edit", nil)
	form := url.Values{"csrf_token": {extractCSRFToken(page.Body.String())}, "target_revision": {formTargetRevision(page.Body.String())}}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- f.local(http.MethodPost, "/targets/test-target/ssh/inspect", form) }()
	defer os.WriteFile(release, []byte("x"), 0600)
	found := false
	for i := 0; i < 50; i++ {
		if _, err := os.Stat(started); err == nil {
			found = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !found {
		t.Fatal("explicit scan did not start")
	}
	if _, err := store.DB().Exec("UPDATE targets SET host='192.0.2.94' WHERE id='test-target'"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(release, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	select {
	case rec := <-done:
		if rec.Code != 302 || rec.Header().Get("Location") != "/targets/test-target/edit" || strings.Contains(rec.Body.String(), "presented-fingerprint") {
			t.Fatalf("stale inspection status %d", rec.Code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("inspection did not finish")
	}
	page = f.local(http.MethodGet, "/targets/test-target/edit", nil)
	if !strings.Contains(page.Body.String(), "Target configuration changed in another request.") || strings.Contains(page.Body.String(), "presented-fingerprint") || fake.hostname != 0 || fake.facts != 0 {
		t.Fatal("stale observation disclosed or extra probe started")
	}
}

func TestADBTestRedirectDoesNotStartSeparateSSHProbe(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	t.Cleanup(func() { store.Close() })
	target := targetFixture(t, store)
	target.Platform = "android-termux"
	if err := store.UpdateTarget(context.Background(), target); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	probe := filepath.Join(dir, "probes")
	if err := os.WriteFile(filepath.Join(dir, "ssh-keyscan"), []byte("#!/bin/sh\nprintf x >> '"+probe+"'\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	srv.cfg.Discovery = discovery.NewTargetDiscovery(filepath.Join(dir, "known_hosts"))
	fake := &countedTargetDiagnostic{}
	srv.cfg.Core = core.NewWithRemote(store, core.Config{}, fake)
	f := &adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	page := f.local(http.MethodGet, "/targets/test-target/edit", nil)
	post := f.local(http.MethodPost, "/targets/test-target/adb/test", url.Values{"csrf_token": {extractCSRFToken(page.Body.String())}, "target_revision": {formTargetRevision(page.Body.String())}})
	if post.Code != 302 || post.Header().Get("Location") != "/targets/test-target/edit" {
		t.Fatalf("ADB diagnostic redirect %d", post.Code)
	}
	page = f.local(http.MethodGet, "/targets/test-target/edit", nil)
	scans, _ := os.ReadFile(probe)
	if page.Code != 200 || len(scans) > 0 || fake.hostname != 0 || fake.facts != 0 || !strings.Contains(page.Body.String(), "Connection and privilege state not checked.") {
		t.Fatalf("ADB path started SSH probes: %d %d %d", len(scans), fake.hostname, fake.facts)
	}
}
