package admin

import (
	"context"
	"html"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"mcp-gateway-adapter/internal/core"
	"mcp-gateway-adapter/internal/registry"
	"mcp-gateway-adapter/internal/remote"
)

type changedConnectionTransport struct {
	remote.Transport
	afterHostname func()
	factsCalls    int
}

func (f *changedConnectionTransport) RunCommand(_ context.Context, _ registry.Target, command string, _ remote.CommandOptions) (remote.CommandResult, error) {
	if command == "hostname" {
		f.afterHostname()
		return remote.CommandResult{ExitCode: 0, Stdout: "retired-fixture\n"}, nil
	}
	return remote.CommandResult{ExitCode: 1, Stderr: "unexpected"}, nil
}
func (f *changedConnectionTransport) ProbeFacts(_ context.Context, _ registry.Target, _ bool, _ bool, _ time.Duration) (map[string]any, error) {
	f.factsCalls++
	return map[string]any{"probe_status": "ok"}, nil
}

func TestTargetConnectionRejectsRetiredConfigurationInOperatorUI(t *testing.T) {
	for _, lang := range []string{"en", "es", "pt"} {
		t.Run(lang, func(t *testing.T) {
			srv, store := setupTestAdminServer(t)
			ctx := context.Background()
			if err := store.SetSetting(ctx, "admin_language", lang); err != nil {
				t.Fatal(err)
			}
			fake := &changedConnectionTransport{afterHostname: func() {
				if _, err := store.DB().Exec("UPDATE targets SET host='192.0.2.91' WHERE id='test-target'"); err != nil {
					t.Fatal(err)
				}
			}}
			srv.cfg.Core = core.NewWithRemote(store, core.Config{DBPath: store.Path(), BackupDir: t.TempDir()}, fake)
			f := &adminHTTPFixture{srv: srv}
			f.login(t, "testpass")
			get := f.local(http.MethodGet, "/targets", nil)
			post := f.local(http.MethodPost, "/targets/test-target/test", url.Values{"csrf_token": {extractCSRFToken(get.Body.String())}, "target_revision": {formTargetRevision(get.Body.String())}})
			if post.Code != http.StatusFound || fake.factsCalls != 0 {
				t.Fatalf("status=%d stale facts=%d", post.Code, fake.factsCalls)
			}
			get = f.local(http.MethodGet, "/targets", nil)
			body := html.UnescapeString(get.Body.String())
			want := translateAdmin(lang, "Target configuration changed during status check. Review current values before retrying.")
			if get.Code != http.StatusOK || !strings.Contains(body, want) || strings.Contains(body, "retired-fixture") || strings.Contains(body, "Connection test passed for Target") {
				t.Fatalf("stale result or missing explanation: %d", get.Code)
			}
		})
	}
}
