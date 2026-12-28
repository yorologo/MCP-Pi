package core

import (
	"context"
	"strings"
	"testing"
	"time"

	"mcp-gateway-adapter/internal/registry"
	"mcp-gateway-adapter/internal/remote"
)

type readonlyRevisionTransport struct {
	*fakeRemote
	afterPath, afterRead func()
	calls, pathCalls     int
	readErr              error
}

func (f *readonlyRevisionTransport) ResolveCanonicalPath(ctx context.Context, t registry.Target, p string, d time.Duration) (string, error) {
	f.pathCalls++
	v, e := f.fakeRemote.ResolveCanonicalPath(ctx, t, p, d)
	if f.afterPath != nil {
		f.afterPath()
	}
	return v, e
}
func (f *readonlyRevisionTransport) ListDirectory(ctx context.Context, t registry.Target, p string, n int, d time.Duration) ([]remote.DirectoryEntry, error) {
	f.calls++
	v, e := f.fakeRemote.ListDirectory(ctx, t, p, n, d)
	if f.afterRead != nil {
		f.afterRead()
	}
	return v, e
}
func (f *readonlyRevisionTransport) FileStat(ctx context.Context, t registry.Target, p string, d time.Duration) (remote.FileStat, error) {
	f.calls++
	v, e := f.fakeRemote.FileStat(ctx, t, p, d)
	if f.afterRead != nil {
		f.afterRead()
	}
	return v, e
}
func (f *readonlyRevisionTransport) ReadFile(ctx context.Context, t registry.Target, p string, n int64, d time.Duration) (string, error) {
	f.calls++
	v, e := f.fakeRemote.ReadFile(ctx, t, p, n, d)
	if f.afterRead != nil {
		f.afterRead()
	}
	if f.readErr != nil {
		return "", f.readErr
	}
	return v, e
}
func (f *readonlyRevisionTransport) GitStatus(ctx context.Context, t registry.Target, p string, d time.Duration) (string, error) {
	f.calls++
	v, e := f.fakeRemote.GitStatus(ctx, t, p, d)
	if f.afterRead != nil {
		f.afterRead()
	}
	return v, e
}
func (f *readonlyRevisionTransport) Search(ctx context.Context, t registry.Target, root, p, q string, re bool, n int, d time.Duration) ([]remote.SearchMatch, error) {
	f.calls++
	v, e := f.fakeRemote.Search(ctx, t, root, p, q, re, n, d)
	if f.afterRead != nil {
		f.afterRead()
	}
	return v, e
}
func TestReadOnlyScopeRevocationPreventsObservationAndDisclosure(t *testing.T) {
	for _, tool := range []string{"list_directory", "file_stat", "read_file", "git_status", "search"} {
		for _, stage := range []string{"before_read", "after_read"} {
			t.Run(tool+"/"+stage, func(t *testing.T) {
				c, f, db := seededRemoteCore(t)
				transport := &readonlyRevisionTransport{fakeRemote: f}
				c.remote = transport
				revoke := func() {
					if _, e := db.Exec("UPDATE grants SET enabled=0 WHERE client_id='client'"); e != nil {
						t.Fatal(e)
					}
				}
				wantCalls := 0
				if stage == "before_read" {
					transport.afterPath = revoke
				} else {
					transport.afterRead = revoke
					wantCalls = 1
				}
				path := "a.txt"
				if tool == "list_directory" || tool == "search" {
					path = "."
				}
				got := c.Invoke(context.Background(), Invocation{ClientID: "client", RequestID: "fixture"}, tool, map[string]any{"target": "t", "project": "p", "relative_path": path, "pattern": "needle"})
				if got["ok"] == true || got["result"] != nil || transport.calls != wantCalls {
					t.Fatalf("revoked read: calls=%d want=%d result=%+v", transport.calls, wantCalls, got)
				}
				state := got["error"].(map[string]any)["recovery"].(map[string]any)["operation_state"]
				wantState := "unknown"
				if wantCalls == 0 {
					wantState = "not_started"
				}
				if state != wantState {
					t.Fatalf("state=%v want=%s", state, wantState)
				}
			})
		}
	}
}

func TestReadOnlyScopeChangesAndCompatibility(t *testing.T) {
	for _, tc := range []struct {
		name, sql, tool, client string
		allowed                 bool
	}{
		{"target_endpoint", "UPDATE targets SET host='192.0.2.12' WHERE id='t'", "read_file", "client", false},
		{"project_root", "UPDATE projects SET root='/changed' WHERE id='p'", "read_file", "client", false},
		{"read_disabled", "UPDATE projects SET read_enabled=0 WHERE id='p'", "read_file", "client", false},
		{"client_disabled", "UPDATE ai_clients SET enabled=0 WHERE id='client'", "search", "client", false},
		{"reserved_gateway", "UPDATE settings SET value='false' WHERE key='gateway_enabled'", "read_file", "admin", false},
		{"unrelated", "INSERT INTO ai_clients(id,display_name,enabled) VALUES ('other','Other',0)", "read_file", "client", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, f, db := seededRemoteCore(t)
			transport := &readonlyRevisionTransport{fakeRemote: f}
			c.remote = transport
			transport.afterPath = func() {
				if _, e := db.Exec(tc.sql); e != nil {
					t.Fatal(e)
				}
			}
			got := c.Invoke(context.Background(), Invocation{ClientID: tc.client, RequestID: "fixture"}, tc.tool, map[string]any{"target": "t", "project": "p", "relative_path": "a.txt", "pattern": "needle"})
			if got["ok"] != tc.allowed || (!tc.allowed && (got["result"] != nil || transport.calls != 0)) {
				t.Fatalf("unexpected scope: %+v calls=%d", got, transport.calls)
			}
		})
	}
	t.Run("git_read_flag_legacy", func(t *testing.T) {
		c, _, db := seededRemoteCore(t)
		if _, e := db.Exec("UPDATE projects SET read_enabled=0 WHERE id='p'"); e != nil {
			t.Fatal(e)
		}
		got := c.Invoke(context.Background(), Invocation{ClientID: "client"}, "git_status", map[string]any{"target": "t", "project": "p"})
		if got["ok"] != true {
			t.Fatalf("legacy git semantics changed: %+v", got)
		}
	})
}

func TestReadOnlyWithholdsCancelledOrFailedObservation(t *testing.T) {
	for _, mode := range []string{"cancel", "remote_error"} {
		t.Run(mode, func(t *testing.T) {
			c, f, db := seededRemoteCore(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			transport := &readonlyRevisionTransport{fakeRemote: f}
			c.remote = transport
			if mode == "cancel" {
				transport.afterRead = cancel
			} else {
				transport.readErr = remote.NewError("SSH_FAILED", "fixture-private-diagnostic", 1)
				transport.afterRead = func() {
					if _, e := db.Exec("UPDATE grants SET enabled=0 WHERE client_id='client'"); e != nil {
						t.Fatal(e)
					}
				}
			}
			got := c.Invoke(ctx, Invocation{ClientID: "client"}, "read_file", map[string]any{"target": "t", "project": "p", "relative_path": "a.txt"})
			if got["ok"] == true || got["result"] != nil || strings.Contains(got["error"].(map[string]any)["message"].(string), "fixture-private-diagnostic") || transport.calls != 1 {
				t.Fatalf("disclosed observation: %+v", got)
			}
		})
	}
}
func TestReadOnlySearchAuditRevocationWithholdsResults(t *testing.T) {
	c, f, db := seededRemoteCore(t)
	transport := &readonlyRevisionTransport{fakeRemote: f}
	c.remote = transport
	if _, e := db.Exec("CREATE TRIGGER revoke_search AFTER INSERT ON activity WHEN NEW.action='SEARCH' BEGIN UPDATE grants SET enabled=0 WHERE client_id='client'; END"); e != nil {
		t.Fatal(e)
	}
	got := c.Invoke(context.Background(), Invocation{ClientID: "client", RequestID: "fixture"}, "search", map[string]any{"target": "t", "project": "p", "pattern": "needle"})
	if got["ok"] == true || got["result"] != nil || transport.calls != 1 {
		t.Fatalf("stale disclosure: %+v", got)
	}
	var n int
	if e := db.QueryRow("SELECT count(*) FROM activity WHERE action='SEARCH_DISCLOSURE_DENIED' AND success=0 AND json_extract(detail,'$.request_id')='fixture'").Scan(&n); e != nil || n != 1 {
		t.Fatalf("missing disclosure audit %d %v", n, e)
	}
}
func TestReadOnlySearchStopsBeforeSecondPathProbe(t *testing.T) {
	c, f, db := seededRemoteCore(t)
	transport := &readonlyRevisionTransport{fakeRemote: f}
	c.remote = transport
	transport.afterPath = func() {
		if _, e := db.Exec("UPDATE grants SET enabled=0 WHERE client_id='client'"); e != nil {
			t.Fatal(e)
		}
	}
	got := c.Invoke(context.Background(), Invocation{ClientID: "client"}, "search", map[string]any{"target": "t", "project": "p", "pattern": "needle", "relative_path": "dir"})
	if got["ok"] == true || got["result"] != nil || transport.calls != 0 || transport.pathCalls != 1 {
		t.Fatalf("stale probe: %+v calls=%d paths=%d", got, transport.calls, transport.pathCalls)
	}
}
