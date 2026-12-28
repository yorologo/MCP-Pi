package core

import (
	"context"
	"crypto/sha256"
	"fmt"
	"testing"
	"time"

	"mcp-gateway-adapter/internal/registry"
	"mcp-gateway-adapter/internal/remote"
)

type mutationRevisionTransport struct {
	*mutationRemote
	calls      int
	reads      int
	afterProbe func()
	afterRead  func()
}

func (f *mutationRevisionTransport) WriteFileAtomic(ctx context.Context, target registry.Target, path string, content []byte, create bool, hash string, limit int, timeout time.Duration) (remote.AtomicWriteResult, error) {
	f.calls++
	return f.mutationRemote.WriteFileAtomic(ctx, target, path, content, create, hash, limit, timeout)
}
func (f *mutationRevisionTransport) AppendFile(ctx context.Context, target registry.Target, path string, content []byte, limit int, timeout time.Duration) (string, error) {
	f.calls++
	return f.mutationRemote.AppendFile(ctx, target, path, content, limit, timeout)
}
func (f *mutationRevisionTransport) DeletePath(ctx context.Context, target registry.Target, path string, timeout time.Duration) error {
	f.calls++
	return f.mutationRemote.DeletePath(ctx, target, path, timeout)
}
func (f *mutationRevisionTransport) CopyMovePath(ctx context.Context, target registry.Target, source, dest string, move bool, timeout time.Duration) error {
	f.calls++
	return f.mutationRemote.CopyMovePath(ctx, target, source, dest, move, timeout)
}
func (f *mutationRevisionTransport) Mkdir(ctx context.Context, target registry.Target, path string, parents bool, timeout time.Duration) error {
	f.calls++
	return f.mutationRemote.Mkdir(ctx, target, path, parents, timeout)
}
func (f *mutationRevisionTransport) ProbePath(ctx context.Context, target registry.Target, path string, timeout time.Duration) (remote.PathProbe, error) {
	result, err := f.mutationRemote.ProbePath(ctx, target, path, timeout)
	if f.afterProbe != nil {
		f.afterProbe()
	}
	return result, err
}

func (f *mutationRevisionTransport) ReadFile(ctx context.Context, target registry.Target, path string, limit int64, timeout time.Duration) (string, error) {
	f.reads++
	result, err := f.mutationRemote.ReadFile(ctx, target, path, limit, timeout)
	if f.afterRead != nil {
		f.afterRead()
	}
	return result, err
}

func TestMutationAuthorizationRevokedBeforeDispatch(t *testing.T) {
	for _, tc := range []struct {
		tool, action, mutation string
		afterProbe             bool
	}{
		{"write_file", "WRITE_ATTEMPT", "UPDATE grants SET enabled=0 WHERE client_id='client'", false},
		{"append_file", "APPEND_FILE_ATTEMPT", "UPDATE settings SET value='false' WHERE key='writes_enabled'", false},
		{"delete_file", "DELETE_FILE_ATTEMPT", "UPDATE projects SET write_enabled=0 WHERE id='mock-proj'", false},
		{"copy_file", "COPY_FILE_ATTEMPT", "UPDATE targets SET host='192.0.2.20' WHERE id='mock-target'", false},
		{"move_file", "MOVE_FILE_ATTEMPT", "UPDATE projects SET root='/changed' WHERE id='mock-proj'", false},
		{"mkdir", "MKDIR_ATTEMPT", "UPDATE settings SET value='false' WHERE key='gateway_enabled'", false},
		{"write_file", "WRITE_ATTEMPT", "UPDATE ai_clients SET enabled=0 WHERE id='client'", true},
		{"append_file", "APPEND_FILE_ATTEMPT", "UPDATE projects SET enabled=0 WHERE id='mock-proj'", true},
		{"delete_file", "DELETE_FILE_ATTEMPT", "UPDATE targets SET enabled=0 WHERE id='mock-target'", true},
	} {
		t.Run(tc.tool+"/"+tc.mutation, func(t *testing.T) {
			c, f, db := seededMutationCore(t)
			transport := &mutationRevisionTransport{mutationRemote: f}
			c.remote = transport
			if tc.afterProbe {
				transport.afterProbe = func() {
					if _, err := db.Exec(tc.mutation); err != nil {
						t.Fatal(err)
					}
				}
			} else {
				if _, err := db.Exec("CREATE TRIGGER revoke_mutation_on_intent AFTER INSERT ON activity WHEN NEW.action='" + tc.action + "' BEGIN " + tc.mutation + "; END"); err != nil {
					t.Fatal(err)
				}
			}
			args := map[string]any{"target": "mock-target", "project": "mock-proj", "path": "existing.txt", "content": "fixture", "create": true}
			if tc.tool == "write_file" {
				args["path"] = "new.txt"
			}
			if tc.tool == "mkdir" {
				args["path"] = "newdir"
			}
			if tc.tool == "copy_file" || tc.tool == "move_file" {
				args["source_path"] = "existing.txt"
				args["dest_path"] = "new.txt"
			}
			got := c.Invoke(context.Background(), Invocation{ClientID: "client", RequestID: "fixture"}, tc.tool, args)
			if got["ok"] == true || transport.calls != 0 {
				t.Fatalf("revoked mutation dispatched: calls=%d outcome=%+v", transport.calls, got)
			}
			recovery := got["error"].(map[string]any)["recovery"].(map[string]any)
			if recovery["operation_state"] != "not_started" {
				t.Fatalf("missing no-dispatch evidence: %v", got)
			}
			var intent, terminal int
			if err := db.QueryRow("SELECT count(*) FROM activity WHERE action=? AND json_extract(detail,'$.request_id')='fixture'", tc.action).Scan(&intent); err != nil {
				t.Fatal(err)
			}
			if err := db.QueryRow("SELECT count(*) FROM activity WHERE action=? AND success=0 AND json_extract(detail,'$.request_id')='fixture' AND json_extract(detail,'$.operation_state')='not_started'", tc.action[:len(tc.action)-len("_ATTEMPT")]).Scan(&terminal); err != nil {
				t.Fatal(err)
			}
			want := 1
			if tc.afterProbe {
				want = 0
			}
			if intent != want || terminal != want {
				t.Fatalf("intent=%d terminal=%d want=%d", intent, terminal, want)
			}

		})
	}
}

func TestMutationDryRunWithholdsPreviewAfterRevocation(t *testing.T) {
	c, f, db := seededMutationCore(t)
	transport := &mutationRevisionTransport{mutationRemote: f}
	c.remote = transport
	transport.afterProbe = func() {
		if _, err := db.Exec("UPDATE grants SET enabled=0 WHERE client_id='client'"); err != nil {
			t.Fatal(err)
		}
	}
	original := sha256.Sum256([]byte("hello existing\n"))
	got := c.Invoke(context.Background(), Invocation{ClientID: "client", RequestID: "fixture"}, "write_file", map[string]any{"target": "mock-target", "project": "mock-proj", "path": "existing.txt", "content": "new", "expected_sha256": fmt.Sprintf("%x", original), "dry_run": true})
	if got["ok"] == true || got["result"] != nil || transport.calls != 0 || transport.reads != 0 {
		t.Fatalf("revoked preview disclosed: %+v", got)
	}
}

func TestMutationDryRunWithholdsAfterRead(t *testing.T) {
	c, f, db := seededMutationCore(t)
	transport := &mutationRevisionTransport{mutationRemote: f}
	c.remote = transport
	transport.afterRead = func() {
		if _, err := db.Exec("UPDATE grants SET enabled=0 WHERE client_id='client'"); err != nil {
			t.Fatal(err)
		}
	}
	sum := sha256.Sum256([]byte("hello existing\n"))
	got := c.WriteFile(context.Background(), "fixture", "client", "mock-target", "mock-proj", writeRequest{Path: "existing.txt", Content: "new", ExpectedSHA256: fmt.Sprintf("%x", sum), DryRun: true})
	if got.OK || got.Result != nil || got.Error == nil || !got.Error.NotStarted || transport.reads != 1 || transport.calls != 0 {
		t.Fatalf("stale disclosure: %+v reads=%d writes=%d", got, transport.reads, transport.calls)
	}
}
func TestMutationTerminalFailurePreservesNotStarted(t *testing.T) {
	for _, actor := range []string{"client", "admin"} {
		t.Run(actor, func(t *testing.T) {
			c, f, db := seededMutationCore(t)
			transport := &mutationRevisionTransport{mutationRemote: f}
			c.remote = transport
			for _, stmt := range []string{
				"CREATE TRIGGER disable_on_intent AFTER INSERT ON activity WHEN NEW.action='MKDIR_ATTEMPT' BEGIN UPDATE settings SET value='false' WHERE key='writes_enabled'; END",
				"CREATE TRIGGER reject_terminal BEFORE INSERT ON activity WHEN NEW.action='MKDIR' BEGIN SELECT RAISE(ABORT,'fixture failure'); END",
			} {
				if _, err := db.Exec(stmt); err != nil {
					t.Fatal(err)
				}
			}
			got := c.Mkdir(context.Background(), "fixture", actor, "mock-target", "mock-proj", "newdir", false)
			if got.OK || got.Error == nil || got.Error.Code != "AUDIT_UNAVAILABLE" || !got.Error.NotStarted || transport.calls != 0 {
				t.Fatalf("lost no-dispatch evidence: %+v calls=%d", got, transport.calls)
			}
			if got.Result.(map[string]any)["operation_state"] != "not_started" {
				t.Fatalf("bad recovery: %+v", got.Result)
			}
		})
	}
}
func TestMutationCancellationBeforeIntent(t *testing.T) {
	c, f, db := seededMutationCore(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	transport := &mutationRevisionTransport{mutationRemote: f, afterProbe: cancel}
	c.remote = transport
	got := c.AppendFile(ctx, "fixture", "client", "mock-target", "mock-proj", "existing.txt", "new")
	if got.OK || got.Error == nil || got.Error.Code != "REQUEST_CANCELLED" || !got.Error.NotStarted || transport.calls != 0 {
		t.Fatalf("cancelled: %+v", got)
	}
	var intent int
	if err := db.QueryRow("SELECT count(*) FROM activity WHERE action='APPEND_FILE_ATTEMPT'").Scan(&intent); err != nil || intent != 0 {
		t.Fatalf("intent=%d err=%v", intent, err)
	}
}
func TestMutationUnrelatedChangeDoesNotBlock(t *testing.T) {
	c, f, db := seededMutationCore(t)
	transport := &mutationRevisionTransport{mutationRemote: f}
	c.remote = transport
	if _, err := db.Exec("CREATE TRIGGER unrelated AFTER INSERT ON activity WHEN NEW.action='APPEND_FILE_ATTEMPT' BEGIN INSERT INTO ai_clients(id,display_name,enabled) VALUES ('unrelated','Unrelated',0); END"); err != nil {
		t.Fatal(err)
	}
	got := c.AppendFile(context.Background(), "fixture", "client", "mock-target", "mock-proj", "existing.txt", "new")
	if !got.OK || transport.calls != 1 {
		t.Fatalf("unrelated change blocked: %+v", got)
	}
}
