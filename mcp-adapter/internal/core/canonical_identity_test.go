package core

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"mcp-gateway-adapter/internal/registry"
	"mcp-gateway-adapter/internal/remote"
)

func actualCanonicalFixture(t *testing.T) (*Core, string, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX local SSH fixture")
	}
	c, _, db := seededMutationCore(t)
	base := t.TempDir()
	root := filepath.Join(base, "project")
	outside := filepath.Join(base, "outside")
	for _, p := range []string{root, filepath.Join(outside, "nested"), filepath.Join(root, "nested "), filepath.Join(root, "nested")} {
		if err := os.MkdirAll(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec("UPDATE projects SET root=? WHERE target_id='mock-target' AND id='mock-proj'; INSERT INTO grants(client_id,target_id,project_id,capability,enabled) VALUES ('client','mock-target','mock-proj','read',1)", root); err != nil {
		t.Fatal(err)
	}
	shim := filepath.Join(t.TempDir(), "ssh")
	if err := os.WriteFile(shim, []byte("#!/bin/sh\nfor last; do :; done\nexec sh -c \"$last\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	c = NewWithRemote(c.store, c.config, &remote.SSHTransport{SSHBinary: shim, IdentityFile: "/tmp/fixture-key", DefaultTimeout: time.Second, MaxOutputBytes: 262144})
	return c, root, outside
}
func TestCanonicalIdentityActualFilesystem(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct{ name, leaf, decoy string }{
		{"trailing-space", "actual ", "actual"},
		{"trailing-tab", "actual\t", "actual"},
		{"trailing-newline", "actual\n", "actual"},
		{"invalid-utf8", "actual\xff", "actual�"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, root, _ := actualCanonicalFixture(t)
			for p, content := range map[string]string{tc.leaf: "requested", tc.decoy: "decoy"} {
				if err := os.WriteFile(filepath.Join(root, p), []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink(filepath.Join(root, tc.leaf), filepath.Join(root, "alias")); err != nil {
				t.Fatal(err)
			}
			got := c.ReadFile(ctx, "fixture", "mock-target", "mock-proj", "alias")
			if tc.name == "invalid-utf8" {
				if got.OK {
					t.Errorf("unsupported path resolved to unintended content: %#v", got)
				}
			} else if !got.OK || got.Result.(map[string]any)["content"] != "requested" {
				t.Errorf("wrong path identity: %#v", got)
			}
		})
	}
	for _, op := range []string{"copy_file", "move_file"} {
		t.Run(op+"/nested-outside", func(t *testing.T) {
			c, root, outside := actualCanonicalFixture(t)
			source := filepath.Join(root, "source")
			if err := os.WriteFile(source, []byte("fixture"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
				t.Fatal(err)
			}
			got := c.Invoke(ctx, Invocation{ClientID: "client", RequestID: "fixture"}, op, map[string]any{"target": "mock-target", "project": "mock-proj", "source_path": "source", "dest_path": "escape/nested/dest"})
			if got["ok"] == true {
				t.Errorf("outside publication accepted: %#v", got)
			}
			if _, err := os.Stat(filepath.Join(outside, "nested", "dest")); !os.IsNotExist(err) {
				t.Errorf("outside fixture modified: %v", err)
			}
			var attempts int
			if err := c.store.DB().QueryRow("SELECT count(*) FROM activity WHERE action IN ('COPY_FILE_ATTEMPT','MOVE_FILE_ATTEMPT')").Scan(&attempts); err != nil || attempts != 0 {
				t.Errorf("outside operation recorded intent: %d %v", attempts, err)
			}
			if body, err := os.ReadFile(source); err != nil || string(body) != "fixture" {
				t.Errorf("source changed: %q %v", body, err)
			}
		})
		t.Run(op+"/space-parent", func(t *testing.T) {
			c, root, _ := actualCanonicalFixture(t)
			source := filepath.Join(root, "source")
			if err := os.WriteFile(source, []byte("fixture"), 0600); err != nil {
				t.Fatal(err)
			}
			got := c.Invoke(ctx, Invocation{ClientID: "client", RequestID: "fixture"}, op, map[string]any{"target": "mock-target", "project": "mock-proj", "source_path": "source", "dest_path": "nested /dest"})
			if got["ok"] != true {
				t.Errorf("exact destination failed: %#v", got)
			}
			if body, err := os.ReadFile(filepath.Join(root, "nested ", "dest")); err != nil || string(body) != "fixture" {
				t.Errorf("requested destination not used: %q %v", body, err)
			}
			if _, err := os.Stat(filepath.Join(root, "nested", "dest")); !os.IsNotExist(err) {
				t.Errorf("decoy destination modified: %v", err)
			}
		})
	}
}

type outsideDestinationTransport struct {
	*mutationRemote
	dispatched bool
}

func (f *outsideDestinationTransport) ResolveSafeDestination(_ context.Context, _ registry.Target, root, requested string, _ bool, _ time.Duration) (remote.SafeDestination, error) {
	return remote.SafeDestination{RootCanonical: root, ParentCanonical: "/fixture/outside", DestinationPath: "/fixture/outside/dest"}, nil
}
func (f *outsideDestinationTransport) CopyMovePath(_ context.Context, _ registry.Target, _, _ string, _ bool, _ time.Duration) error {
	f.dispatched = true
	return nil
}
func TestCopyMoveRejectOutsideDestinationFromTransport(t *testing.T) {
	for _, op := range []string{"copy_file", "move_file"} {
		t.Run(op, func(t *testing.T) {
			c, base, db := seededMutationCore(t)
			tr := &outsideDestinationTransport{mutationRemote: base}
			c = NewWithRemote(c.store, c.config, tr)
			got := c.Invoke(context.Background(), Invocation{ClientID: "client", RequestID: "fixture"}, op, map[string]any{"target": "mock-target", "project": "mock-proj", "source_path": "existing.txt", "dest_path": "new.txt"})
			if got["ok"] == true || tr.dispatched {
				t.Fatalf("outside destination dispatched: %#v", got)
			}
			if code, _ := invokeError(t, got); code != "PATH_OUTSIDE_ALLOWED_ROOT" {
				t.Fatalf("wrong denial: %s", code)
			}
			var intent int
			if err := db.QueryRow("SELECT count(*) FROM activity WHERE action IN ('COPY_FILE_ATTEMPT','MOVE_FILE_ATTEMPT')").Scan(&intent); err != nil || intent != 0 {
				t.Fatalf("outside destination intent: %d %v", intent, err)
			}
		})
	}
}
