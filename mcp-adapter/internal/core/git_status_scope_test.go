package core

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"mcp-gateway-adapter/internal/remote"
)

func TestInvokeGitStatusScopedReadOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX local SSH fixture")
	}
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	c, _, db := seededRemoteCore(t)
	repo := filepath.Join(t.TempDir(), "repository with space's")
	root := filepath.Join(repo, "project")
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("git", append([]string{"-C", repo}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return string(out)
	}
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(repo, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	git("init", "-q")
	git("config", "user.email", "fixture@example.invalid")
	git("config", "user.name", "Fixture")
	for _, file := range []string{"project/modified.txt", "project/move-out.txt", "project/rename-old.txt", "outside-modified.txt", "outside-move-in.txt", "outside-touched.txt"} {
		write(file, file+"\n")
	}
	git("add", ".")
	git("commit", "-qm", "fixture")
	if _, err := db.Exec("UPDATE projects SET root=? WHERE target_id='t' AND id='p'; UPDATE targets SET host='127.0.0.1',user='fixture',platform='linux' WHERE id='t'", root); err != nil {
		t.Fatal(err)
	}
	shim := filepath.Join(t.TempDir(), "ssh")
	if err := os.WriteFile(shim, []byte("#!/bin/sh\nfor last; do :; done\nexec sh -c \"$last\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	c = NewWithRemote(c.store, c.config, &remote.SSHTransport{SSHBinary: shim, IdentityFile: "/tmp/fixture-key", DefaultTimeout: time.Second, MaxOutputBytes: 262144})
	status := func() string {
		t.Helper()
		got := c.Invoke(context.Background(), Invocation{ClientID: "client", RequestID: "fixture-git"}, "git_status", map[string]any{"target": "t", "project": "p"})
		if got["ok"] != true {
			t.Fatalf("git_status failed: %#v", got)
		}
		return got["result"].(map[string]any)["status_output"].(string)
	}
	t.Run("outside only is clean for project", func(t *testing.T) {
		write("outside-modified.txt", "changed\n")
		write("outside-untracked.txt", "fixture\n")
		if got := status(); got != "" {
			t.Errorf("outside state leaked: %q", got)
		}
	})
	t.Run("preserve status columns and scoped paths", func(t *testing.T) {
		write("project/modified.txt", "changed\n")
		write("project/untracked.txt", "fixture\n")
		want := " M modified.txt\n?? untracked.txt"
		if got := status(); got != want {
			t.Errorf("status %q want %q", got, want)
		}
	})
	t.Run("cross boundary and internal renames", func(t *testing.T) {
		git("mv", "outside-move-in.txt", "project/move-in.txt")
		git("mv", "project/move-out.txt", "outside-moved.txt")
		git("mv", "project/rename-old.txt", "project/rename-new.txt")
		got := status()
		for _, want := range []string{"A  move-in.txt", "D  move-out.txt", "R  rename-old.txt -> rename-new.txt", " M modified.txt", "?? untracked.txt"} {
			if !strings.Contains(got, want) {
				t.Errorf("missing %q in %q", want, got)
			}
		}
		if strings.Contains(got, "outside-") || strings.Contains(got, "../") {
			t.Errorf("cross-boundary path leaked: %q", got)
		}
	})
	t.Run("local display settings cannot hide changes", func(t *testing.T) {
		git("config", "status.relativePaths", "false")
		git("config", "status.showUntrackedFiles", "no")
		git("config", "color.status", "always")
		got := status()
		if !strings.Contains(got, "?? untracked.txt") || !strings.Contains(got, " M modified.txt") || strings.Contains(got, "project/") || strings.Contains(got, "\x1b") {
			t.Errorf("configured display distorted status: %q", got)
		}
	})
	t.Run("no optional index write or fsmonitor hook", func(t *testing.T) {
		// A stale stat entry normally causes git status to rewrite the index,
		// even if the corresponding file content is unchanged.
		old := time.Now().Add(-48 * time.Hour)
		if err := os.Chtimes(filepath.Join(repo, "outside-touched.txt"), old, old); err != nil {
			t.Fatal(err)
		}
		index := filepath.Join(repo, ".git", "index")
		before, err := os.ReadFile(index)
		if err != nil {
			t.Fatal(err)
		}
		_ = status()
		after, err := os.ReadFile(index)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, after) {
			t.Error("read-only status refreshed the repository index")
		}
		hookDir := t.TempDir()
		hook := filepath.Join(hookDir, "fsmonitor")
		marker := filepath.Join(hookDir, "ran")
		if err := os.WriteFile(hook, []byte("#!/bin/sh\nprintf invoked > '"+marker+"'\nexit 1\n"), 0700); err != nil {
			t.Fatal(err)
		}
		git("config", "core.fsmonitor", hook)
		_ = status()
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Errorf("read-only status invoked fsmonitor command: %v", err)
		}
	})
	t.Run("full repository project still sees full status", func(t *testing.T) {
		if _, err := db.Exec("UPDATE projects SET root=? WHERE target_id='t' AND id='p'", repo); err != nil {
			t.Fatal(err)
		}
		got := status()
		if !strings.Contains(got, "outside-modified.txt") || !strings.Contains(got, "outside-untracked.txt") || !strings.Contains(got, "project/modified.txt") {
			t.Errorf("repository root lost changes: %q", got)
		}
	})
	t.Run("non-repository is not clean", func(t *testing.T) {
		if _, err := db.Exec("UPDATE projects SET root=? WHERE target_id='t' AND id='p'", t.TempDir()); err != nil {
			t.Fatal(err)
		}
		got := c.Invoke(context.Background(), Invocation{ClientID: "client", RequestID: "fixture-git-no-repo"}, "git_status", map[string]any{"target": "t", "project": "p"})
		if got["ok"] == true {
			t.Fatalf("not a repository reported clean: %#v", got)
		}
		if code, _ := invokeError(t, got); code != "SSH_FAILED" {
			t.Fatalf("unexpected failure: %#v", got)
		}
	})

}
