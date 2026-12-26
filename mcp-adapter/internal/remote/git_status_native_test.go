package remote

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Run the same static command via native cmd.exe and Git in the Windows gate.
// The POSIX Core fixture exercises the full MCP/Registry/SSH dispatch.
func TestWindowsGitStatusScopesNativeGit(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("native Windows Git fixture")
	}
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	repo := filepath.Join(t.TempDir(), "repository with spaces")
	root := filepath.Join(repo, "project")
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		out, err := exec.Command("git", append([]string{"-C", repo}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("Git %v: %v: %s", args, err, out)
		}
	}
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(repo, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	runGit("init", "-q")
	runGit("config", "user.email", "fixture@example.invalid")
	runGit("config", "user.name", "Fixture")
	write("project/inside.txt", "initial\n")
	write("outside.txt", "initial\n")
	runGit("add", ".")
	runGit("commit", "-qm", "fixture")
	write("outside.txt", "changed\n")
	runGit("config", "status.relativePaths", "false")
	runGit("config", "status.showUntrackedFiles", "no")
	runGit("config", "color.status", "always")
	status := func(dir string) string {
		t.Helper()
		cmd := exec.Command("cmd.exe", "/d", "/s", "/c", gitStatusCommand)
		cmd.Dir = dir
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("cmd Git: %v: %s", err, out)
		}
		return strings.ReplaceAll(strings.TrimRight(string(out), "\r\n"), "\r\n", "\n")
	}
	if got := status(root); got != "" {
		t.Fatalf("outside status leaked: %q", got)
	}
	write("project/inside.txt", "changed\n")
	write("project/untracked.txt", "new\n")
	want := " M inside.txt\n?? untracked.txt"
	if got := status(root); got != want {
		t.Fatalf("scoped status=%q want=%q", got, want)
	}
	runGit("mv", "outside.txt", "project/renamed.txt")
	if got := status(root); !strings.Contains(got, "AM renamed.txt") || strings.Contains(got, "outside.txt") || strings.Contains(got, "project/") {
		t.Fatalf("cross-boundary rename leaked or lost: %q", got)
	}
	if got := status(repo); !strings.Contains(got, "outside.txt") || !strings.Contains(got, "project/inside.txt") || !strings.Contains(got, "project/untracked.txt") {
		t.Fatalf("full repository lost changes: %q", got)
	}
}
