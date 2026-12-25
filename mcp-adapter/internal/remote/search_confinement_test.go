package remote

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestPOSIXSearchDoesNotFollowSymlinks(t *testing.T) {
	transport := localSSHShim(t)
	root := filepath.Join(t.TempDir(), "root with space's")
	outside := filepath.Join(filepath.Dir(root), "outside")
	for _, p := range []string{root, outside} {
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{filepath.Join(root, "valid.txt"), filepath.Join(outside, "private.txt")} {
		if err := os.WriteFile(p, []byte("needle\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(root, "directory-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "private.txt"), filepath.Join(root, "file-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(root, filepath.Join(root, "cycle")); err != nil {
		t.Fatal(err)
	}
	matches, err := transport.Search(context.Background(), localTarget(), root, root, "needle", false, 100, time.Second)
	if err != nil || len(matches) != 1 || matches[0].File != "valid.txt" {
		t.Errorf("search followed link or failed: %+v %v", matches, err)
	}
	// More matching records than the requested limit must still be bounded.
	if err := os.WriteFile(filepath.Join(root, "second.txt"), []byte("needle\nneedle\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		pattern      string
		limit, count int
	}{{"needle", 1, 1}, {"absent", 100, 0}, {"^needle$", 100, 3}} {
		got, err := transport.Search(context.Background(), localTarget(), root, root, tc.pattern, true, tc.limit, time.Second)
		if err != nil || len(got) != tc.count {
			t.Errorf("pattern %q cap %d: %+v %v", tc.pattern, tc.limit, got, err)
		}
	}
	for _, path := range []string{filepath.Join(root, "directory-link"), filepath.Join(root, "cycle"), outside} {
		got, err := transport.Search(context.Background(), localTarget(), root, path, "needle", false, 100, time.Second)
		if err == nil || len(got) != 0 || !strings.Contains(err.Error(), "canonical") {
			t.Errorf("direct linked root accepted: %+v %v", got, err)
		}
	}
}

// This is executed by the required Windows profile, not only parsed.
func TestWindowsSearchSkipsReparsePointsWithNativePowerShell(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("native Windows junction fixture")
	}
	root := filepath.Join(t.TempDir(), "root")
	outside := filepath.Join(filepath.Dir(root), "outside")
	for _, p := range []string{root, outside, filepath.Join(root, "sub"), filepath.Join(outside, "nested")} {
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{filepath.Join(root, "valid.txt"), filepath.Join(root, "sub", "valid.txt"), filepath.Join(outside, "private.txt"), filepath.Join(outside, "nested", "private.txt")} {
		if err := os.WriteFile(p, []byte("fixture needle\r\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	// Match SSH's separate streams: Windows PowerShell emits CLIXML progress
	// on stderr even for successful commands. Do not parse it as match data.
	run := func(script string) (string, string, int) {
		args := strings.Fields(buildPowerShellCommand(script))
		cmd := exec.Command(args[0], args[1:]...)
		var diagnostics bytes.Buffer
		cmd.Stderr = &diagnostics
		output, err := cmd.Output()
		if err == nil {
			return string(output), diagnostics.String(), 0
		}
		if exit, ok := err.(*exec.ExitError); ok {
			return string(output), diagnostics.String(), exit.ExitCode()
		}
		t.Fatalf("PowerShell unavailable: %v", err)
		return "", "", -1
	}
	link := filepath.Join(root, "junction")
	output, diagnostics, exit := run("$ErrorActionPreference='Stop';New-Item -ItemType Junction -Path " + powerShellQuote(link) + " -Target " + powerShellQuote(outside) + " | Out-Null")
	if exit != 0 {
		t.Fatalf("junction fixture creation failed %d: %s; stderr: %s", exit, output, diagnostics)
	}
	fileLink := filepath.Join(root, "file-link.txt")
	if err := os.Symlink(filepath.Join(outside, "private.txt"), fileLink); err != nil {
		t.Logf("optional file symlink fixture unavailable: %v", err)
	} else {
		t.Cleanup(func() {
			if err := os.Remove(fileLink); err != nil && !os.IsNotExist(err) {
				t.Errorf("remove file symlink: %v", err)
			}
		})
	}
	// Cleanup the junction itself; never traverse it during recursive cleanup.
	t.Cleanup(func() {
		if err := os.Remove(link); err != nil && !os.IsNotExist(err) {
			t.Errorf("remove fixture junction: %v", err)
		}
	})
	// TempDir may use an 8.3 short-name spelling while PowerShell returns
	// long paths. Compare the actual file identities, not path spelling.
	allowed := make([]os.FileInfo, 0, 2)
	for _, file := range []string{filepath.Join(root, "valid.txt"), filepath.Join(root, "sub", "valid.txt")} {
		info, err := os.Stat(file)
		if err != nil {
			t.Fatal(err)
		}
		allowed = append(allowed, info)
	}
	for _, tc := range []struct {
		name, base, pattern string
		limit, code, count  int
	}{
		{"root", root, "needle", 100, 0, 2}, {"sub", filepath.Join(root, "sub"), "needle", 100, 0, 1}, {"cap", root, "needle", 1, 0, 1}, {"no matches", root, "absent", 100, 0, 0},
		{"junction", link, "needle", 100, 6, 0}, {"junction ancestor", filepath.Join(link, "nested"), "needle", 100, 6, 0}, {"outside", outside, "needle", 100, 6, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			output, diagnostics, code := run(windowsSearchScript(root, tc.base, tc.pattern, false, tc.limit))
			if code != tc.code {
				t.Fatalf("exit=%d want=%d: %s; stderr: %s", code, tc.code, output, diagnostics)
			}
			n := 0
			seen := make(map[int]bool)
			for _, line := range strings.Split(strings.TrimSpace(output), "\n") {
				line = strings.TrimSuffix(line, "\r")
				if line == "" {
					continue
				}
				fields := strings.Split(line, "\t")
				if len(fields) != 3 {
					t.Fatalf("unexpected output: %q", line)
				}
				pb, err := base64.StdEncoding.DecodeString(fields[0])
				if err != nil || !strings.EqualFold(filepath.Base(string(pb)), "valid.txt") {
					t.Fatalf("escaped or malformed result: %q %v", pb, err)
				}
				info, err := os.Stat(string(pb))
				if err != nil {
					t.Fatalf("result file unavailable: %q %v", pb, err)
				}
				index := -1
				for i, expected := range allowed {
					if os.SameFile(info, expected) {
						index = i
						break
					}
				}
				if index < 0 || seen[index] || (tc.name == "sub" && index != 1) {
					t.Fatalf("unexpected or repeated file identity: %q", pb)
				}
				seen[index] = true
				matched, err := base64.StdEncoding.DecodeString(fields[2])
				if err != nil || fields[1] != "1" || string(matched) != "fixture needle" {
					t.Fatalf("unexpected match metadata: line=%q text=%q error=%v", fields[1], matched, err)
				}
				n++
			}
			if n != tc.count {
				t.Errorf("count=%d want=%d; stderr: %s", n, tc.count, diagnostics)
			}
		})
	}
}
