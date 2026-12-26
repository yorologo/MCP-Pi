package remote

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
)

func TestRemoteMetadataRejectsInvalidFrames(t *testing.T) {
	transport := localSSHShim(t)
	ctx := context.Background()
	for _, tc := range []struct {
		name, payload string
		directory     bool
		limit         int
	}{
		{"stat-unknown-type", "wrong\t2\t123\n", false, 0},
		{"stat-negative-size", "file\t-1\t123\n", false, 0},
		{"stat-banner", "banner\nfile\t2\t123\n", false, 0},
		{"stat-torn", "file\t2\t12", false, 0},
		{"stat-padding", " file\t2\t123\n", false, 0},
		{"stat-overflow", "file\t9223372036854775808\t123\n", false, 0},
		{"directory-empty-without-end", "", true, 2},
		{"directory-prefix-without-end", "ZmlsZQ==\tfile\t2\r\n", true, 2},
		{"directory-negative-size", "ZmlsZQ==\tfile\t-1\r\n", true, 2},
		{"directory-invalid-type", "ZmlsZQ==\twrong\t2\r\n", true, 2},
		{"directory-missing-size", "ZmlsZQ==\tfile\t\r\n", true, 2},
		{"directory-invalid-name", "Li4=\tdirectory\t\r\n", true, 2},
		{"directory-empty-name", "\tdirectory\t\r\n", true, 2},
		{"directory-overlimit", "YQ==\tfile\t1\r\nYg==\tfile\t2\r\n", true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(transport.SSHBinary, []byte("#!/bin/sh\nprintf '%s' "+shellQuote(tc.payload)+"\n"), 0700); err != nil {
				t.Fatal(err)
			}
			target := localTarget()
			if tc.directory {
				target.Platform = "windows"
				got, err := transport.ListDirectory(ctx, target, `C:\fixture`, tc.limit, time.Second)
				if ErrorCode(err) != "SSH_FAILED" || got != nil {
					t.Fatalf("unverified listing accepted: %+v %v", got, err)
				}
			} else {
				got, err := transport.FileStat(ctx, target, "/fixture", time.Second)
				if ErrorCode(err) != "SSH_FAILED" || got != (FileStat{}) {
					t.Fatalf("unverified stat accepted: %+v %v", got, err)
				}
			}
		})
	}
}

func TestWindowsDirectoryMetadataFrames(t *testing.T) {
	end := windowsDirectoryEnd + "\r\n"
	valid := "w6E=\tfile\t2\r\nZGly\tdirectory\t\r\n"
	if got, err := parseWindowsDirectoryListing(valid+end, 2); err != nil || len(got) != 2 || got[0].Name != "á" || got[0].Size == nil || *got[0].Size != 2 || got[1].Size != nil {
		t.Fatalf("valid: %+v %v", got, err)
	}
	for _, frame := range []string{
		"ZmlsZQ==\tfile\t-1\r\n" + end,
		"ZmlsZQ==\tunknown\t2\r\n" + end,
		"ZmlsZQ==\tfile\t\r\n" + end,
		"ZGly\tdirectory\t1\r\n" + end,
		"Li4=\tdirectory\t\r\n" + end,
		"\tdirectory\t\r\n" + end,
		"/w==\tfile\t2\r\n" + end,
		"YS9i\tfile\t2\r\n" + end,
		"AA==\tfile\t2\r\n" + end,
		"YQ==\tfile\t1\r\nYQ==\tfile\t1\r\n" + end,
		valid + "Yw==\tfile\t3\r\n" + end,
		end + end, valid + windowsDirectoryEnd, valid + "\r\n" + end,
	} {
		if got, err := parseWindowsDirectoryListing(frame, 2); ErrorCode(err) != "SSH_FAILED" || got != nil {
			t.Errorf("invalid %q accepted: %+v %v", frame, got, err)
		}
	}
}
func TestFileStatMetadataFrames(t *testing.T) {
	for _, tc := range []struct {
		payload, kind string
		size, mtime   int64
	}{
		{"file\t0\t-1\n", "file", 0, -1},
		{"directory\t4096\t123\n", "directory", 4096, 123},
		{"directory\t0\t123\r\n", "directory", 0, 123},
		{"symlink\t4\t0\r\n", "symlink", 4, 0},
		{"other\t0\t0\n", "other", 0, 0},
		{"file\t9223372036854775807\t-9223372036854775808\n", "file", 9223372036854775807, -9223372036854775808},
	} {
		got, err := parseFileStat(tc.payload)
		if err != nil || got != (FileStat{Exists: true, Type: tc.kind, Size: tc.size, MTime: tc.mtime}) {
			t.Errorf("valid %q: %+v %v", tc.payload, got, err)
		}
	}
}

func TestWindowsMetadataWithNativePowerShell(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("native Windows fixture")
	}
	root := t.TempDir()
	file := filepath.Join(root, "á file.txt")
	dir := filepath.Join(root, "empty")
	if err := os.WriteFile(file, []byte("abc"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	run := func(script string) (string, int) {
		args := strings.Fields(buildPowerShellCommand(script))
		cmd := exec.Command(args[0], args[1:]...)
		var diagnostics bytes.Buffer
		cmd.Stderr = &diagnostics
		out, err := cmd.Output()
		if err == nil {
			return string(out), 0
		}
		if exit, ok := err.(*exec.ExitError); ok {
			return string(out), exit.ExitCode()
		}
		t.Fatalf("PowerShell unavailable: %v: %s", err, diagnostics.String())
		return "", -1
	}
	for _, tc := range []struct {
		path        string
		limit, want int
	}{{root, 2, 2}, {root, 1, 1}, {dir, 2, 0}} {
		out, code := run(windowsDirectoryListingScript(tc.path, tc.limit))
		got, err := parseWindowsDirectoryListing(out, tc.limit)
		if code != 0 || err != nil || len(got) != tc.want {
			t.Fatalf("listing %d/%d: %+v %v exit=%d output=%q", tc.want, tc.limit, got, err, code, out)
		}
		if tc.want == 2 {
			found := false
			for _, e := range got {
				if e.Name == "á file.txt" && e.Type == "file" && e.Size != nil && *e.Size == 3 {
					found = true
				}
			}
			if !found {
				t.Fatalf("file metadata lost: %+v", got)
			}
		}
	}
	out, code := run(windowsFileStatScript(file))
	stat, err := parseFileStat(out)
	if code != 0 || err != nil || stat.Type != "file" || stat.Size != 3 {
		t.Fatalf("stat %+v %v exit=%d output=%q", stat, err, code, out)
	}
	// Inject a non-terminating enumeration error into the actual script.
	// The producer must stop; partial output cannot carry the completion marker.
	out, code = run("function Get-ChildItem { param($LiteralPath,[switch]$Force); Get-Item -LiteralPath " + powerShellQuote(file) + "; Write-Error 'fixture enumeration failed' };" + windowsDirectoryListingScript(root, 2))
	if code == 0 || strings.Contains(out, windowsDirectoryEnd) {
		t.Fatalf("enumeration failure returned completion: exit=%d %q", code, out)
	}
	// An injected invalid UTF-16 name cannot be substituted with U+FFFD.
	out, code = run("function Get-ChildItem { param($LiteralPath,[switch]$Force); [pscustomobject]@{Name=([string][char]0xD800);Attributes=[IO.FileAttributes]::Normal;PSIsContainer=$false;Length=1} };" + windowsDirectoryListingScript(root, 2))
	if code == 0 || strings.Contains(out, windowsDirectoryEnd) {
		t.Fatalf("invalid UTF-16 listing emitted completion: exit=%d %q", code, out)
	}
	out, code = run("function Get-Item { param($LiteralPath,[switch]$Force); Write-Error 'fixture stat failed' };" + windowsFileStatScript(file))
	if code == 0 {
		t.Fatalf("stat failure returned success: %q", out)
	}
	if _, err := parseFileStat(out); err == nil {
		t.Fatalf("invalid stat output accepted: %q", out)
	}
}
