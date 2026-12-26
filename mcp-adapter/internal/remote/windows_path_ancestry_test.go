package remote

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The preflight must check ancestry before disclosing path metadata or
// opening the file for hashing. The native fixture below tests behavior.
func lastNonEmptyLine(value string) string {
	lines := strings.Split(strings.TrimSpace(value), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.TrimSpace(lines[i]) != "" {
			return strings.TrimSpace(lines[i])
		}
	}
	return ""
}

func TestWindowsPathAncestryPrecedesMetadata(t *testing.T) {
	canonical := windowsResolveCanonicalPathScript(`C:\fixture\nested\file.txt`)
	probe := windowsProbePathScript(`C:\fixture\nested\file.txt`)
	for _, tc := range []struct{ name, script, guard, operation string }{
		{"canonical", canonical, "Test-ReparseAncestry $item", "[IO.Path]::GetFullPath($item.FullName)"},
		{"probe file", probe, "Test-ReparseAncestry $ancestor", "Get-FileHash -LiteralPath $p"},
		{"probe parent", probe, "Test-ReparseAncestry $pi", "parent_canonical_b64="},
	} {
		t.Run(tc.name, func(t *testing.T) {
			guard, operation := strings.Index(tc.script, tc.guard), strings.Index(tc.script, tc.operation)
			if guard < 0 || operation < 0 || guard >= operation {
				t.Fatalf("missing ancestry check before %s", tc.operation)
			}
		})
	}
}

// Allow room for a conventional long literal path if OpenSSH uses cmd.exe.
// This is a size guard, not a claim that all possible paths fit the shell.
func TestWindowsProbeCommandSize(t *testing.T) {
	p := `C:\fixture\` + strings.Repeat("x", 240) + ".txt"
	if n := len(buildPowerShellCommand(windowsProbePathScript(p))); n > 8000 {
		t.Fatalf("probe command consumes its shell headroom: %d", n)
	}
}

func TestWindowsPathAncestryWithNativePowerShell(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("native Windows junction fixture")
	}
	root := filepath.Join(t.TempDir(), "root with space's")
	outside := filepath.Join(filepath.Dir(root), "outside")
	for _, dir := range []string{root, outside, filepath.Join(root, "nested"), filepath.Join(outside, "nested")} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	valid := filepath.Join(root, "nested", "valid.txt")
	other := filepath.Join(outside, "nested", "private.txt")
	unicodeFile := filepath.Join(root, "nested", "café-日本語.txt")
	for _, file := range []string{valid, other, unicodeFile} {
		if err := os.WriteFile(file, []byte("fixture only"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(script string) (string, string, int) {
		t.Helper()
		args := strings.Fields(buildPowerShellCommand(script))
		cmd := exec.Command(args[0], args[1:]...)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err == nil {
			return string(out), stderr.String(), 0
		}
		if e, ok := err.(*exec.ExitError); ok {
			return string(out), stderr.String(), e.ExitCode()
		}
		t.Fatalf("PowerShell unavailable: %v", err)
		return "", "", -1
	}
	link := filepath.Join(root, "junction")
	if out, diag, code := run("$ErrorActionPreference='Stop';New-Item -ItemType Junction -Path " + powerShellQuote(link) + " -Target " + powerShellQuote(outside) + " | Out-Null"); code != 0 {
		t.Fatalf("junction setup: %d %s %s", code, out, diag)
	}
	t.Cleanup(func() {
		if err := os.Remove(link); err != nil && !os.IsNotExist(err) {
			t.Errorf("junction cleanup: %v", err)
		}
	})
	nested := filepath.Join(link, "nested")
	private := filepath.Join(nested, "private.txt")
	// Demonstrate the original leaf-only check accepts a real file behind
	// the junction; its FullName alone is not proof of filesystem identity.
	legacy := "$ErrorActionPreference='Stop';$item=Get-Item -LiteralPath " + powerShellQuote(private) + " -Force;if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){exit 6};[IO.Path]::GetFullPath($item.FullName)"
	out, diag, code := run(legacy)
	if code != 0 {
		t.Fatalf("legacy leaf-only baseline did not reproduce: %d %s %s", code, out, diag)
	}
	got, err := os.Stat(lastNonEmptyLine(out))
	want, werr := os.Stat(other)
	if err != nil || werr != nil || !os.SameFile(got, want) {
		t.Fatalf("legacy baseline not outside fixture: %q %v %v", out, err, werr)
	}
	// The returned spelling also places the object under the Project root.
	// Compare the lexical ancestor by identity to tolerate short-name aliases.
	lexicalRoot := filepath.Dir(filepath.Dir(filepath.Dir(lastNonEmptyLine(out))))
	gotRoot, err := os.Stat(lexicalRoot)
	wantRoot, werr := os.Stat(root)
	if err != nil || werr != nil || !os.SameFile(gotRoot, wantRoot) {
		t.Fatalf("legacy result was not lexically under root: %q %v %v", out, err, werr)
	}
	t.Log("legacy leaf-only canonical check accepted the outside file under the Project spelling")

	for _, tc := range []struct {
		name, path string
		code       int
	}{
		{"valid file", valid, 0}, {"unicode file", unicodeFile, 0}, {"valid directory", filepath.Dir(valid), 0},
		{"junction", link, 6}, {"junction nested directory", nested, 6}, {"junction nested file", private, 6},
		{"missing normal", filepath.Join(root, "missing"), 2},
	} {
		t.Run("canonical "+tc.name, func(t *testing.T) {
			out, diag, code := run(windowsResolveCanonicalPathScript(tc.path))
			if code != tc.code {
				t.Fatalf("exit %d want %d: %q %s", code, tc.code, out, diag)
			}
			if code == 0 {
				canonical, parseErr := parseCanonicalPath(out, true)
				if parseErr != nil {
					t.Fatal(parseErr)
				}
				a, e := os.Stat(canonical)
				b, f := os.Stat(tc.path)
				if e != nil || f != nil || !os.SameFile(a, b) {
					t.Fatalf("canonical identity: %q %v %v", out, e, f)
				}
			} else if code == 6 && !strings.HasPrefix(strings.TrimSpace(out), "MCPERR|SYMLINK_WRITE_DENIED|") {
				t.Fatalf("wrong denial or leaked metadata: %q", out)
			}
		})
	}
	// Inject failures at the two Get-Item calls, without changing ACLs or
	// depending on the runner's administrative privileges.
	for _, tc := range []struct {
		name, call, exception, prefix string
		code                          int
	}{
		{"path denied", "$i=Get-Item -LiteralPath $p -Force -ErrorAction Stop", "System.UnauthorizedAccessException", "MCPERR|PERMISSION_DENIED|Access denied to path", 25},
		{"parent denied", "$pi=Get-Item -LiteralPath $parent -Force -ErrorAction Stop", "System.UnauthorizedAccessException", "MCPERR|PERMISSION_DENIED|Access denied to parent path", 27},
		{"path failed", "$i=Get-Item -LiteralPath $p -Force -ErrorAction Stop", "System.IO.IOException", "MCPERR|SSH_FAILED|Path probe failed:", 26},
		{"parent failed", "$pi=Get-Item -LiteralPath $parent -Force -ErrorAction Stop", "System.IO.IOException", "MCPERR|SSH_FAILED|Parent path probe failed:", 28},
	} {
		t.Run(tc.name, func(t *testing.T) {
			script := windowsProbePathScript(valid)
			injected := strings.Replace(script, tc.call, "throw (New-Object "+tc.exception+" 'fixture failure')", 1)
			if script == injected {
				t.Fatal("missing test injection point")
			}
			out, diag, code := run(injected)
			if code != tc.code || !strings.HasPrefix(strings.TrimSpace(out), tc.prefix) || strings.Contains(out, "sha256=") {
				t.Fatalf("exit %d want %d: %q %s", code, tc.code, out, diag)
			}
		})
	}

	for _, tc := range []struct {
		name, path string
		code       int
		mustHave   string
	}{
		{"valid file", valid, 0, "is_file=1"}, {"valid directory", filepath.Dir(valid), 0, "is_dir=1"},
		{"leaf junction", link, 0, "is_symlink=1"},
		{"nested directory", nested, 6, "MCPERR|SYMLINK_WRITE_DENIED|"},
		{"nested file", private, 6, "MCPERR|SYMLINK_WRITE_DENIED|"},
		{"missing under junction", filepath.Join(link, "missing"), 6, "MCPERR|SYMLINK_WRITE_DENIED|"},
		{"missing under nested", filepath.Join(nested, "missing"), 6, "MCPERR|SYMLINK_WRITE_DENIED|"},
		{"missing normal", filepath.Join(root, "missing"), 0, "exists=0"},
		{"missing normal parents", filepath.Join(root, "missing", "new.txt"), 0, "parent_exists=0"},
	} {
		t.Run("probe "+tc.name, func(t *testing.T) {
			out, diag, code := run(windowsProbePathScript(tc.path))
			if code != tc.code || !strings.Contains(out, tc.mustHave) {
				t.Fatalf("exit %d want %d / %q: %q %s", code, tc.code, tc.mustHave, out, diag)
			}
			if tc.name == "valid file" && !strings.Contains(out, fmt.Sprintf("sha256=%x", sha256.Sum256([]byte("fixture only")))) {
				t.Fatalf("valid file hash mismatch: %q", out)
			}
			if code == 6 && (strings.Contains(out, "sha256=") || strings.Contains(out, "canonical_b64=")) {
				t.Fatalf("metadata escaped denial: %q", out)
			}
		})
	}
}
