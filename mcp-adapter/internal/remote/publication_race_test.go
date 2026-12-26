package remote

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Inject a real competing destination at the final tool invocation, after
// the remote shell's existence check. No scheduling-dependent sleeps.
func TestCopyMoveNeverClobberLateDestination(t *testing.T) {
	for _, move := range []bool{false, true} {
		for _, kind := range []string{"file", "directory", "directory-link", "file-link"} {
			t.Run(fmt.Sprintf("%v/%s", move, kind), func(t *testing.T) {
				transport := localSSHShim(t)
				root := t.TempDir()
				outside := t.TempDir()
				bin := t.TempDir()
				src, dst := filepath.Join(root, "source.txt"), filepath.Join(root, "destination")
				outsideFile := filepath.Join(outside, "outside.txt")
				if err := os.WriteFile(src, []byte("source"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(outsideFile, []byte("operator"), 0600); err != nil {
					t.Fatal(err)
				}
				name := "cp"
				if move {
					name = "mv"
				}
				real, err := exec.LookPath(name)
				if err != nil {
					t.Fatal(err)
				}
				inject := ""
				switch kind {
				case "file":
					inject = "printf operator > " + shellQuote(dst)
				case "directory":
					inject = "mkdir -- " + shellQuote(dst)
				case "directory-link":
					inject = "ln -s -- " + shellQuote(outside) + " " + shellQuote(dst)
				case "file-link":
					inject = "ln -s -- " + shellQuote(outsideFile) + " " + shellQuote(dst)
				}
				script := "#!/bin/sh\n" + inject + " || exit 97\nexec " + shellQuote(real) + " \"$@\"\n"
				if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0700); err != nil {
					t.Fatal(err)
				}
				t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
				err = transport.CopyMovePath(context.Background(), localTarget(), src, dst, move, 5*time.Second)
				if ErrorCode(err) != "FILE_ALREADY_EXISTS" {
					t.Errorf("late %s returned %v; expected collision", kind, err)
				}
				if got, err := os.ReadFile(src); err != nil || string(got) != "source" {
					t.Errorf("source changed %q %v", got, err)
				}
				if got, err := os.ReadFile(outsideFile); err != nil || string(got) != "operator" {
					t.Errorf("outside file changed %q %v", got, err)
				}
				entries, err := os.ReadDir(outside)
				if err != nil || len(entries) != 1 {
					t.Errorf("outside directory changed %v %v", entries, err)
				}
				if entries, err := os.ReadDir(root); err != nil || len(entries) != 2 {
					t.Errorf("unexpected residual stage: %v %v", entries, err)
				}
				switch kind {
				case "file":
					if got, err := os.ReadFile(dst); err != nil || string(got) != "operator" {
						t.Errorf("competing file changed %q %v", got, err)
					}
				case "directory":
					if entries, err := os.ReadDir(dst); err != nil || len(entries) != 0 {
						t.Errorf("competing directory changed %v %v", entries, err)
					}
				default:
					if info, err := os.Lstat(dst); err != nil || info.Mode()&os.ModeSymlink == 0 {
						t.Errorf("competing link changed %v %v", info, err)
					}
				}
			})
		}
	}
}

func TestAtomicWriteNeverTreatsLateDirectoryAsContainer(t *testing.T) {
	for _, create := range []bool{true, false} {
		for _, kind := range []string{"directory", "directory-link"} {
			t.Run(fmt.Sprintf("%v/%s", create, kind), func(t *testing.T) {
				transport := localSSHShim(t)
				root, outside, bin := t.TempDir(), t.TempDir(), t.TempDir()
				dst, saved := filepath.Join(root, "destination"), filepath.Join(root, "saved-original")
				expected := ""
				inject := ""
				real, err := exec.LookPath("mv")
				if err != nil {
					t.Fatal(err)
				}
				if !create {
					if err := os.WriteFile(dst, []byte("operator"), 0600); err != nil {
						t.Fatal(err)
					}
					expected = fmt.Sprintf("%x", sha256.Sum256([]byte("operator")))
					inject = shellQuote(real) + " -- " + shellQuote(dst) + " " + shellQuote(saved) + " || exit 97\n"
				}
				if kind == "directory" {
					inject += "mkdir -- " + shellQuote(dst)
				} else {
					inject += "ln -s -- " + shellQuote(outside) + " " + shellQuote(dst)
				}
				if err := os.WriteFile(filepath.Join(bin, "mv"), []byte("#!/bin/sh\n"+inject+" || exit 97\nexec "+shellQuote(real)+" \"$@\"\n"), 0700); err != nil {
					t.Fatal(err)
				}
				t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
				got, err := transport.WriteFileAtomic(context.Background(), localTarget(), dst, []byte("source"), create, expected, 1024, 5*time.Second)
				if !create && kind == "directory-link" && err == nil {
					// Exact-path rename may replace the late symlink itself.
					// It must never follow that link or report a nested file.
					info, statErr := os.Lstat(dst)
					data, readErr := os.ReadFile(dst)
					if !got.Atomic || statErr != nil || !info.Mode().IsRegular() || readErr != nil || string(data) != "source" {
						t.Errorf("false exact overwrite %+v %v %q %v", got, statErr, data, readErr)
					}
				} else if err == nil || got != (AtomicWriteResult{}) {
					t.Errorf("published into late container %+v %v", got, err)
				}
				where := dst
				if kind == "directory-link" {
					where = outside
				}
				if entries, err := os.ReadDir(where); err != nil || len(entries) != 0 {
					t.Errorf("late container changed %v %v", entries, err)
				}
				if !create {
					if got, err := os.ReadFile(saved); err != nil || string(got) != "operator" {
						t.Errorf("saved original %q %v", got, err)
					}
				}
			})
		}
	}
}

func TestCopyMoveExactDestinationAndSkipStatus(t *testing.T) {
	transport := localSSHShim(t)
	root := t.TempDir()
	ctx := context.Background()
	src, copyPath, movePath := filepath.Join(root, "source"), filepath.Join(root, "copy.txt"), filepath.Join(root, "move.txt")
	if err := os.WriteFile(src, []byte("fixture"), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(src, 0640); err != nil {
		t.Fatal(err)
	}
	if err := transport.CopyMovePath(ctx, localTarget(), src, copyPath, false, time.Second); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(copyPath); err != nil || string(data) != "fixture" {
		t.Fatalf("copy %q %v", data, err)
	}
	if info, err := os.Stat(copyPath); err != nil || info.Mode().Perm() != 0640 {
		t.Fatalf("copy mode %v %v", info, err)
	}
	if err := transport.CopyMovePath(ctx, localTarget(), src, movePath, true, time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(src); !os.IsNotExist(err) {
		t.Fatalf("source remains: %v", err)
	}
	if data, err := os.ReadFile(movePath); err != nil || string(data) != "fixture" {
		t.Fatalf("move %q %v", data, err)
	}
	// Old GNU mv reports a skipped no-clobber operation as exit 0.
	// Also simulate exit 0 with no destination to prove positive observation.
	for _, collision := range []bool{true, false} {
		bin := t.TempDir()
		dst := filepath.Join(t.TempDir(), "late")
		script := "#!/bin/sh\n"
		if collision {
			script += "printf operator > " + shellQuote(dst) + "\n"
		}
		script += "exit 0\n"
		if err := os.WriteFile(filepath.Join(bin, "mv"), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		err := transport.CopyMovePath(ctx, localTarget(), movePath, dst, true, time.Second)
		if err == nil || (collision && ErrorCode(err) != "FILE_ALREADY_EXISTS") {
			t.Errorf("false move success/collision %v", err)
		}
		if data, err := os.ReadFile(movePath); err != nil || string(data) != "fixture" {
			t.Fatalf("source %q %v", data, err)
		}
	}
}

func TestWindowsPublicationWithNativePowerShell(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("native Windows fixture")
	}
	run := func(script string) CommandResult {
		args := strings.Fields(buildPowerShellCommand(script))
		cmd := exec.Command(args[0], args[1:]...)
		var diagnostics bytes.Buffer
		cmd.Stderr = &diagnostics
		out, err := cmd.Output()
		if err == nil {
			return CommandResult{Stdout: string(out), Stderr: diagnostics.String()}
		}
		if exit, ok := err.(*exec.ExitError); ok {
			return CommandResult{ExitCode: exit.ExitCode(), Stdout: string(out), Stderr: diagnostics.String()}
		}
		t.Fatalf("PowerShell unavailable: %v", err)
		return CommandResult{}
	}
	for _, move := range []string{"0", "1"} {
		for _, kind := range []string{"normal", "file", "directory"} {
			root := t.TempDir()
			src, dst := filepath.Join(root, "source.txt"), filepath.Join(root, "destination")
			if err := os.WriteFile(src, []byte("fixture"), 0600); err != nil {
				t.Fatal(err)
			}
			script := windowsCopyMoveScript(src, dst, move)
			if kind != "normal" {
				// Native .NET Copy(false) and Move must refuse a competing exact
				// destination even when an earlier Test-Path reported absent.
				inject := "[IO.File]::WriteAllText($fixtureDst,'operator')"
				if kind == "directory" {
					inject = "[IO.Directory]::CreateDirectory($fixtureDst)|Out-Null"
				}
				script = "Import-Module Microsoft.PowerShell.Management -ErrorAction Stop;Import-Module Microsoft.PowerShell.Utility -ErrorAction Stop;$fixtureDst=" + powerShellQuote(dst) + ";" +
					"function Invoke-FixtureTestPath {param($LiteralPath);if($LiteralPath -eq $fixtureDst){" + inject + ";return $false};Microsoft.PowerShell.Management\\Test-Path -LiteralPath $LiteralPath};Set-Alias -Name Test-Path -Value Invoke-FixtureTestPath -ErrorAction Stop;" + script
			}
			result := run(script)
			if kind == "normal" {
				if !result.OK() {
					t.Fatalf("normal operation %+v", result)
				}
				if b, err := os.ReadFile(dst); err != nil || string(b) != "fixture" {
					t.Fatalf("normal destination %q %v", b, err)
				}
				if move == "1" {
					if _, err := os.Stat(src); !os.IsNotExist(err) {
						t.Fatalf("move source remains %v", err)
					}
				} else if b, err := os.ReadFile(src); err != nil || string(b) != "fixture" {
					t.Fatalf("copy source %q %v", b, err)
				}
			} else {
				if result.OK() {
					t.Fatalf("late %s was accepted %+v", kind, result)
				}
				if b, err := os.ReadFile(src); err != nil || string(b) != "fixture" {
					t.Fatalf("late collision changed source %q %v", b, err)
				}
				if kind == "file" {
					if b, err := os.ReadFile(dst); err != nil || string(b) != "operator" {
						t.Fatalf("late file %q %v", b, err)
					}
				} else if es, err := os.ReadDir(dst); err != nil || len(es) != 0 {
					t.Fatalf("late directory %v %v", es, err)
				}
			}
		}
	}
}
