package remote

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"mcp-gateway-adapter/internal/registry"
)

func TestWindowsTaskArgumentEncoding(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"", `""`}, {"plain", `"plain"`}, {"two words", `"two words"`}, {`a"b`, `"a\"b"`}, {`a\"b`, `"a\\\"b"`}, {`C:\path\`, `"C:\path\\"`}, {`a\b`, `"a\b"`}, {"%PATH% & | ^ !", `"%PATH% & | ^ !"`},
	} {
		var b strings.Builder
		appendWindowsArgument(&b, tc.input)
		if b.String() != tc.want {
			t.Errorf("encode %q: got=%q want=%q", tc.input, b.String(), tc.want)
		}
	}
	target := registry.Target{Platform: "windows"}
	for _, exe := range []string{"", " ", `"fixture.exe"`, "fixture.CMD", `C:\fixture.bat`, "build.ps1"} {
		if _, _, err := PrepareTaskCommand(target, []string{exe}, `C:\fixture`); err == nil {
			t.Errorf("unsupported executable %q accepted", exe)
		}
	}
	cmd, cwd, err := PrepareTaskCommand(registry.Target{Platform: "linux"}, []string{"echo", "two words", "a'b"}, "/fixture")
	if err != nil || cmd != "'echo' 'two words' 'a'\"'\"'b'" || cwd != "/fixture" {
		t.Errorf("POSIX changed: command=%q cwd=%q err=%v", cmd, cwd, err)
	}
}

type windowsTaskFixtureOutput struct {
	Args []string
	CWD  string
}

func TestWindowsTaskArgvHelper(t *testing.T) {
	if os.Getenv("MCP_TASK_ARGV_FIXTURE") != "1" {
		return
	}
	for i, arg := range os.Args {
		if arg == "--" && i+1 < len(os.Args) {
			code := 0
			if os.Args[i+1] == "nonzero" {
				code = 7
			}
			cwd, err := os.Getwd()
			if err != nil {
				panic(err)
			}
			raw, err := json.Marshal(windowsTaskFixtureOutput{Args: os.Args[i+2:], CWD: cwd})
			if err != nil {
				panic(err)
			}
			fmt.Println(string(raw))
			fmt.Fprintln(os.Stderr, "fixture stderr")
			os.Exit(code)
		}
	}
	os.Exit(99)
}

// Native Windows verifies the actual child process sees the intended argv,
// working directory and exit status. Keep stdout/stderr separate like SSH.
func TestWindowsTaskArgvWithNativePowerShell(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("native Windows fixture requires PowerShell")
	}
	root := filepath.Join(t.TempDir(), "project with space's")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	src, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(root, "fixture helper.exe")
	out, err := os.Create(dest)
	if err != nil {
		in.Close()
		t.Fatal(err)
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	in.Close()
	if copyErr != nil || closeErr != nil {
		t.Fatalf("copy: %v %v", copyErr, closeErr)
	}
	t.Setenv("MCP_TASK_ARGV_FIXTURE", "1")
	t.Setenv("PATH", root+string(os.PathListSeparator)+os.Getenv("PATH"))
	run := func(command string) ([]byte, string, int) {
		args := strings.Fields(command)
		cmd := exec.Command(args[0], args[1:]...)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		got, err := cmd.Output()
		if err == nil {
			return got, stderr.String(), 0
		}
		if code, ok := err.(*exec.ExitError); ok {
			return got, stderr.String(), code.ExitCode()
		}
		t.Fatalf("launch PowerShell: %v", err)
		return nil, "", -1
	}
	// Demonstrate the old POSIX-quoted command through cmd.exe is not a
	// working invocation of this native fixture (no unsafe input needed).
	oldArgs := []string{dest, "-test.run=^TestWindowsTaskArgvHelper$", "--", "zero", "plain"}
	var oldParts []string
	for _, arg := range oldArgs {
		oldParts = append(oldParts, shellQuote(arg))
	}
	legacy := buildPowerShellCommand("$ErrorActionPreference='Stop';Set-Location -LiteralPath " + powerShellQuote(root) + ";$cmd=" + powerShellQuote(strings.Join(oldParts, " ")) + ";& cmd.exe /d /s /c $cmd; exit $LASTEXITCODE")
	prior, _, code := run(legacy)
	if code == 0 && json.Valid(bytes.TrimSpace(prior)) {
		t.Fatal("legacy fixture unexpectedly succeeded")
	}
	inputs := []string{"plain", "two words", "tab\tspace", `apostrophe's`, `quote"tail\`, `C:\path with space\`, `literal & | < > ^ %PATH% ! $() ;`, "こんにちは😀", "line\nnext"}
	for _, tc := range []struct {
		name, exe, status string
		code              int
	}{
		{"absolute", dest, "zero", 0}, {"nonzero", dest, "nonzero", 7}, {"PATH name", "fixture helper.exe", "zero", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			argv := append([]string{tc.exe, "-test.run=^TestWindowsTaskArgvHelper$", "--", tc.status}, inputs...)
			command, cwd, err := PrepareTaskCommand(registry.Target{Platform: "windows"}, argv, root)
			if err != nil || cwd != "" {
				t.Fatalf("prepare: %q %v", cwd, err)
			}
			output, stderr, code := run(command)
			if code != tc.code || !strings.Contains(stderr, "fixture stderr") {
				t.Fatalf("exit=%d want=%d; stderr=%s stdout=%s", code, tc.code, stderr, output)
			}
			var result windowsTaskFixtureOutput
			if err := json.Unmarshal(bytes.TrimSpace(output), &result); err != nil {
				t.Fatalf("stdout=%q err=%v", output, err)
			}
			expectedInfo, err := os.Stat(root)
			if err != nil {
				t.Fatal(err)
			}
			actualInfo, err := os.Stat(result.CWD)
			if err != nil || !os.SameFile(expectedInfo, actualInfo) || !reflect.DeepEqual(result.Args, inputs) {
				t.Fatalf("child received incorrect argv/cwd: %+v %v", result, err)
			}
		})
	}
}

func BenchmarkWindowsTaskPreparation(b *testing.B) {
	target := registry.Target{Platform: "windows"}
	cwd := `C:\fixture root`
	for _, n := range []int{3, 200} {
		argv := []string{"fixture.exe"}
		for len(argv) < n {
			argv = append(argv, `two words\"trailing\`)
		}
		legacy := func() string {
			quoted := make([]string, len(argv))
			for i, arg := range argv {
				quoted[i] = shellQuote(arg)
			}
			return buildPowerShellCommand("$ErrorActionPreference='Stop';Set-Location -LiteralPath " + powerShellQuote(cwd) + ";$cmd=" + powerShellQuote(strings.Join(quoted, " ")) + ";& cmd.exe /d /s /c $cmd; exit $LASTEXITCODE")
		}
		b.Run(fmt.Sprintf("%d/legacy", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if len(legacy()) == 0 {
					b.Fatal("legacy empty")
				}
			}
		})
		b.Run(fmt.Sprintf("%d/native", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				cmd, _, err := PrepareTaskCommand(target, argv, cwd)
				if err != nil || cmd == "" {
					b.Fatal(err)
				}
			}
		})
		cmd, _, err := PrepareTaskCommand(target, argv, cwd)
		if err != nil {
			b.Fatal(err)
		}
		b.Logf("encoded command bytes n=%d legacy=%d native=%d", n, len(legacy()), len(cmd))
	}
}
