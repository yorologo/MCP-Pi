package remote

import (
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
	"unicode/utf8"

	"mcp-gateway-adapter/internal/registry"
)

func TestBuildSSHArgsUsesRegistryAuthoritativeEndpoint(t *testing.T) {
	transport := &SSHTransport{IdentityFile: "/tmp/test-key"}
	target := registry.Target{
		ID:       "target-a",
		Host:     "10.0.0.2",
		Port:     2222,
		User:     "pi",
		SSHAlias: "target-alias",
	}

	args, err := transport.buildSSHArgs(target, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, "\n")
	for _, want := range []string{
		"BatchMode=yes",
		"ConnectTimeout=10",
		"StrictHostKeyChecking=yes",
		"IdentitiesOnly=yes",
		"IdentityFile=/tmp/test-key",
		"User=pi",
		"HostName=10.0.0.2",
		"Port=2222",
		"HostKeyAlias=target-a",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("ssh args missing %q: %v", want, args)
		}
	}
	if got := args[len(args)-1]; got != "target-alias" {
		t.Fatalf("destination=%q want=target-alias", got)
	}
	if len(args) < 2 || args[len(args)-2] != "--" {
		t.Fatalf("ssh destination must be separated from options with --: %v", args)
	}
}

func TestBuildSSHArgsFallsBackToHostAndFailsClosed(t *testing.T) {
	transport := &SSHTransport{IdentityFile: "/tmp/test-key"}

	args, err := transport.buildSSHArgs(registry.Target{
		ID:   "t",
		Host: "192.0.2.10",
		Port: 22,
		User: "user",
	}, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got := args[len(args)-1]; got != "192.0.2.10" {
		t.Fatalf("destination=%q want host", got)
	}
	if !strings.Contains(strings.Join(args, "\n"), "ConnectTimeout=2") {
		t.Fatalf("connect timeout not bounded to request: %v", args)
	}

	args, err = transport.buildSSHArgs(registry.Target{
		ID: "t", Host: "192.0.2.10", Port: 22, User: "user",
	}, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(args, "\n"), "ConnectTimeout=9") {
		t.Fatalf("normal probe must leave process timeout margin: %v", args)
	}

	if _, err := transport.buildSSHArgs(registry.Target{Host: "192.0.2.10"}, 10*time.Second); ErrorCode(err) != "SSH_FAILED" {
		t.Fatalf("missing user err=%v code=%q", err, ErrorCode(err))
	}
	if _, err := transport.buildSSHArgs(registry.Target{User: "user"}, 10*time.Second); ErrorCode(err) != "SSH_FAILED" {
		t.Fatalf("missing endpoint err=%v code=%q", err, ErrorCode(err))
	}
}

func TestRunCommandHonorsContextAndDoesNotNeedNetworkForValidation(t *testing.T) {
	transport := &SSHTransport{
		SSHBinary:      "/definitely/not/a/real/ssh",
		IdentityFile:   "/tmp/test-key",
		MaxOutputBytes: 1024,
		DefaultTimeout: time.Second,
	}
	_, err := transport.RunCommand(
		context.Background(),
		registry.Target{ID: "t", Host: "192.0.2.10", Port: 22, User: "user"},
		"hostname",
		CommandOptions{Timeout: time.Second},
	)
	if ErrorCode(err) != "SSH_FAILED" {
		t.Fatalf("err=%v code=%q", err, ErrorCode(err))
	}
}

func privilegedSSHShim(t *testing.T, allowRoot bool) *SSHTransport {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX SSH shim is not available on Windows")
	}
	shim := filepath.Join(t.TempDir(), "ssh-priv-shim")
	rootAction := "exit 255"
	if allowRoot {
		rootAction = "printf '0\\n'; exit 0"
	}
	script := "#!/bin/sh\n" +
		"user=\"\"\n" +
		"last=\"\"\n" +
		"for arg\n" +
		"do\n" +
		"  case \"$arg\" in User=*) user=$(printf '%s' \"$arg\" | cut -d= -f2-) ;; esac\n" +
		"  last=\"$arg\"\n" +
		"done\n" +
		"if [ \"$user\" = \"root\" ]; then " + rootAction + "; fi\n" +
		"exec sh -c \"$last\"\n"
	if err := os.WriteFile(shim, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	return &SSHTransport{
		SSHBinary:      shim,
		IdentityFile:   "/tmp/test-key",
		MaxOutputBytes: defaultMaxOutput,
		DefaultTimeout: 10 * time.Second,
	}
}

func TestProbeFactsVerifiesConfiguredPrivilegedSSHUser(t *testing.T) {
	transport := privilegedSSHShim(t, true)
	target := localTarget()
	target.PrivilegeUser = "root"

	facts, err := transport.ProbeFacts(context.Background(), target, false, true, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	privilege, ok := facts["privilege"].(map[string]any)
	if !ok {
		t.Fatalf("privilege facts missing: %#v", facts)
	}
	if got := privilege["backend"]; got != "privileged-ssh" {
		t.Fatalf("backend=%v want=privileged-ssh", got)
	}
	if got := privilege["backend_ready"]; got != true {
		t.Fatalf("backend_ready=%v want=true", got)
	}
	if got := privilege["maximum_level"]; got != "root" {
		t.Fatalf("maximum_level=%v want=root", got)
	}
}

func TestProbeFactsFailsClosedWhenConfiguredPrivilegedSSHUserCannotAuthenticate(t *testing.T) {
	transport := privilegedSSHShim(t, false)
	target := localTarget()
	target.PrivilegeUser = "root"

	facts, err := transport.ProbeFacts(context.Background(), target, false, true, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	privilege, ok := facts["privilege"].(map[string]any)
	if !ok {
		t.Fatalf("privilege facts missing: %#v", facts)
	}
	if got := privilege["backend"]; got != "privileged-ssh" {
		t.Fatalf("backend=%v want=privileged-ssh", got)
	}
	if got := privilege["backend_ready"]; got != false {
		t.Fatalf("backend_ready=%v want=false", got)
	}
	if reason, _ := privilege["backend_reason"].(string); !strings.Contains(reason, "could not be verified") {
		t.Fatalf("backend_reason=%q", reason)
	}
}

func TestProbeFactsBoundsSlowShizukuReadinessWithoutDroppingGuard(t *testing.T) {
	dir := t.TempDir()
	rish := filepath.Join(dir, "rish")
	if err := os.WriteFile(rish, []byte("#!/bin/sh\nsleep 10\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("TERMUX_VERSION", "test")

	transport := localSSHShim(t)
	start := time.Now()
	facts, err := transport.ProbeFacts(context.Background(), localTarget(), false, true, 8*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed >= 5*time.Second {
		t.Fatalf("slow Shizuku readiness blocked facts probe for %s", elapsed)
	}
	privilege, ok := facts["privilege"].(map[string]any)
	if !ok {
		t.Fatalf("privilege facts missing: %#v", facts)
	}
	if got := privilege["backend"]; got != "shizuku" {
		t.Fatalf("backend=%v want=shizuku", got)
	}
	if got := privilege["backend_ready"]; got != false {
		t.Fatalf("backend_ready=%v want=false", got)
	}
	if got := privilege["shell_can_elevate"]; got != true {
		t.Fatalf("shell_can_elevate=%v want=true", got)
	}
	if got := privilege["independent_elevator"]; got != "shizuku" {
		t.Fatalf("independent_elevator=%v want=shizuku", got)
	}
}

func TestProbeFactsVerifiesResponsiveShizukuUID(t *testing.T) {
	dir := t.TempDir()
	rish := filepath.Join(dir, "rish")
	if err := os.WriteFile(rish, []byte("#!/bin/sh\nprintf '2000\\n'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("TERMUX_VERSION", "test")

	transport := localSSHShim(t)
	facts, err := transport.ProbeFacts(context.Background(), localTarget(), false, true, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	privilege, ok := facts["privilege"].(map[string]any)
	if !ok {
		t.Fatalf("privilege facts missing: %#v", facts)
	}
	if got := privilege["backend"]; got != "shizuku" {
		t.Fatalf("backend=%v want=shizuku", got)
	}
	if got := privilege["backend_ready"]; got != true {
		t.Fatalf("backend_ready=%v want=true", got)
	}
	if got := privilege["maximum_level"]; got != "android_shell" {
		t.Fatalf("maximum_level=%v want=android_shell", got)
	}
}

func TestProbeFactsRetriesTransientEmptyShizukuUID(t *testing.T) {
	dir := t.TempDir()
	rish := filepath.Join(dir, "rish")
	counter := filepath.Join(dir, "rish-count")
	script := fmt.Sprintf(
		"#!/bin/sh\n"+
			"n=0\n"+
			"[ ! -f %q ] || n=$(cat %q)\n"+
			"n=$((n+1))\n"+
			"printf '%%s\\n' \"$n\" > %q\n"+
			"if [ \"$n\" -ge 2 ]; then printf '2000\\n'; fi\n",
		counter, counter, counter,
	)
	if err := os.WriteFile(rish, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("TERMUX_VERSION", "test")

	transport := localSSHShim(t)
	facts, err := transport.ProbeFacts(context.Background(), localTarget(), false, true, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	privilege, ok := facts["privilege"].(map[string]any)
	if !ok {
		t.Fatalf("privilege facts missing: %#v", facts)
	}
	if got := privilege["backend_ready"]; got != true {
		t.Fatalf("backend_ready=%v want=true", got)
	}
	if got := privilege["maximum_level"]; got != "android_shell" {
		t.Fatalf("maximum_level=%v want=android_shell", got)
	}
	data, err := os.ReadFile(counter)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(data)); got != "2" {
		t.Fatalf("rish attempts=%q want=2", got)
	}
}

func localSSHShim(t *testing.T) *SSHTransport {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX SSH shim is not available on Windows")
	}
	shim := filepath.Join(t.TempDir(), "ssh-shim")
	script := "#!/bin/sh\nfor last\ndo\n  :\ndone\nexec sh -c \"$last\"\n"
	if err := os.WriteFile(shim, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	return &SSHTransport{
		SSHBinary:      shim,
		IdentityFile:   "/tmp/test-key",
		MaxOutputBytes: defaultMaxOutput,
		DefaultTimeout: 10 * time.Second,
	}
}

func localTarget() registry.Target {
	return registry.Target{ID: "local-test", Host: "127.0.0.1", Port: 22, User: "tester", Platform: "linux"}
}

func generatedWindowsScriptsForTest() map[string]string {
	return map[string]string{
		"path_probe":      windowsProbePathScript("C:\\Users\\Example\\project\\new.txt"),
		"search":          windowsSearchScript(`C:\fixture`, `C:\fixture\sub`, "needle", false, 100),
		"canonical_probe": windowsResolveCanonicalPathScript("C:\\Users\\Example\\project"),
		"privilege_probe": windowsPrivilegeProbeScript("1"),
		"facts_probe":     windowsFactsProbeScript("1"),
	}
}

func TestGeneratedWindowsScriptsHaveBalancedBlocks(t *testing.T) {
	for name, script := range generatedWindowsScriptsForTest() {
		t.Run(name, func(t *testing.T) {
			depth := 0
			inSingleQuote := false
			for i := 0; i < len(script); i++ {
				switch script[i] {
				case '\'':
					if inSingleQuote && i+1 < len(script) && script[i+1] == '\'' {
						i++
						continue
					}
					inSingleQuote = !inSingleQuote
				case '{':
					if !inSingleQuote {
						depth++
					}
				case '}':
					if !inSingleQuote {
						depth--
						if depth < 0 {
							t.Fatal("PowerShell script closes a block before opening it")
						}
					}
				}
			}
			if inSingleQuote {
				t.Fatal("PowerShell script has an unterminated single-quoted string")
			}
			if depth != 0 {
				t.Fatalf("PowerShell script block depth=%d want=0", depth)
			}
		})
	}
}

func TestGeneratedWindowsScriptsParseWithNativePowerShell(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("native PowerShell parser is validated on the Windows CI runner")
	}
	parser := "$src=[Console]::In.ReadToEnd();$tokens=$null;$errors=$null;$null=[System.Management.Automation.Language.Parser]::ParseInput($src,[ref]$tokens,[ref]$errors);if($errors.Count -gt 0){$errors | ForEach-Object {$_.Message} | Write-Error;exit 1}"
	for name, script := range generatedWindowsScriptsForTest() {
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command("powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", parser)
			cmd.Stdin = strings.NewReader(script)
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("generated PowerShell does not parse: %v\n%s", err, output)
			}
		})
	}
}

func TestStructuredRemoteErrorPreservesPermissionDenied(t *testing.T) {
	err := structuredRemoteError(CommandResult{
		ExitCode: 25,
		Stdout:   "MCPERR|PERMISSION_DENIED|Access denied to path\n",
	}, "fallback")
	if ErrorCode(err) != "PERMISSION_DENIED" {
		t.Fatalf("error code=%q want PERMISSION_DENIED: %v", ErrorCode(err), err)
	}
}

func TestProbePrivilegeIsFocused(t *testing.T) {
	transport := localSSHShim(t)
	facts, err := transport.ProbePrivilege(context.Background(), localTarget(), false, false, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if facts["probe_status"] != "ok" {
		t.Fatalf("probe_status=%v facts=%#v", facts["probe_status"], facts)
	}
	if _, exists := facts["ram_mb"]; exists {
		t.Fatal("focused privilege probe unexpectedly returned full inventory field ram_mb")
	}
	if _, exists := facts["runtimes"]; exists {
		t.Fatal("focused privilege probe unexpectedly returned full inventory field runtimes")
	}
	privilege, ok := facts["privilege"].(map[string]any)
	if !ok || privilege == nil || privilege["current_level"] == "" {
		t.Fatalf("focused privilege state missing: %#v", facts)
	}
}

func TestStructuredMutationHelpersFailClosedOnSymlinkEscapes(t *testing.T) {
	transport := localSSHShim(t)
	root := filepath.Join(t.TempDir(), "project")
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.MkdirAll(filepath.Join(root, "safe"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "safe", "escape")); err != nil {
		t.Fatal(err)
	}
	_, err := transport.ResolveSafeDestination(
		context.Background(), localTarget(), root, filepath.Join(root, "safe", "escape", "new.txt"), false, 5*time.Second,
	)
	if ErrorCode(err) != "SYMLINK_WRITE_DENIED" {
		t.Fatalf("nested symlink err=%v code=%q", err, ErrorCode(err))
	}

	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link.txt")
	if err := os.Symlink(secret, link); err != nil {
		t.Fatal(err)
	}
	_, err = transport.ResolveSafeDestination(
		context.Background(), localTarget(), root, link, false, 5*time.Second,
	)
	if ErrorCode(err) != "SYMLINK_WRITE_DENIED" {
		t.Fatalf("destination symlink err=%v code=%q", err, ErrorCode(err))
	}
}

func TestWriteFileAtomicHelperEnforcesCreateAndSHA(t *testing.T) {
	transport := localSSHShim(t)
	root := t.TempDir()
	dest := filepath.Join(root, "file.txt")

	created, err := transport.WriteFileAtomic(
		context.Background(), localTarget(), dest, []byte("hello"), true, "", 1024, 5*time.Second,
	)
	if err != nil {
		t.Fatal(err)
	}
	if !created.Created || !created.Atomic || created.BytesWritten != 5 {
		t.Fatalf("create result=%+v", created)
	}
	if data, err := os.ReadFile(dest); err != nil || string(data) != "hello" {
		t.Fatalf("created file data=%q err=%v", data, err)
	}

	_, err = transport.WriteFileAtomic(
		context.Background(), localTarget(), dest, []byte("changed"), false, "", 1024, 5*time.Second,
	)
	if ErrorCode(err) != "WRITE_CONFLICT" {
		t.Fatalf("missing sha err=%v code=%q", err, ErrorCode(err))
	}

	sum := sha256.Sum256([]byte("hello"))
	overwritten, err := transport.WriteFileAtomic(
		context.Background(), localTarget(), dest, []byte("changed"), false, fmt.Sprintf("%x", sum), 1024, 5*time.Second,
	)
	if err != nil {
		t.Fatal(err)
	}
	if overwritten.Created || !overwritten.Atomic || overwritten.BytesWritten != len("changed") {
		t.Fatalf("overwrite result=%+v", overwritten)
	}
	if data, err := os.ReadFile(dest); err != nil || string(data) != "changed" {
		t.Fatalf("overwritten file data=%q err=%v", data, err)
	}
}

// Structured read operations must not return a successful partial result when
// the SSH capture limit is reached. A partial git status is especially unsafe
// because an agent can mistakenly conclude the worktree has no other changes.
func TestStructuredReadsRejectTruncatedSSHOutput(t *testing.T) {
	transport := localSSHShim(t)
	target := localTarget()
	ctx := context.Background()
	root := t.TempDir()
	if output, err := exec.Command("git", "-C", root, "init", "-q").CombinedOutput(); err != nil {
		t.Fatalf("initialize fixture: %v: %s", err, output)
	}
	file := filepath.Join(root, "long-untracked-name-for-capture-limit.txt")
	if err := os.WriteFile(file, []byte("needle "+strings.Repeat("x", 256)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		cap  int
		read func() error
	}{
		{"canonical path", 16, func() error { _, err := transport.ResolveCanonicalPath(ctx, target, file, time.Second); return err }},
		{"directory", 16, func() error { _, err := transport.ListDirectory(ctx, target, root, 200, time.Second); return err }},
		{"file stat", 13, func() error { _, err := transport.FileStat(ctx, target, file, time.Second); return err }},
		{"git status", 16, func() error { _, err := transport.GitStatus(ctx, target, root, time.Second); return err }},
		{"search", 16, func() error {
			_, err := transport.Search(ctx, target, root, root, "needle", false, 100, time.Second)
			return err
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			transport.MaxOutputBytes = defaultMaxOutput
			if err := tc.read(); err != nil {
				t.Fatalf("complete output failed: %v", err)
			}
			transport.MaxOutputBytes = tc.cap
			if err := tc.read(); ErrorCode(err) != "SSH_FAILED" || !strings.Contains(err.Error(), "output was truncated") {
				t.Fatalf("truncated output accepted or not identified: %v", err)
			}
		})
	}
}

func TestReadFileRejectsFailedRemoteEncoder(t *testing.T) {
	transport := localSSHShim(t)
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "fixture.txt")
	if err := os.WriteFile(file, []byte("complete text"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := transport.ReadFile(ctx, localTarget(), file, 1024, time.Second); err != nil || got != "complete text" {
		t.Fatalf("normal read = %q, %v", got, err)
	}
	// Exercise the default size boundary with multibyte UTF-8 and no line wraps.
	const limit = 1048576
	large := strings.Repeat("á", limit/2)
	largeFile := filepath.Join(t.TempDir(), "large.txt")
	if err := os.WriteFile(largeFile, []byte(large), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := transport.ReadFile(ctx, localTarget(), largeFile, limit, 5*time.Second); err != nil || got != large {
		t.Fatalf("boundary read length=%d, error=%v", len(got), err)
	}
	if got, err := transport.ReadFile(ctx, localTarget(), largeFile, limit-1, 5*time.Second); ErrorCode(err) != "FILE_TOO_LARGE" || got != "" {
		t.Fatalf("oversize read length=%d, error=%v", len(got), err)
	}

	// Simulate an encoder that writes a syntactically valid prefix before an
	// I/O error. POSIX pipeline status must not turn that into a successful read.
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "base64"), []byte("#!/bin/sh\nprintf YWJj\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	if got, err := transport.ReadFile(ctx, localTarget(), file, 1024, time.Second); ErrorCode(err) != "SSH_FAILED" || got != "" {
		t.Fatalf("failed encoder returned %q, %v; want SSH_FAILED and no partial payload", got, err)
	}
	// A successful encoder exit cannot override an exhausted capture budget.
	encoder := fmt.Sprintf("#!/bin/sh\nhead -c %d /dev/zero | tr '\\000' Y\n", defaultMaxOutput+4)
	if err := os.WriteFile(filepath.Join(bin, "base64"), []byte(encoder), 0700); err != nil {
		t.Fatal(err)
	}
	if got, err := transport.ReadFile(ctx, localTarget(), file, 1024, time.Second); ErrorCode(err) != "SSH_FAILED" || !strings.Contains(err.Error(), "output was truncated") || got != "" {
		t.Fatalf("truncated read length=%d, error=%v", len(got), err)
	}
}

func TestProbePathReturnsBoundedMetadataForRegularFiles(t *testing.T) {
	transport := localSSHShim(t)
	ctx := context.Background()
	root := t.TempDir()
	// Capture the full simulated remote response before the transport's cap, so
	// the regression measures transferred bytes, not only the retained buffer.
	output := filepath.Join(t.TempDir(), "remote-output")
	t.Setenv("MCP_TEST_PROBE_OUTPUT", output)
	shim := "#!/bin/sh\nfor last; do :; done\nsh -c \"$last\" > \"$MCP_TEST_PROBE_OUTPUT\"\nstatus=$?\ncat \"$MCP_TEST_PROBE_OUTPUT\"\nexit \"$status\"\n"
	if err := os.WriteFile(transport.SSHBinary, []byte(shim), 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"binary", []byte{0, 0xff, 0xfe, 0x01}},
		{"large", []byte(strings.Repeat("a", 1048576))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := filepath.Join(root, tc.name+".dat")
			if err := os.WriteFile(file, tc.data, 0600); err != nil {
				t.Fatal(err)
			}
			probe, err := transport.ProbePath(ctx, localTarget(), file, 5*time.Second)
			payload, readErr := os.ReadFile(output)
			if readErr != nil {
				t.Fatal(readErr)
			}
			t.Logf("file bytes=%d, remote probe payload bytes=%d", len(tc.data), len(payload))
			if err != nil {
				t.Errorf("metadata probe failed: %v", err)
			}
			if len(payload) > 4096 || strings.Contains(string(payload), "content_b64=") {
				t.Errorf("metadata probe transferred file content: %d bytes", len(payload))
			}
			if !probe.Exists || !probe.IsFile || probe.IsDir || probe.IsSymlink || !probe.ParentExists || probe.CanonicalPath != file || probe.ParentCanonicalPath != root || probe.Size != int64(len(tc.data)) || probe.SHA256 != fmt.Sprintf("%x", sha256.Sum256(tc.data)) {
				t.Errorf("incorrect metadata: exists=%v regular=%v size=%d sha=%q", probe.Exists, probe.IsFile, probe.Size, probe.SHA256)
			}
			if tc.name == "binary" {
				if got, err := transport.ReadFile(ctx, localTarget(), file, 1024, time.Second); ErrorCode(err) != "BINARY_FILE_NOT_SUPPORTED" || got != "" {
					t.Errorf("text read accepted binary: %q, %v", got, err)
				}
			}
			dest := filepath.Join(root, tc.name+".copy")
			safe, err := transport.ResolveSafeDestination(ctx, localTarget(), root, dest, false, 5*time.Second)
			if err != nil || safe.Exists || safe.DestinationPath != dest {
				t.Fatalf("safe destination: %+v, %v", safe, err)
			}
			if err := transport.CopyMovePath(ctx, localTarget(), file, safe.DestinationPath, false, 5*time.Second); err != nil {
				t.Fatal(err)
			}
			copied, err := os.ReadFile(dest)
			if err != nil || sha256.Sum256(copied) != sha256.Sum256(tc.data) {
				t.Errorf("copied file mismatch: bytes=%d, %v", len(copied), err)
			}
		})
	}
	transport.MaxOutputBytes = 64
	if _, err := transport.ProbePath(ctx, localTarget(), root, time.Second); ErrorCode(err) != "SSH_FAILED" || !strings.Contains(err.Error(), "output was truncated") {
		t.Fatalf("truncated metadata accepted: %v", err)
	}
}

func TestProbePathRejectsUnverifiableMetadata(t *testing.T) {
	transport := localSSHShim(t)
	ctx := context.Background()
	hash := strings.Repeat("a", 64)
	valid := "exists=1\nis_symlink=0\nis_file=1\nis_dir=0\ncanonical_b64=L2ZpeHR1cmUvZmlsZQ==\nparent_exists=1\nparent_is_symlink=0\nparent_canonical_b64=L2ZpeHR1cmU=\nsha256=" + hash + "\nsize=3\n"
	for _, tc := range []struct {
		name, payload string
		wantError     bool
	}{
		{"valid", valid, false},
		{"missing-size", strings.Replace(valid, "size=3\n", "", 1), true},
		{"bad-size", strings.Replace(valid, "size=3", "size=unknown", 1), true},
		{"negative-size", strings.Replace(valid, "size=3", "size=-1", 1), true},
		{"missing-existence", strings.Replace(valid, "exists=1\n", "", 1), true},
		{"bad-flag", strings.Replace(valid, "is_symlink=0", "is_symlink=maybe", 1), true},
		{"conflicting-type", strings.Replace(valid, "is_dir=0", "is_dir=1", 1), true},
		{"missing-canonical", strings.Replace(valid, "canonical_b64=L2ZpeHR1cmUvZmlsZQ==", "canonical_b64=", 1), true},
		{"missing-parent", strings.Replace(valid, "parent_canonical_b64=L2ZpeHR1cmU=", "parent_canonical_b64=", 1), true},
		{"bad-hash", strings.Replace(valid, hash, strings.Repeat("g", 64), 1), true},
		{"missing-hash", strings.Replace(valid, "sha256="+hash+"\n", "", 1), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(transport.SSHBinary, []byte("#!/bin/sh\nprintf '%s' "+shellQuote(tc.payload)+"\n"), 0700); err != nil {
				t.Fatal(err)
			}
			probe, err := transport.ProbePath(ctx, localTarget(), "/fixture/file", time.Second)
			if tc.wantError {
				if ErrorCode(err) != "SSH_FAILED" || probe != (PathProbe{}) {
					t.Errorf("unverified metadata accepted: %+v, %v", probe, err)
				}
			} else if err != nil || !probe.Exists || probe.Size != 3 || probe.SHA256 != hash || probe.CanonicalPath != "/fixture/file" {
				t.Errorf("valid metadata rejected: %+v, %v", probe, err)
			}
		})
	}
}

func TestProbePathRequiresSuccessfulSHA256(t *testing.T) {
	transport := localSSHShim(t)
	ctx := context.Background()
	root := t.TempDir()
	file := filepath.Join(root, "with\\slash.txt")
	content := []byte("fixture text")
	if err := os.WriteFile(file, content, 0600); err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("%x", sha256.Sum256(content))
	if got, err := transport.ProbePath(ctx, localTarget(), file, time.Second); err != nil || got.SHA256 != want {
		t.Errorf("escaped filename hash=%q, %v; want %s", got.SHA256, err, want)
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "sha256sum"), []byte("#!/bin/sh\nprintf '%s  -\\n' "+shellQuote(want)+"\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	if got, err := transport.ProbePath(ctx, localTarget(), file, time.Second); ErrorCode(err) != "SSH_FAILED" || got != (PathProbe{}) {
		t.Errorf("failed hash command accepted: %+v, %v", got, err)
	}
}

func TestParseWindowsDirectoryListing(t *testing.T) {
	for _, tc := range []struct {
		name, payload string
		want          int
		lastType      string
		wantError     bool
	}{
		{"empty", "", 0, "", false},
		{"directory-only", "ZGly\tdirectory\t\r\n", 1, "directory", false},
		{"file-then-directory", "ZmlsZQ==\tfile\t123\r\nZGly\tdirectory\t\r\n", 2, "directory", false},
		{"symlink-directory", "bGluaw==\tsymlink\t\r\n", 1, "symlink", false},
		{"file", "ZmlsZQ==\tfile\t0\r\n", 1, "file", false},
		{"malformed", "ZGly\tdirectory\r\n", 0, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entries, err := parseWindowsDirectoryListing(tc.payload+windowsDirectoryEnd+"\r\n", 20)
			if tc.wantError {
				if ErrorCode(err) != "SSH_FAILED" || entries != nil {
					t.Fatalf("malformed response accepted: %+v %v", entries, err)
				}
				return
			}
			if err != nil || len(entries) != tc.want {
				t.Fatalf("directory listing: %+v %v", entries, err)
			}
			if tc.want > 0 {
				last := entries[len(entries)-1]
				if last.Type != tc.lastType || (tc.lastType != "file" && last.Size != nil) || (tc.lastType == "file" && (last.Size == nil || *last.Size != 0)) {
					t.Errorf("wrong final entry: %+v", last)
				}
			}
			if tc.want == 2 && (entries[0].Name != "file" || entries[0].Size == nil || *entries[0].Size != 123 || entries[1].Name != "dir") {
				t.Errorf("wrong mixed listing: %+v", entries)
			}
		})
	}
}

func TestWindowsDirectoryListingPreservesEmptySizeField(t *testing.T) {
	transport := localSSHShim(t)
	target := localTarget()
	target.Platform = "windows"
	if err := os.WriteFile(transport.SSHBinary, []byte("#!/bin/sh\nprintf '%s' "+shellQuote("ZGly\tdirectory\t\r\n"+windowsDirectoryEnd+"\r\n")+"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	entries, err := transport.ListDirectory(context.Background(), target, `C:\fixture`, 20, time.Second)
	if err != nil || len(entries) != 1 || entries[0].Name != "dir" || entries[0].Type != "directory" || entries[0].Size != nil {
		t.Fatalf("directory listing: %+v %v", entries, err)
	}
}

func TestPOSIXDirectoryListingRejectsIncompleteEnumeration(t *testing.T) {
	transport := localSSHShim(t)
	ctx := context.Background()
	root := t.TempDir()
	bin := t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	for _, tc := range []struct {
		name, script string
		limit        int
	}{
		{"failed-empty", "exit 1", 20},
		{"failed-prefix", `printf 'file\000f\0002\000'; exit 1`, 20},
		{"failed-exact-limit", `printf 'file\000f\0002\000'; exit 1`, 1},
		{"incomplete-record", `printf 'file\000f\000'; exit 0`, 20},
		{"invalid-size", `printf 'file\000f\000unknown\000'; exit 0`, 20},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(bin, "find"), []byte("#!/bin/sh\n"+tc.script+"\n"), 0700); err != nil {
				t.Fatal(err)
			}
			entries, err := transport.ListDirectory(ctx, localTarget(), root, tc.limit, time.Second)
			if ErrorCode(err) != "SSH_FAILED" || entries != nil {
				t.Fatalf("incomplete enumeration accepted: %+v, %v", entries, err)
			}
		})
	}
}

func TestPOSIXDirectoryListingKeepsBoundedResults(t *testing.T) {
	transport := localSSHShim(t)
	ctx := context.Background()
	root := t.TempDir()
	list := func(limit, want int) []DirectoryEntry {
		t.Helper()
		entries, err := transport.ListDirectory(ctx, localTarget(), root, limit, 5*time.Second)
		if err != nil || len(entries) != want {
			t.Fatalf("listing limit %d returned %d entries, %v", limit, len(entries), err)
		}
		return entries
	}
	list(2, 0)
	if err := os.WriteFile(filepath.Join(root, "z\nfile"), []byte("hi"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "dir"), 0700); err != nil {
		t.Fatal(err)
	}
	entries := list(2, 2)
	if entries[0].Name != "dir" || entries[0].Type != "directory" || entries[1].Name != "z\nfile" || entries[1].Type != "file" || entries[1].Size == nil || *entries[1].Size != 2 {
		t.Fatalf("wrong entries: %+v", entries)
	}
	if err := os.Symlink("z\nfile", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	list(2, 2)
	entries = list(20, 3)
	if entries[1].Name != "link" || entries[1].Type != "symlink" {
		t.Fatalf("wrong link: %+v", entries)
	}
	// A directory much larger than the limit must retain the bounded result,
	// including when find's pipe is closed while it is still enumerating.
	for i := 0; i < 512; i++ {
		if err := os.WriteFile(filepath.Join(root, fmt.Sprintf("fixture-%04d-%s", i, strings.Repeat("x", 80))), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	list(3, 3)
}

func TestCanonicalPathPreservesExactIdentity(t *testing.T) {
	tr := localSSHShim(t)
	ctx := context.Background()
	root := t.TempDir()
	for _, name := range []string{"plain", " trailing ", "line\n", "line\r", "tabs\t", "nonASCII-é", "invalid\xff"} {
		t.Run(fmt.Sprintf("%q", name), func(t *testing.T) {
			p := filepath.Join(root, name)
			if err := os.WriteFile(p, []byte("fixture"), 0600); err != nil {
				t.Fatal(err)
			}
			got, err := tr.ResolveCanonicalPath(ctx, localTarget(), p, time.Second)
			probe, perr := tr.ProbePath(ctx, localTarget(), p, time.Second)
			if !utf8.ValidString(name) {
				if ErrorCode(err) != "SSH_FAILED" || got != "" || ErrorCode(perr) != "SSH_FAILED" || probe != (PathProbe{}) {
					t.Errorf("invalid UTF8 accepted: %q %v, %+v %v", got, err, probe, perr)
				}
			} else if err != nil || got != p || perr != nil || probe.CanonicalPath != p {
				t.Errorf("identity mismatch: %q %v; %+v %v; want %q", got, err, probe, perr, p)
			}
		})
	}
	for _, name := range []string{"new-leaf ", "parent /new", "parent\n/new"} {
		t.Run(fmt.Sprintf("destination-%q", name), func(t *testing.T) {
			safe, err := tr.ResolveSafeDestination(ctx, localTarget(), root, filepath.Join(root, name), true, time.Second)
			if err != nil || safe.DestinationPath != filepath.Join(root, name) {
				t.Errorf("destination mismatch %+v %v", safe, err)
			}
		})
	}
}

func TestCanonicalIdentityFramesFailClosed(t *testing.T) {
	valid := "/fixture/path \n\x00"
	for _, tc := range []struct {
		name, frame string
		windows, ok bool
	}{
		{"posix-valid", valid, false, true},
		{"posix-no-end", "/fixture/file", false, false},
		{"posix-two", "/fixture/file\x00/fixture/other\x00", false, false},
		{"posix-empty", "\x00", false, false},
		{"posix-relative", "fixture/file\x00", false, false},
		{"posix-invalid", "/fixture/\xff\x00", false, false},
		{"windows-valid", "QzpcZml4dHVyZVxmaWxl\r\n", true, true},
		{"windows-no-end", "QzpcZml4dHVyZVxmaWxl", true, false},
		{"windows-duplicate", "QzpcZml4dHVyZVxmaWxl\nQzpcZml4dHVyZVxmaWxl\n", true, false},
		{"windows-banner", "hello\nQzpcZml4dHVyZVxmaWxl\n", true, false},
		{"windows-invalid", "@@@\n", true, false},
		{"windows-relative", "ZmlsZQ==\n", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseCanonicalPath(tc.frame, tc.windows)
			if tc.ok {
				if err != nil || got == "" {
					t.Fatalf("valid frame: %q %v", got, err)
				}
			} else if got != "" || ErrorCode(err) != "SSH_FAILED" {
				t.Fatalf("invalid frame accepted: %q %v", got, err)
			}
		})
	}
	tr := localSSHShim(t)
	ctx := context.Background()
	receipt := "exists=1\nis_symlink=0\nis_file=1\nis_dir=0\ncanonical_b64=L2ZpeHR1cmUvZmlsZQ==\nparent_exists=1\nparent_is_symlink=0\nparent_canonical_b64=L2ZpeHR1cmU=\nsha256=" + strings.Repeat("a", 64) + "\nsize=3\n"
	for _, tc := range []struct{ name, frame string }{
		{"duplicate-flag", "exists=0\n" + receipt},
		{"duplicate-path", "canonical_b64=L290aGVy\n" + receipt},
		{"banner", "hello\n" + receipt},
		{"torn", strings.TrimSuffix(receipt, "\n")},
		{"extra", receipt + "unknown=1\n"},
		{"invalid-path", strings.Replace(receipt, "L2ZpeHR1cmUvZmlsZQ==", "L/8=", 1)},
		{"relative-path", strings.Replace(receipt, "L2ZpeHR1cmUvZmlsZQ==", "ZmlsZQ==", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(tr.SSHBinary, []byte("#!/bin/sh\nprintf '%s' "+shellQuote(tc.frame)+"\n"), 0700); err != nil {
				t.Fatal(err)
			}
			got, err := tr.ProbePath(ctx, localTarget(), "/fixture/file", time.Second)
			if got != (PathProbe{}) || ErrorCode(err) != "SSH_FAILED" {
				t.Fatalf("bad probe accepted: %+v %v", got, err)
			}
		})
	}
}

func TestOutsideDestinationRejectedBeforeHash(t *testing.T) {
	tr := localSSHShim(t)
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.Mkdir(filepath.Join(outside, "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "nested", "existing"), []byte("outside fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	marker := filepath.Join(bin, "hash-called")
	t.Setenv("MCP_TEST_HASH_MARKER", marker)
	if err := os.WriteFile(filepath.Join(bin, "sha256sum"), []byte("#!/bin/sh\nprintf hashed > \"$MCP_TEST_HASH_MARKER\"\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	got, err := tr.ResolveSafeDestination(context.Background(), localTarget(), root, filepath.Join(root, "escape", "nested", "existing"), false, time.Second)
	if got != (SafeDestination{}) || ErrorCode(err) != "PATH_OUTSIDE_ALLOWED_ROOT" {
		t.Errorf("outside result: %+v %v", got, err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Errorf("outside hash attempted: %v", err)
	}
}
