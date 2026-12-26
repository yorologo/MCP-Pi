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

func TestWriteReceiptsRequireVerifiedContent(t *testing.T) {
	transport := localSSHShim(t)
	content := []byte("fixture")
	want := fmt.Sprintf("%x", sha256.Sum256(content))
	good := "old_sha256=\nnew_sha256=" + want + "\nbytes=7\n"
	for _, tc := range []struct {
		name, frame string
		cap         int
	}{
		{"nonhex", strings.Replace(good, want, strings.Repeat("z", 64), 1), defaultMaxOutput},
		{"wrong-hash", strings.Replace(good, want, strings.Repeat("a", 64), 1), defaultMaxOutput},
		{"wrong-count", strings.Replace(good, "bytes=7", "bytes=1", 1), defaultMaxOutput},
		{"negative-count", strings.Replace(good, "bytes=7", "bytes=-1", 1), defaultMaxOutput},
		{"missing-old", strings.TrimPrefix(good, "old_sha256=\n"), defaultMaxOutput},
		{"unexpected-old", strings.Replace(good, "old_sha256=", "old_sha256="+want, 1), defaultMaxOutput},
		{"duplicate", "bytes=1\n" + good, defaultMaxOutput},
		{"banner", "banner\n" + good, defaultMaxOutput},
		{"torn", strings.TrimSuffix(good, "\n"), defaultMaxOutput},
		{"truncated", good + "extra", len(good)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transport.MaxOutputBytes = tc.cap
			if err := os.WriteFile(transport.SSHBinary, []byte("#!/bin/sh\ncat >/dev/null\nprintf '%s' "+shellQuote(tc.frame)+"\n"), 0700); err != nil {
				t.Fatal(err)
			}
			got, err := transport.WriteFileAtomic(context.Background(), localTarget(), "/fixture", content, true, "", 1024, time.Second)
			if ErrorCode(err) != "SSH_FAILED" || got != (AtomicWriteResult{}) {
				t.Fatalf("false receipt %+v %v", got, err)
			}
		})
	}
	transport.MaxOutputBytes = defaultMaxOutput
	for _, frame := range []string{strings.Repeat("g", 64) + "\n", "banner\n" + want + "\n", want, want + "\n" + want + "\n"} {
		if err := os.WriteFile(transport.SSHBinary, []byte("#!/bin/sh\ncat >/dev/null\nprintf '%s' "+shellQuote(frame)+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
		got, err := transport.AppendFile(context.Background(), localTarget(), "/fixture", content, 1024, time.Second)
		if ErrorCode(err) != "SSH_FAILED" || got != "" {
			t.Errorf("false append receipt %q %v", got, err)
		}
	}
}

func TestWriteHashFailureNeverPublishesUnverifiedStaging(t *testing.T) {
	transport := localSSHShim(t)
	ctx := context.Background()
	root := t.TempDir()
	bin := t.TempDir()
	content := []byte("fixture")
	hash := fmt.Sprintf("%x", sha256.Sum256(content))
	// Even a syntactically valid hash from a failed producer is not evidence.
	if err := os.WriteFile(filepath.Join(bin, "sha256sum"), []byte("#!/bin/sh\ncat >/dev/null\nprintf '%s  -\\n' "+shellQuote(hash)+"\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	dest := filepath.Join(root, "new.txt")
	got, err := transport.WriteFileAtomic(ctx, localTarget(), dest, content, true, "", 1024, time.Second)
	if err == nil || got != (AtomicWriteResult{}) {
		t.Errorf("hash failure accepted %+v %v", got, err)
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Errorf("unverified create published: %v", err)
	}
	existing := filepath.Join(root, "existing.txt")
	if err := os.WriteFile(existing, []byte("before"), 0600); err != nil {
		t.Fatal(err)
	}
	gotHash, err := transport.AppendFile(ctx, localTarget(), existing, content, 1024, time.Second)
	if err == nil || gotHash != "" {
		t.Errorf("hash failure accepted append %q %v", gotHash, err)
	}
	if b, err := os.ReadFile(existing); err != nil || string(b) != "before" {
		t.Errorf("unverified append mutated existing: %q %v", b, err)
	}
}

func TestContentMutationStageAndFinalDigestFailures(t *testing.T) {
	transport := localSSHShim(t)
	root := t.TempDir()
	ctx := context.Background()
	realHash, err := exec.LookPath("sha256sum")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	// A successful but wrong staged hash must not rename or append.
	shim := filepath.Join(bin, "sha256sum")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	content := []byte("new")
	path := filepath.Join(root, "new")
	existing := filepath.Join(root, "existing")
	if err := os.WriteFile(existing, []byte("before"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(shim, []byte("#!/bin/sh\ncat >/dev/null\nprintf '%s  -\\n' "+strings.Repeat("a", 64)+"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if got, err := transport.WriteFileAtomic(ctx, localTarget(), path, content, true, "", 1024, time.Second); err == nil || got != (AtomicWriteResult{}) {
		t.Fatalf("wrong hash published: %+v %v", got, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("wrong staged data published: %v", err)
	}
	if got, err := transport.AppendFile(ctx, localTarget(), existing, content, 1024, time.Second); err == nil || got != "" {
		t.Fatalf("wrong staged append: %q %v", got, err)
	}
	if b, err := os.ReadFile(existing); err != nil || string(b) != "before" {
		t.Fatalf("existing changed %q %v", b, err)
	}
	// First hash (staging) succeeds; second (post append) emits real digest then fails.
	count := filepath.Join(bin, "count")
	script := "#!/bin/sh\nif [ -e " + shellQuote(count) + " ]; then " + shellQuote(realHash) + "; exit 1; fi\n: > " + shellQuote(count) + "\nexec " + shellQuote(realHash) + "\n"
	if err := os.WriteFile(shim, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	if got, err := transport.AppendFile(ctx, localTarget(), existing, content, 1024, time.Second); ErrorCode(err) != "SSH_FAILED" || got != "" {
		t.Fatalf("failed final hash accepted: %q %v", got, err)
	}
	if b, err := os.ReadFile(existing); err != nil || string(b) != "beforenew" {
		t.Fatalf("actual uncertain append state %q %v", b, err)
	}
	if err := os.Remove(shim); err != nil {
		t.Fatal(err)
	}
	// Normal append on a path with a backslash and spaces is hashed from stdin.
	odd := filepath.Join(root, `a\b file`)
	if err := os.WriteFile(odd, []byte("before"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := transport.AppendFile(ctx, localTarget(), odd, content, 1024, time.Second); err != nil || got != fmt.Sprintf("%x", sha256.Sum256([]byte("beforenew"))) {
		t.Fatalf("valid append %q %v", got, err)
	}
}

func TestWindowsContentMutationWithNativePowerShell(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("native Windows fixture")
	}
	run := func(script string, input []byte) CommandResult {
		args := strings.Fields(buildPowerShellCommand(script))
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Stdin = bytes.NewReader(input)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err == nil {
			return CommandResult{Stdout: string(out), Stderr: stderr.String()}
		}
		if exit, ok := err.(*exec.ExitError); ok {
			return CommandResult{ExitCode: exit.ExitCode(), Stdout: string(out), Stderr: stderr.String()}
		}
		t.Fatalf("PowerShell unavailable: %v %s", err, stderr.String())
		return CommandResult{}
	}
	file := filepath.Join(t.TempDir(), "á file.txt")
	orig := []byte("before")
	next := []byte("new")
	digest := func(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
	created := run(windowsAtomicWriteScript(file, "1", "", digest(orig), len(orig), 1024), orig)
	if got, err := parseAtomicWriteReceipt(created, true, "", digest(orig), len(orig)); !created.OK() || err != nil || !got.Created {
		t.Fatalf("create %+v %v", created, err)
	}
	if b, err := os.ReadFile(file); err != nil || !bytes.Equal(b, orig) {
		t.Fatalf("create bytes %q %v", b, err)
	}
	for _, bad := range [][]byte{[]byte("bad"), []byte("n")} {
		result := run(windowsAtomicWriteScript(file, "0", digest(orig), digest(next), len(next), 1024), bad)
		if result.OK() {
			t.Fatalf("bad write input accepted %+v", result)
		}
		result = run(windowsAppendScript(file, digest(next), len(next), 1024), bad)
		if result.OK() {
			t.Fatalf("bad append input accepted %+v", result)
		}
		if b, err := os.ReadFile(file); err != nil || !bytes.Equal(b, orig) {
			t.Fatalf("staging failure changed bytes %q %v", b, err)
		}
	}
	overwritten := run(windowsAtomicWriteScript(file, "0", digest(orig), digest(next), len(next), 1024), next)
	if got, err := parseAtomicWriteReceipt(overwritten, false, digest(orig), digest(next), len(next)); !overwritten.OK() || err != nil || got.Created {
		t.Fatalf("overwrite %+v %v", overwritten, err)
	}
	appended := run(windowsAppendScript(file, digest(orig), len(orig), 1024), orig)
	combined := []byte("newbefore")
	if got, err := parseAppendReceipt(appended); !appended.OK() || err != nil || got != digest(combined) {
		t.Fatalf("append %+v %v", appended, err)
	}
	// Import Utility before installing a test-only alias. Module autoload
	// can replace a same-name function; alias precedence makes the injected
	// final hash failure explicit and the diagnostic proves it was reached.
	finalFailed := run("Import-Module Microsoft.PowerShell.Utility -ErrorAction Stop;function Invoke-FixtureDigestFailure {param($LiteralPath,$Algorithm); throw 'fixture final digest unavailable'};Set-Alias -Name Get-FileHash -Value Invoke-FixtureDigestFailure -ErrorAction Stop;"+windowsAppendScript(file, digest(next), len(next), 1024), next)
	if finalFailed.OK() || !strings.Contains(finalFailed.Stderr, "fixture final digest unavailable") {
		t.Fatalf("final digest failure reported success: %+v", finalFailed)
	}
	if b, err := os.ReadFile(file); err != nil || string(b) != "newbeforenew" {
		t.Fatalf("uncertain append bytes %q %v", b, err)
	}
}
