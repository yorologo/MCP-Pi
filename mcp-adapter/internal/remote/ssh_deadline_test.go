package remote

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mcp-gateway-adapter/internal/discovery"
)

func TestRunCommandInheritedPipesRespectDeadline(t *testing.T) {
	transport := localSSHShim(t)
	for _, tc := range []struct {
		name, command string
		input         []byte
		cancel        bool
	}{
		{"stdout after success", "printf partial; sleep 2 2>/dev/null & exit 0", nil, false},
		{"stderr after nonzero", "printf partial >&2; sleep 2 >/dev/null & exit 1", nil, false},
		{"both after cancellation", "sleep 2 & wait", nil, true},
		{"stdin after exit", "exec 3<&0; sleep 2 <&3 >/dev/null 2>&1 & exit 0", bytes.Repeat([]byte("x"), 256*1024), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			timeout := 150 * time.Millisecond
			want := "SSH_TIMEOUT"
			if tc.cancel {
				timer := time.AfterFunc(timeout, cancel)
				defer timer.Stop()
				timeout = 5 * time.Second
				want = "SSH_CANCELLED"
			}
			start := time.Now()
			result, err := transport.RunCommand(ctx, localTarget(), tc.command, CommandOptions{Timeout: timeout, Stdin: tc.input})
			elapsed := time.Since(start)
			if ErrorCode(err) != want || result != (CommandResult{}) || elapsed > time.Second {
				t.Fatalf("result=%+v err=%v code=%s duration=%s want=%s within 1s", result, err, ErrorCode(err), elapsed, want)
			}
		})
	}
}

func TestRunCommandCompletePipesPreserveResults(t *testing.T) {
	transport := localSSHShim(t)
	for _, tc := range []struct {
		name, command  string
		input          []byte
		stdout, stderr string
		code           int
		truncated      bool
	}{
		{"success", "cat; printf diagnostic >&2", []byte("input"), "input", "diagnostic", 0, false},
		{"nonzero", "printf ordinary; printf diagnostic >&2; exit 1", nil, "ordinary", "diagnostic", 1, false},
		{"truncated", "printf %s " + strings.Repeat("x", 40) + "; printf %s " + strings.Repeat("y", 40) + " >&2; exit 3", nil, strings.Repeat("x", 16), strings.Repeat("y", 16), 3, true},
		{"late complete", "(sleep 0.05; printf late) & exit 1", nil, "late", "", 1, false},
		{"concurrent output", "cat; head -c 200000 /dev/zero | tr '\\000' y >&2", bytes.Repeat([]byte("x"), 200000), strings.Repeat("x", 16), strings.Repeat("y", 16), 0, true},
		{"ignored input", "exit 0", bytes.Repeat([]byte("x"), 256*1024), "", "", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, err := transport.RunCommand(context.Background(), localTarget(), tc.command, CommandOptions{Timeout: 3 * time.Second, MaxOutputBytes: 16, Stdin: tc.input})
			if err != nil || result.ExitCode != tc.code || result.Stdout != tc.stdout || result.Stderr != tc.stderr || result.StdoutTruncated != tc.truncated || result.StderrTruncated != tc.truncated {
				t.Fatalf("result=%+v err=%v", result, err)
			}
		})
	}
}

func TestRunCommandIncompletePipesNeverTriggerRecovery(t *testing.T) {
	transport := localSSHShim(t)
	target := localTarget()
	target.Enabled = true
	transport.Store = newSSHRecoveryStore(t, target)
	finder := &fakeTargetDiscoverer{result: &discovery.DiscoveryResult{
		Status: "IDENTITY_MATCH", NewHost: "192.0.2.20", NewPort: 22,
	}}
	transport.Discovery = finder
	shim := filepath.Join(t.TempDir(), "ssh-incomplete-shim")
	script := `#!/bin/sh
for arg
do
    if [ "$prev" = -E ]; then
        printf '%s\n' 'ssh: connect to host old-host port 22: Connection refused' > "$arg"
    fi
    prev="$arg"
done
sleep 2 &
exit 255
`
	if err := os.WriteFile(shim, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	transport.SSHBinary = shim
	start := time.Now()
	result, err := transport.RunCommand(context.Background(), target, "hostname", CommandOptions{Timeout: 150 * time.Millisecond})
	if ErrorCode(err) != "SSH_TIMEOUT" || result != (CommandResult{}) || finder.calls != 0 || time.Since(start) > time.Second {
		t.Fatalf("unexpected result or recovery: result=%+v err=%v discovery=%d duration=%s", result, err, finder.calls, time.Since(start))
	}
	current, err := transport.Store.GetTargetRecord(context.Background(), target.ID, false)
	if err != nil || current.Host != target.Host || current.Port != target.Port {
		t.Fatalf("endpoint changed: %+v err=%v", current, err)
	}
}
