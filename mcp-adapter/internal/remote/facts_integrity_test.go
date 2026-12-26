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

	"mcp-gateway-adapter/internal/registry"
)

const standardPrivilegeFrame = "probe_status=ok\nboot_id_b64=\nidentity_user_b64=dGVzdGVy\nuid=1000\neuid=1000\ncurrent_level=standard\nmaximum_level=standard\nbackend=\nbackend_ready=0\nbackend_reason_b64=\ntransport_already_elevated=0\nshell_can_elevate=0\nindependent_elevator=\nfeature_sudo=0\nfeature_termux=0\nfeature_shizuku=0\nfeature_magisk=0\nprobe_complete=1\n"

func fixtureFactsTransport(t *testing.T, frame string, capBytes int) *SSHTransport {
	t.Helper()
	transport := localSSHShim(t)
	// Emit only synthetic data; no connection or command on a real Target.
	if err := os.WriteFile(transport.SSHBinary, []byte("#!/bin/sh\nprintf '%s' "+shellQuote(frame)+"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if capBytes > 0 {
		transport.MaxOutputBytes = capBytes
	}
	return transport
}

func TestPrivilegeAndFactsRejectIncompleteEvidence(t *testing.T) {
	frame := standardPrivilegeFrame
	for _, tc := range []struct {
		name, frame string
		cap         int
	}{
		{"missing completion", strings.Replace(frame, "probe_complete=1\n", "", 1), 0},
		{"missing uid", strings.Replace(frame, "uid=1000\n", "", 1), 0},
		{"empty euid", strings.Replace(frame, "euid=1000", "euid=", 1), 0},
		{"negative euid", strings.Replace(frame, "euid=1000", "euid=-1", 1), 0},
		{"overflow uid", strings.Replace(frame, "uid=1000", "uid=4294967296", 1), 0},
		{"root called standard", strings.Replace(frame, "euid=1000", "euid=0", 1), 0},
		{"standard called root", strings.Replace(frame, "current_level=standard", "current_level=root", 1), 0},
		{"missing elevation flag", strings.Replace(frame, "transport_already_elevated=0\n", "", 1), 0},
		{"invalid ready flag", strings.Replace(frame, "backend_ready=0", "backend_ready=maybe", 1), 0},
		{"ready without backend", strings.Replace(frame, "backend_ready=0", "backend_ready=1", 1), 0},
		{"missing magisk feature", strings.Replace(frame, "feature_magisk=0\n", "", 1), 0},
		{"concealed magisk", strings.Replace(strings.Replace(frame, "feature_magisk=0", "feature_magisk=1", 1), "feature_termux=0", "feature_termux=1", 1), 0},
		{"duplicate current", strings.Replace(frame, "current_level=standard", "current_level=root\ncurrent_level=standard", 1), 0},
		{"invalid base64", strings.Replace(frame, "identity_user_b64=dGVzdGVy", "identity_user_b64=!!!", 1), 0},
		{"duplicate boot", strings.Replace(frame, "boot_id_b64=", "boot_id_b64=\nboot_id_b64=", 1), 0},
		{"corrupt boot id", strings.Replace(frame, "boot_id_b64=", "boot_id_b64=YmFk", 1), 0},
		{"unframed banner", "unframed\n" + frame, 0},
		{"after completion", frame + "backend_ready=0\n", 0},
		{"truncated complete-looking", frame + "extra=" + strings.Repeat("x", 100), len(frame)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := fixtureFactsTransport(t, tc.frame, tc.cap)
			for _, probe := range []struct {
				name string
				run  func(context.Context, registry.Target, bool, bool, time.Duration) (map[string]any, error)
			}{{"privilege", s.ProbePrivilege}, {"facts", s.ProbeFacts}} {
				got, err := probe.run(context.Background(), localTarget(), false, false, time.Second)
				if err != nil || got["probe_status"] != "unavailable" || got["privilege"] != nil {
					t.Errorf("%s malformed evidence accepted: %#v err=%v", probe.name, got, err)
				}
			}
		})
	}
	t.Run("valid standard", func(t *testing.T) {
		s := fixtureFactsTransport(t, frame, 0)
		got, err := s.ProbePrivilege(context.Background(), localTarget(), false, false, time.Second)
		if err != nil || got["probe_status"] != "ok" {
			t.Fatalf("valid frame denied: %#v %v", got, err)
		}
	})
}

func TestShizukuProbeRequiresExactSuccessfulUID(t *testing.T) {
	transport := localSSHShim(t)
	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	for _, tc := range []struct {
		name, script string
		ready        bool
		level        string
	}{
		{"shell", "printf '2000\\n'", true, "android_shell"},
		{"root", "printf '0\\n'", true, "root"},
		{"error with uid", "printf '2000\\n'; exit 1", false, ""},
		{"non uid diagnostic", "printf 'error 2000\\n'", false, ""},
		{"multiple values", "printf '0\\n2000\\n'", false, ""},
		{"unprivileged uid", "printf '12345\\n'", false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(dir, "rish"), []byte("#!/bin/sh\n"+tc.script+"\n"), 0700); err != nil {
				t.Fatal(err)
			}
			level, ready, _ := transport.probeShizukuUID(context.Background(), localTarget(), 3*time.Second)
			if ready != tc.ready || level != tc.level {
				t.Errorf("level=%q ready=%v want %q %v", level, ready, tc.level, tc.ready)
			}
		})
	}
}

func TestBackendProbesRejectTruncatedUID(t *testing.T) {
	s := fixtureFactsTransport(t, "0\nextra", 1)
	target := localTarget()
	target.PrivilegeUser = "root"
	for _, tc := range []struct {
		name string
		run  func(context.Context, registry.Target, time.Duration) (string, bool, string)
	}{
		{"privileged ssh", s.probePrivilegedSSH}, {"Magisk", s.probeMagiskUID}, {"Shizuku", s.probeShizukuUID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			level, ready, _ := tc.run(context.Background(), target, time.Second)
			if ready || level != "" {
				t.Errorf("truncated UID accepted: %q %v", level, ready)
			}
		})
	}
}

func TestWindowsPrivilegeFactsWithNativePowerShell(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("native Windows privilege probe fixture")
	}
	run := func(script string) CommandResult {
		t.Helper()
		args := strings.Fields(buildPowerShellCommand(script))
		cmd := exec.Command(args[0], args[1:]...)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		result := CommandResult{Stdout: string(out), Stderr: stderr.String()}
		if err != nil {
			if exit, ok := err.(*exec.ExitError); ok {
				result.ExitCode = exit.ExitCode()
			} else {
				t.Fatalf("PowerShell: %v", err)
			}
		}
		return result
	}
	for _, tc := range []struct{ name, script string }{
		{"focused", windowsPrivilegeProbeScript("1")}, {"inventory", windowsFactsProbeScript("1")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := run(tc.script)
			kv, ok := verifiedFactsFrame(result, true)
			if !ok {
				t.Fatalf("native frame invalid: exit=%d stdout=%q stderr=%q", result.ExitCode, result.Stdout, result.Stderr)
			}
			if kv["current_level"] != "standard" && kv["current_level"] != "administrator" {
				t.Fatalf("invalid native level: %q", kv["current_level"])
			}
			failed := strings.Replace(tc.script, "[Security.Principal.WindowsIdentity]::GetCurrent()", "$null", 1)
			if failed == tc.script {
				t.Fatal("identity fixture not injected")
			}
			result = run(failed)
			if _, ok := verifiedFactsFrame(result, true); ok || result.OK() {
				t.Fatalf("unknown Windows identity reported standard: %+v", result)
			}
		})
	}
}

func TestVerifiedFactsFrameAcceptsKnownProducerStates(t *testing.T) {
	frame := standardPrivilegeFrame
	root := strings.NewReplacer("uid=1000", "uid=0", "current_level=standard", "current_level=root", "maximum_level=standard", "maximum_level=root", "backend=\n", "backend=direct\n", "backend_ready=0", "backend_ready=1", "transport_already_elevated=0", "transport_already_elevated=1").Replace(frame)
	magisk := strings.NewReplacer("maximum_level=standard", "maximum_level=root", "backend=\n", "backend=magisk-su\n", "shell_can_elevate=0", "shell_can_elevate=1", "independent_elevator=\n", "independent_elevator=magisk-su\n", "feature_termux=0", "feature_termux=1", "feature_magisk=0", "feature_magisk=1").Replace(frame)
	windows := strings.ReplaceAll(frame, "uid=1000", "uid=")
	for _, tc := range []struct {
		name, frame string
		windows     bool
	}{
		{"standard", frame, false}, {"root", root, false}, {"magisk not ready", magisk, false},
		{"large valid uid", strings.ReplaceAll(frame, "uid=1000", "uid=4294967294"), false},
		{"numeric-only identity", strings.Replace(frame, "identity_user_b64=dGVzdGVy", "identity_user_b64=", 1), false},
		{"windows standard", windows, true},
		{"windows admin", strings.NewReplacer("current_level=standard", "current_level=administrator", "maximum_level=standard", "maximum_level=administrator", "backend=\n", "backend=direct\n", "backend_ready=0", "backend_ready=1", "transport_already_elevated=0", "transport_already_elevated=1").Replace(windows), true},
		{"windows CRLF", strings.ReplaceAll(windows, "\n", "\r\n"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, ok := verifiedFactsFrame(CommandResult{Stdout: tc.frame}, tc.windows); !ok {
				t.Errorf("valid producer state rejected: %s", tc.frame)
			}
		})
	}
}

func TestWindowsFactsCommandSize(t *testing.T) {
	for _, s := range []string{windowsPrivilegeProbeScript("1"), windowsFactsProbeScript("1")} {
		if n := len(buildPowerShellCommand(s)); n > 8000 {
			t.Fatalf("facts command consumes shell headroom: %d", n)
		}
	}
}
