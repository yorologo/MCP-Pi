package remote

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func fixturePublicKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

func TestGatewaySSHSetupUsesOnlyConfiguredPublicCompanion(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "custom")
	t.Setenv("MCP_GATEWAY_SSH_IDENTITY_FILE", path)
	public := fixturePublicKey(t)
	if err := os.WriteFile(path, []byte("private-fixture-not-a-key"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := NewSSHTransport().PublicKeySetup("linux"); got["ok"] != false || got["verify_command"] == nil {
		t.Fatal("missing public key accepted")
	}
	if err := os.WriteFile(path+".pub", []byte(public+" comment-with-'$(fixture)'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(public))
	if err != nil {
		t.Fatal(err)
	}
	for _, platform := range []string{"linux", "android-termux", "windows"} {
		got := NewSSHTransport().PublicKeySetup(platform)
		if got["ok"] != true || got["public_key"] != public || got["fingerprint"] != ssh.FingerprintSHA256(key) {
			t.Fatalf("wrong public identity %s %#v", platform, got)
		}
		cmd := got["install_command"].(string)
		if !strings.Contains(cmd, public) || strings.Contains(cmd, "private-fixture") || strings.Contains(cmd, "$(fixture)") {
			t.Fatal("unsafe command")
		}
		verify := got["verify_command"].(string)
		if !strings.Contains(verify, "-E sha256") {
			t.Fatal("missing fingerprint command")
		}
		if platform == "android-termux" && !strings.Contains(verify, "$PREFIX/etc/ssh") {
			t.Fatal("wrong Termux key directory")
		}
		if platform == "windows" && !strings.Contains(cmd, "Select-String") {
			t.Fatal("missing Windows duplicate check")
		}
	}
	for _, raw := range []string{"not a key", public + "\n" + public, "restrict " + public, "-----BEGIN OPENSSH PRIVATE KEY-----"} {
		if err := os.WriteFile(path+".pub", []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if got := NewSSHTransport().PublicKeySetup("linux"); got["ok"] != false {
			t.Fatal("invalid public companion accepted")
		}
	}
}

func TestPOSIXPublicKeyInstallIsIdempotentAndPreservesRestrictions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX installation validated on Unix")
	}
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("POSIX shell unavailable")
	}
	dir := t.TempDir()
	public := fixturePublicKey(t)
	path := filepath.Join(dir, "gateway.pub")
	if err := os.WriteFile(path, []byte(public), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := sshSetupFromPublicFile(path, "linux")["install_command"].(string)
	home := filepath.Join(dir, "fixture-home")
	if err := os.Mkdir(home, 0700); err != nil {
		t.Fatal(err)
	}
	run := func() {
		t.Helper()
		c := exec.Command(shell, "-c", cmd)
		c.Env = append(os.Environ(), "HOME="+home)
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("install: %v %s", err, out)
		}
	}
	run()
	run()
	keys := filepath.Join(home, ".ssh", "authorized_keys")
	got, err := os.ReadFile(keys)
	if err != nil || strings.Count(string(got), public) != 1 {
		t.Fatalf("duplicate install %v", err)
	}
	restricted := "restrict " + public + "\n"
	if err := os.WriteFile(keys, []byte(restricted), 0600); err != nil {
		t.Fatal(err)
	}
	run()
	got, err = os.ReadFile(keys)
	if err != nil || string(got) != restricted {
		t.Fatal("existing restricted key changed or duplicated")
	}
}

func TestGeneratedSSHSetupParseWithNativePowerShell(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("native PowerShell required")
	}
	path := filepath.Join(t.TempDir(), "fixture.pub")
	if err := os.WriteFile(path, []byte(fixturePublicKey(t)), 0600); err != nil {
		t.Fatal(err)
	}
	got := sshSetupFromPublicFile(path, "windows")
	parser := "$src=[Console]::In.ReadToEnd();$tokens=$null;$errors=$null;$null=[System.Management.Automation.Language.Parser]::ParseInput($src,[ref]$tokens,[ref]$errors);if($errors.Count -gt 0){$errors | ForEach-Object {$_.Message} | Write-Error;exit 1}"
	for _, name := range []string{"install_command", "verify_command"} {
		cmd := exec.Command("powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", parser)
		cmd.Stdin = strings.NewReader(got[name].(string))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", name, err, out)
		}
	}
}
