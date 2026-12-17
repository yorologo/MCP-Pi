package remote

import (
	"io"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Read only the public companion of the exact identity selected by the SSH
// transport. Never fall back to a different account key or read private keys.
func (s *SSHTransport) PublicKeySetup(platform string) map[string]any {
	return sshSetupFromPublicFile(s.IdentityFile+".pub", platform)
}

func sshSetupFromPublicFile(path, platform string) map[string]any {
	out := map[string]any{"ok": false}
	// Host verification is independent of gateway authentication.
	switch platform {
	case "windows":
		out["verify_command"] = "Get-ChildItem -LiteralPath (Join-Path $env:ProgramData 'ssh') -Filter 'ssh_host_*_key.pub' | ForEach-Object { ssh-keygen -l -E sha256 -f $_.FullName }"
	case "linux", "android-termux":
		base := "/etc/ssh"
		if platform == "android-termux" {
			base = "\"$PREFIX/etc/ssh\""
		}
		out["verify_command"] = "for key in " + base + "/ssh_host_*_key.pub; do [ -f \"$key\" ] && ssh-keygen -l -E sha256 -f \"$key\"; done"
	}

	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 8192 {
		return out
	}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) || !current.Mode().IsRegular() {
		return out
	}
	data, err := io.ReadAll(io.LimitReader(f, 8193))
	if err != nil || len(data) > 8192 {
		return out
	}
	// Reject multiple lines, authorization options and unsupported key types;
	// discard comments rather than interpolate untrusted text into commands.
	line := strings.TrimSpace(string(data))
	if strings.ContainsAny(line, "\r\n") {
		return out
	}
	key, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil || len(options) != 0 || len(strings.TrimSpace(string(rest))) != 0 {
		return out
	}
	switch key.Type() {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoRSA, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
	default:
		return out
	}
	public := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	fields := strings.Fields(public)
	if len(fields) != 2 {
		return out
	}
	// Canonical algorithm and base64 only; no user-controlled shell syntax.
	out["ok"] = true
	out["public_key"] = public
	out["fingerprint"] = ssh.FingerprintSHA256(key)
	blob := fields[1]
	if platform == "windows" {
		out["install_command"] = "$ErrorActionPreference = 'Stop'\n" +
			"$dir = Join-Path $HOME '.ssh'\n" +
			"New-Item -ItemType Directory -Force -Path $dir | Out-Null\n" +
			"if ((Get-Item -LiteralPath $dir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected SSH directory' }\n" +
			"$file = Join-Path $dir 'authorized_keys'\n" +
			"if (Test-Path -LiteralPath $file) { $item = Get-Item -LiteralPath $file -Force; if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unexpected key file' } } else { New-Item -ItemType File -Path $file | Out-Null }\n" +
			"if (-not (Select-String -LiteralPath $file -SimpleMatch -Quiet -Pattern '" + blob + "')) { Add-Content -LiteralPath $file -Encoding ascii -Value @('', '" + public + "') }"

	} else if platform == "linux" || platform == "android-termux" {
		out["install_command"] = "(\nset -eu\numask 077\nd=\"$HOME/.ssh\"\n[ ! -L \"$d\" ]\nmkdir -p \"$d\"\nchmod 700 \"$d\"\nf=\"$d/authorized_keys\"\n[ ! -L \"$f\" ]\n[ ! -e \"$f\" ] || [ -f \"$f\" ]\ntouch \"$f\"\nchmod 600 \"$f\"\nif grep -Fq -- '" + blob + "' \"$f\"; then :; else\n  rc=$?; [ \"$rc\" -eq 1 ]\n  printf '\\n%s\\n' '" + public + "' >> \"$f\"\nfi\n)"

	}
	return out
}
