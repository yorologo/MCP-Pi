# MCP-Pi Gateway

![Mini, official MCP-Pi mascot](mcp-adapter/internal/brand/assets/mini-web.svg)

MCP-Pi is a small private MCP security gateway for delegating controlled work to authorized Targets. It does not run an LLM. One Go runtime authenticates clients, evaluates policy, audits decisions and performs bounded operations over pinned SSH.

Machine-readable version and compatibility authority is `manifest.json`, `compatibility.json` and `mcp-gateway version --json`. Published software is identified by immutable Git tags/GitHub Releases; a running appliance is authoritative only for its own live deployment provenance and acceptance evidence.

## Principles

MCP-Pi follows **KISS + Reuse First + Least Privilege + Deny by Default + Fail Closed + Evidence Before PASS**.

- one Go Core and one SQLite Registry authority;
- explicit Client → Target → Project → capability grants;
- pinned SSH host identity;
- structured tools preferred over trusted shell;
- Target administrative privilege is a separate authorization gate;
- root-owned runtime with service-owned mutable state;
- no runtime fallback when Core/Registry state is unavailable.

## Optional Android ADB diagnostics

The development version introduces Android Wi-Fi diagnostic Targets alongside existing SSH/Termux Targets. It does not require Shizuku or Termux on the Android device for `android_status`. An explicitly installed and authorized local ADB host daemon is required. Follow [Android Wi-Fi diagnostics](docs/configuration.md#android-wi-fi-diagnostics) after the version is released. Existing installations do not enable ADB automatically.

## Quick start

### 1. Obtain MCP-Pi

For the reference Raspberry Pi appliance, use an official [GitHub Release](https://github.com/yorologo/MCP-Pi/releases) bundle. It includes the Linux ARMv6 binary and does not require a compiler. On the appliance, check `uname -m` and use a compatible binary on a Linux host running systemd. The published ARMv6 bundle is not a Windows or Android installer.

Download the matching `.tar.gz` and `.tar.gz.sha256` assets from the **same release**, into a new private directory. In that directory, replace the example filenames below with the exact downloaded names:

    bundle='REPLACE_WITH_DOWNLOADED_ARCHIVE.tar.gz'
    sha256sum -c "$bundle.sha256" && tar -xzf "$bundle"
    # Enter the extracted MCP-Pi version directory, then:
    sha256sum -c SHA256SUMS

Run each command only after the previous one succeeds. A checksum verifies integrity, not an independent signature. Do not execute an unverified archive or use a source archive as a compiled release.

For development or a machine with Go already installed:

    git clone https://github.com/yorologo/MCP-Pi.git
    cd MCP-Pi

A source checkout uses the same installer only when a compatible prebuilt gateway is present or Go is already installed. The installer never installs a compiler. Published software is identified by immutable Git tags/GitHub Releases.

### 2. Install and start

    sudo ./install.sh

The installer validates preconditions, installs the runtime, creates or explicitly migrates the Registry, installs systemd units, starts the canonical `mcp-gateway.target` and runs Doctor. Require `INSTALL_VERIFIED` before continuing. If it fails, stop and follow [Recovery](docs/recovery.md); do not bypass rollback protection. Installation is not proof of client connectivity. The installer reports `bootstrap=complete` or `bootstrap=required` separately. For a read-only check use `sudo -u mcp-gateway mcp-gateway setup -check` (exit 3 means setup is required).

Optional non-mutating candidate validation:

    ./install.sh --check

A successful candidate-only check emits `CANDIDATE_CHECK=PASS`; it is not proof that the current host is installable.

### 3. Complete Admin bootstrap

A fresh interactive install can configure Admin directly. A fresh non-interactive install creates a private, 15-minute one-time token for `/setup` and prints only the local token-file path.

For Web setup, keep the token private, read it on the appliance using the token-file command printed by the installer, and enter it at `/setup` through the local or forwarded Admin address. If it expires, use local CLI setup instead.

Local first-time setup (also the recovery path for an expired token):

    sudo -u mcp-gateway mcp-gateway setup

Interactive first-time setup asks for the password twice. If an Admin already exists, this command is idempotent and leaves its password unchanged; automation or deliberate credential recovery can provide a replacement through the existing `--password-stdin` path from a protected stdin source.

Admin binds to loopback by default. From another machine, use an SSH port forward instead of exposing Admin unnecessarily:

    ssh -N -L 127.0.0.1:8080:127.0.0.1:80 USER@APPLIANCE

Replace USER and APPLIANCE with your SSH login and host; keep the SSH session open. Then open `http://127.0.0.1:8080/` (or `/setup` for a fresh Web bootstrap). Use the appliance itself for `http://127.0.0.1/`. If Admin has a deliberate port override, forward to that port.

### 4. Minimal configuration

Use the Admin web console for day-to-day configuration. See the [web administration coverage](docs/configuration.md#web-administration-coverage) for available controls and remaining host-level prerequisites.

In Admin Console:

1. add a Target and verify its pinned SSH host identity;
2. add a Project root and, when possible, allowlisted Tasks;
3. register the AI/MCP client;
4. grant only the capabilities it needs;
5. use **Check Effective Access** before enabling broader permissions.

Fresh Registry defaults keep structured writes and trusted shell disabled.

### 5. Verify

    sudo -u mcp-gateway mcp-gateway status
    sudo -u mcp-gateway mcp-gateway doctor

Use `doctor --check-targets` when remote Target reachability must participate in the verdict. Review warnings rather than treating a configured Target as reachable. Then follow [Connecting AI clients](docs/configuration.md#connecting-ai-clients) and request live `health` through the chosen client. Confirm the response comes from your gateway, then perform an authorized read of a test Project and inspect Activity. Keep writes and shell disabled until needed. A healthy service, configured grants and live client access are distinct milestones.

## Normal operation

systemd owns service lifecycle through `mcp-gateway.target`. The Go CLI provides `status`, `doctor`, `backup` and `maintenance`. Exact operational commands and logging are in [Operations](docs/operations.md).

Normal update commands and lifecycle verification are in [Operations](docs/operations.md). Installer rollback, Registry restore and schema recovery are in [Recovery](docs/recovery.md). Maintainer release/deployment procedure belongs only in `CONTRIBUTING.md`.

## Documentation

| Need | Source |
| --- | --- |
| Install, bootstrap, first run | this README |
| Admin, Targets, Projects, Clients, ChatGPT/Gemini connection and ingress | [docs/configuration.md](docs/configuration.md) |
| Start/stop, health, update, maintenance, logs, benchmark | [docs/operations.md](docs/operations.md) |
| Rollback, troubleshooting, backup/restore, disaster recovery | [docs/recovery.md](docs/recovery.md) |
| Components, lifecycle and compatibility semantics | [docs/architecture.md](docs/architecture.md) |
| Authorization, privilege and security invariants | [docs/security.md](docs/security.md) |
| Development, CI, release and deployment (source checkout) | `CONTRIBUTING.md` |
| Automation-specific rules (source checkout) | `AGENTS.md` |
| Change history | [CHANGELOG.md](CHANGELOG.md) |

Historical reconstruction belongs to Git history rather than a parallel documentation tree in HEAD.
