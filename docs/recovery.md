# Recovery and troubleshooting

Use the same lifecycle primitives as normal operation. Do not invent a second recovery path because a component is unhealthy.

## Diagnose before mutating

Start with:

    systemctl status mcp-gateway.target
    sudo -u mcp-gateway mcp-gateway status
    sudo -u mcp-gateway mcp-gateway doctor

Then inspect the relevant unit journal; the canonical logging commands are listed in [operations.md](operations.md). A live process does not imply readiness.

## Common failures

### Installation has no compatible binary

Use an official release bundle on the ARMv6 appliance. A source checkout only builds when Go is already available; the installer does not install a compiler.

### Candidate check fails

Run:

    ./install.sh --check

Read the first explicit error. This checks candidate integrity/contract only; the real installer separately validates host preconditions. Do not continue without a successful check if you chose to run it.

### Registry schema is not current

`status` is intentionally non-mutating. Do not repeatedly restart services hoping for an implicit migration.

For a manual coordinated recovery:

1. create/verify a backup;
2. stop `mcp-gateway.target`;
3. run `mcp-gateway migrate`;
4. run `status`;
5. start the target and run Doctor.

Normal install/update performs its supported migration inside the installer lifecycle.

### Admin is unreachable

Admin binds to loopback by default. Verify the SSH port forward, then inspect:

    systemctl status mcp-gateway-admin
    journalctl -u mcp-gateway-admin

### Initial Web setup token expired or unavailable

Use the local CLI on the appliance:

    sudo -u mcp-gateway mcp-gateway setup

If an Admin is configured but disabled or credentials were lost, use the documented deliberate credential-recovery path in [configuration.md](configuration.md). Do not recreate bootstrap credentials or expose Admin on the LAN to work around this failure.

### MCP /ready fails

Inspect:

    systemctl status mcp-gateway-mcp
    journalctl -u mcp-gateway-mcp
    sudo -u mcp-gateway mcp-gateway doctor

Core/Registry initialization failure intentionally keeps readiness unavailable.

### Target unreachable or moved

Check endpoint, SSH credentials, Target enablement and the pinned host key. A changed host key must be investigated; it is never auto-trusted.

For Android/Termux Targets, `Bad packet length` / `Connection corrupted` can also indicate bytes were injected into the SSH transport by the Android process environment rather than a host-key or cipher problem. One observed case was Bionic systrace output (`B|...|...E|`) caused by enabled Bionic tracing. Inspect the Target locally and start `sshd` from a clean loader environment before changing SSH cryptography or trust. Android's Bionic tracing implementation is documented upstream at <https://android.googlesource.com/platform/bionic/+/refs/heads/main/libc/bionic/bionic_systrace.cpp>.

If a diagnostic trace ever captures private-key contents, treat that client key as compromised and rotate it through the normal SSH identity workflow. Deleting the local trace does not remove copies already exposed elsewhere.

### Appliance disappears from the LAN

If both the OpenAI tunnel and direct SSH to the appliance disappear together, diagnose the network/USB layer before restarting `mcp-gateway-tunnel.service`.

After connectivity returns, preserve evidence first:

    journalctl -k --since '<start>' --until '<end>'
    journalctl -u NetworkManager.service -u wpa_supplicant.service --since '<start>' --until '<end>'
    journalctl -u mcp-gateway-network-recovery.service --since '<start>' --until '<end>'

If the optional network recovery timer is enabled, verify it is active and run its non-mutating precondition check:

    systemctl is-enabled mcp-gateway-network-recovery.timer
    systemctl is-active mcp-gateway-network-recovery.timer
    sudo /bin/sh /home/mcp-gateway/mcp-gateway/config/systemd/mcp-gateway-network-recovery --check

A healthy route migration or successful network-recovery action now refreshes the USB baseline and recycles an already-active OpenAI tunnel once, because long-poll sockets can remain stale across interface changes. Manual tunnel restart should therefore be a diagnostic exception rather than the normal recovery path. Do not add global USB autosuspend overrides, replace the in-kernel Wi-Fi driver, reboot the appliance or create a second watchdog merely because the tunnel was stale. Escalate only from evidence showing the failing layer.

### TOOL_NOT_ALLOWED

Check client enablement, scoped Grants and **Check Effective Access**. `tools/list` is policy-filtered and can expose fewer tools than the Core catalog.

### WRITES_DISABLED / TARGET_SHELL_DISABLED

Confirm the relevant Project/Grant and global switch instead of bypassing the denial; see [configuration.md](configuration.md) and [security.md](security.md).

### Windows Project path missing or inaccessible

Treat NOT_FOUND and PERMISSION_DENIED as different failures. NOT_FOUND means the path probe could not resolve an item; PERMISSION_DENIED means the SSH identity reached the Target but Windows denied access to the requested path or its parent. Fix NTFS access at the narrowest scope required by the Project instead of broadening the SSH account or making it Administrator.
When available, target_status facts expose the effective Windows identity together with the observed HOME and USERPROFILE paths; use those values as diagnostic evidence rather than rewriting the host automatically.

For a dedicated standard SSH account whose Project lives under another user's profile, grant only directory traversal on required parent directories and the Project's intended read/write rights on the Project root. Do not grant access to the whole profile.

If Win32-OpenSSH accepts the account but its server log shows a relative AuthorizedKeysFile being resolved under the wrong home (for example C:\WINDOWS\.ssh\authorized_keys), first verify the offered public-key fingerprint and the host log. A host-side Match User <account> with an absolute AuthorizedKeysFile C:/Users/<account>/.ssh/authorized_keys is a recovery workaround for that proven condition, not a default MCP-Pi configuration. Validate sshd_config before restarting sshd.

### Privileged Target command denied

Check ordinary shell/task authorization first, then `target_admin`, Target privilege policy, approval/boot identity and the verified privilege backend.

### Backup or restore fails

Do not copy a live SQLite database as an ordinary file. Use the Go backup/restore commands and inspect their explicit filesystem/write, integrity and quiescence errors.

### Reboot fails

Do not grant general sudo to work around a reboot failure. Gateway reboot uses the constrained native mechanism described in [security.md](security.md).

### Update/deployment interrupted

Preserve rollback evidence. Do not start a second deployment merely because the control session disappeared; maintainers should inspect the resumable deployment job as described in `CONTRIBUTING.md` in a source checkout.

## Installer rollback

For an installer-managed update:

    sudo /home/mcp-gateway/mcp-gateway/install.sh --rollback

Rollback first validates that the previous runtime, installer rollback metadata and required Registry snapshot are present. When a snapshot is required, the previous runtime's read-only `status` checks SQLite integrity and its Registry contract before the installer stops any services. A failed preflight leaves the current lifecycle and rollback evidence intact; inspect the reported error rather than bypassing the gate. It then stops the control plane, proves runtime quiescence before mutation, restores the matching pre-install Registry snapshot without migration, restores previous runtime/system assets and service state, and requires Doctor before reporting `ROLLBACK_VERIFIED`. Cleanup after a failed first installation also requires proven quiescence. If the manager cannot prove that the runtime stopped, the installer returns failure and preserves the candidate runtime, Registry and rollback metadata instead of deleting or restoring them while a service could remain active.

If an update was interrupted while rollback metadata was being promoted, invoke the canonical installer again rather than reconstructing state manually; it recovers the last complete rollback set before proceeding.

## Registry backup and restore

Create a backup:

    sudo -u mcp-gateway mcp-gateway backup

Manual backup defaults to 60 seconds; use `backup -timeout 3m` for a larger verified snapshot (maximum 3 minutes). The installer uses that explicit lifecycle budget for a verified online preflight snapshot before stopping any runtime service, then takes a second verified snapshot after proving quiescence. Only the stopped snapshot becomes the rollback pointer, so writes committed after the online copy are not lost. The online snapshot is retained under normal managed retention. The second copy adds time to the maintenance window; if it fails, the Registry changes presence, or runtime quiescence is lost, activation is refused before moving or migrating the current runtime. Do not bypass the snapshot gate or substitute a live file copy. Backup errors identify the copy or inspection phase; a timeout alone does not prove the cause of slow progress.

For manual restore, stop the appliance:

    sudo systemctl stop mcp-gateway.target

Then:

    sudo -u mcp-gateway mcp-gateway restore <backup.db>

Restore verifies the standalone backup and preserves its schema exactly; it does not migrate. Sources with SQLite WAL, shared-memory or rollback-journal sidecars or file links are rejected rather than restoring pages not represented by the backup SHA-256. Installer rollback checks this standalone-file requirement before stopping the current runtime, including when the previous runtime predates this requirement. Keep the backup file unchanged during inspection and restore; these observations do not lock out a concurrent external writer. Use a fresh SQLite online backup from a live Registry instead of copying its database files. On a systemd host, restore and migration require a complete bounded observation of all Registry users and schedulers, not merely a nonzero `is-active` result. Missing units must be observed inactive; query errors, malformed or partial states and transitions block mutation. Restore rechecks after its pre-restore backup before modifying the destination. Keep the appliance stopped throughout; an observation is not a lock against concurrent service starts.

If the runtime needs a newer directly supported schema, migrate explicitly while the appliance remains stopped:

    sudo -u mcp-gateway mcp-gateway migrate

Then:

    sudo systemctl start mcp-gateway.target
    sudo -u mcp-gateway mcp-gateway doctor --check-targets

## Disaster recovery

The supported contract is:

1. reinstall an immutable MCP-Pi runtime;
2. restore the Registry from a verified backup;
3. reprovision private SSH/host/tunnel credentials from their authoritative secure source;
4. verify identity, readiness and effective access.

MCP-Pi does not maintain a second supported archive of all host secrets.

## Recovery acceptance

Verify what applies:

- Registry integrity and runtime compatibility;
- `mcp-gateway.target` enabled/active;
- Admin and MCP readiness;
- maintenance timer/postboot state;
- optional ingress when enabled;
- Target SSH identity/reachability;
- client/grant effective access;
- deployment provenance when relevant.

Do not declare recovery complete from a zero exit code or process state alone.


### ADB Registry compatibility

v1.7.0 introduces Registry schema 7 with a separate Wi-Fi selector. Older runtime versions must not open a schema 7 Registry; when rolling back, restore the verified pre-upgrade Registry together with the corresponding older runtime through the canonical installer recovery procedure. Do not lower `PRAGMA user_version`, remove columns manually or reinterpret an ADB Target as SSH. A failed ADB connection never requires weakening SSH host-key checks or starting Shizuku.
