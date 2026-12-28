# Operations

## Health

Non-mutating Registry/runtime compatibility:

    sudo -u mcp-gateway mcp-gateway status

Appliance health:

    sudo -u mcp-gateway mcp-gateway doctor

Include remote Target reachability when needed:

    sudo -u mcp-gateway mcp-gateway doctor --check-targets

A running process is not readiness evidence. The Dashboard reports local Core availability, not an MCP network probe. Doctor first reads required Admin/MCP, maintenance timer and postboot runtime state in one bounded systemd observation, then uses a separate bounded observation for optional ingress and network-recovery runtime/enablement. A failed optional inventory cannot erase required runtime evidence. Each optional state and enablement pair comes from the same complete observation. Unknown, malformed or unavailable state does not prove disabled ingress or a healthy recovery service: required runtime observations fail, optional unknown observations warn, and only proven non-enabled ingress is skipped. A maintenance timer must be active under the canonical target; it need not be independently enabled. Doctor is the normal appliance verdict; Doctor requires a direct MCP/Gemini `/ready` response with HTTP 200, bounded JSON, status `ready` and matching gateway/API/protocol versions for the running build. Redirects and incomplete, oversized or contradictory responses do not prove readiness. Admin page availability permits only the same-origin first-run Login-to-Setup redirect. These checks do not prove an authenticated client session, exact remote deployment SHA or future availability. Doctor checks Client Registry enrollment using registered and enabled counts, not client notes or provider connectivity. An unreadable inventory or invalid enabled flag is a required diagnostic failure. The client entrypoint remains unevaluated by Doctor even when enabled clients exist; for external access, verify a live client call separately.

## Start, stop and restart

`mcp-gateway.target` is the canonical lifecycle unit. Required services/timer join that target; optional ingress joins it only when explicitly enabled.

    sudo systemctl start mcp-gateway.target
    sudo systemctl stop mcp-gateway.target
    sudo systemctl restart mcp-gateway.target

After a manual restart, verify:

    sudo -u mcp-gateway mcp-gateway doctor

Do not add wrapper scripts around normal service lifecycle; systemd is the service manager.

## Daily operating model

Admin Console modifies the same Registry used by MCP. Prefer structured capabilities and allowlisted Tasks. Keep writes/shell disabled until needed and use **Check Effective Access** before broadening permissions.

Kill switches are denials, not warnings:

- `gateway_enabled` gates delegated operations globally;
- `writes_enabled` gates structured filesystem mutation;
- `shell_enabled` gates trusted Target shell.

Diagnostic/recovery commands remain available so a disabled gateway can still be inspected.

## Target privilege

Administrative execution is a second authorization gate; [security.md](security.md) is the source for Grants, approvals and privilege-backend semantics. During routine maintenance keep scope narrow and treat Doctor privilege-hygiene warnings as review items. Doctor evaluates configured privilege policies and wildcard scopes with the same whitespace normalization as execution, including legacy Registry values; invalid enabled policies are reported separately. These warnings are not proof of effective Client access or a privilege operation. Target diagnostics read configured Target metadata and selected reachability probes, not unrelated Project IDs or Task definitions; grant warnings are independently evaluated. Required Registry integrity and relevant Target records still must be readable; a failed grant scan is reported as incomplete rather than using partial results.

A remote command/task that exits non-zero is an execution error. MCP-Pi preserves stdout/stderr/exit code in the structured result rather than treating transport success as command success.

## Backup

Canonical Registry backup (use a private destination and verify the success result before relying on it):

    sudo -u mcp-gateway mcp-gateway backup

This uses SQLite online backup and records verification evidence. Backup copies at most 128 pages per API step and checks cancellation between steps; one SQLite step or the final sync can still exceed the remaining deadline. The source database connection is held during the copy; other connections can operate between steps subject to SQLite locking. Restore retains its existing single-step behavior. A verified backup is published from a private same-directory temporary file using Linux's atomic non-replacing rename (RENAME_NOREPLACE); unsupported filesystems fail closed. The verified file is synchronized before rename and the containing directory afterward; a synchronization error prevents the backup being accepted for retention. See [rename(2)](https://man7.org/linux/man-pages/man2/rename.2.html) and [fsync(2)](https://man7.org/linux/man-pages/man2/fsync.2.html), consulted 2026-12-07, applicable to the Linux 6.18 appliance and Android development host (filesystem support must be verified). Interrupted temporary files are not managed backups and must not be restored or treated as verification evidence. MCP-Pi does not define a second appliance-wide secret backup format.

## Maintenance

    sudo -u mcp-gateway mcp-gateway maintenance

Maintenance creates a verified Registry backup, rotates only MCP-Pi-managed backup classes, protects the snapshot referenced by the active installer rollback set, runs Doctor including the required live SQLite integrity check and requires its final audit record before reporting success. Unknown/manual backup names are not pruned. Installer rotation is skipped when the active rollback metadata cannot be read or validated, or a staged/interrupted rollback set is present; no pre-install snapshots are removed in that case. Normal backup rotation, Doctor and backed-up activity retention can still complete. The result and final audit report incomplete maintenance (ROLLBACK_METADATA_UNAVAILABLE), with the preserved backup and committed progress. A new installation makes the root-owned rollback directory searchable (not writable) by the service group and exposes only the Registry pointer or absent marker as group-readable metadata for rotation. Legacy inaccessible metadata is not assumed absent; review it through the installer recovery procedure rather than deleting snapshots to suppress the warning. Managed rotation observes regular files before sorting and rechecks observed identity before removal. These checks do not constitute an atomic filesystem transaction or a defense against a compromised local account. Concurrent maintenance is rejected by a process-independent lock. Activity retention is applied only during maintenance, after a verified SQLite backup covers the pre-backup activity cutoff. Maintenance matches the published standalone backup against its verified size and SHA-256 once before rotation and retention (equal bytes do not require a second SQLite integrity scan), and rechecks its file identity, change time and absence of sidecars before rotation and within each retention transaction before deletion and after its audit. A lost, changed or unverifiable receipt stops retention; completed batches remain audited. These point-in-time checks cannot make backup storage and live SQLite deletion an atomic transaction. The current configured retention is validated and each deletion batch (at most 1,000 rows) and its audit event commit atomically. A later failed batch cannot undo previously committed batches; failure responses report committed progress and do not claim maintenance completion. A subsequent maintenance run creates a new verified backup before continuing. The retention policy is read again in each write transaction. New activity beyond the cutoff is preserved; the retention count is a target, not a hard cap between maintenance runs. Backups remain subject to the documented rotation; export required long-term evidence separately. The authenticated Activity table and LIVE mode project at most 512 detail bytes per visible row; use View detail for all stored bytes in 16 KiB ranges and download the exact bytes of each range. Invalid UTF-8/control bytes are represented as escaped text rather than silently replaced. Retention may remove a row between reads; missing rows return not found. Historical stored audit content is unchanged. No automatic VACUUM is performed. CLI maintenance reports the number of removed activity rows; its final audit record also includes this count. Writable Registry connections reserve the writer at explicit transaction start, avoiding read-to-write lock upgrades under contention. The existing five-second SQLite busy timeout and journal mode remain unchanged.

Maintenance reports update-file observations separately from verified operating state. The legacy `security_updates` text identifies a bounded, historical log observation or absent/unavailable file evidence, not a current upgrade or reboot-policy verdict. The additive `security_updates_evidence` fields distinguish log/configuration file states and explicitly mark effective policy, automatic reboot, service state and package installation as unverified. A file name, empty log, or absent path cannot prove security-only updates, active service, disabled automatic reboot or missing software. The Admin maintenance result shows the small localized evidence labels without copying the raw log into the session. No apt commands, policy changes or updates are performed by that observation.

The CLI defaults to 60 seconds and accepts an explicit bounded `-timeout` up to 3m. Scheduled maintenance requests 3m at Nice=5 and has a 210-second systemd start cap. This separates the scheduled backlog budget from interactive HTTP (Admin explicit heavy operations up to 3m with a request-scoped write deadline; MCP backup/maintenance 55s), without raising global HTTP write deadlines. Retention reserves five seconds of its caller's deadline for final audit and response; native I/O may still take longer to unwind. CLI and the final audit include phase timings. These budgets are configuration limits, not a guarantee of completion.

Registry backup and maintenance record the same request ID in the required intent and terminal outcome, including failures and committed retention progress; direct Admin calls receive a generated ID. The nested maintenance backup shares that ID but has its own action pair. Terminal audit uses a bounded two-second local context independent of request cancellation. Failure to record it returns AUDIT_UNAVAILABLE (or BACKUP_FAILED for the outer maintenance), preserving verified artifact or committed-progress information when available; a prior operation error code is retained in the result. Neither failure nor cancellation proves rollback or permits replay. If the nested backup was verified but its final audit failed, maintenance stops before rotation or retention. Process termination or an unavailable audit sink can still leave an intent without an outcome.

From Admin → Maintenance, choose local diagnostics or diagnostics including Targets. Opening the page does not automatically scan the Registry. Contract Versioning displays the running binary’s supported versions, including the supported Registry schema, not a live client compatibility or Registry integrity check. Explicit backup, verification and maintenance requests use the canonical Core operations with a three-minute budget on a supported HTTP connection (25 seconds if the writer cannot extend its deadline). Only one heavy operation per Admin process is accepted at a time; Core still owns its cross-process maintenance lock. Keep the browser request open; client cancellation propagates to the operation. A timeout or partial result is not completion; review Activity before retrying. Scheduled maintenance and the bounded local CLI remain available for recovery. The normal HTTP write timeout is unchanged.

Use **Verify integrity** next to a private backup file to run read-only SQLite integrity inspection, show the backup schema, size and current SHA-256. It does not restore the database or compare against an independently trusted checksum. Missing, linked, non-private, changed or invalid files are not accepted as verified, nor are backups with SQLite WAL, shared-memory or rollback-journal sidecars; the digest must identify a standalone, stable file. Do not edit a backup during inspection or restore. Audit attempt and outcome are required.

The maintenance timer is part of the appliance lifecycle; the maintenance oneshot itself is not restart-coupled to `mcp-gateway.target`.

## Logs

journald is the runtime log authority:

    journalctl -u mcp-gateway-admin
    journalctl -u mcp-gateway-mcp
    journalctl -u mcp-gateway-maintenance
    journalctl -u mcp-gateway-postboot

Use the corresponding Gemini/Cloudflare/tunnel unit journal when an optional ingress is enabled.

The Dashboard counts registered Targets, Projects and AI Clients without loading Project Tasks or Client notes, and its recent Activity table reads metadata without detail. Inventory counts do not validate configuration contents, reachability or effective access; use the corresponding review and diagnostic pages. Full Activity remains available for audit details.

Use Admin → Activity Audit → Recent execution summary for a bounded, on-demand overview. It reads metadata from the last 1,000 Activity rows in ID order, displays up to 12 actors, and counts only RUN_COMMAND/RUN_TASK attempts and outcomes. It does not inspect detail, issue a full-history count, or poll. Duration percentiles use recorded nonnegative outcome durations. Legacy ERROR events and other tools are not included; never interpret the attempt/outcome difference as a count of unfinished requests. Explicit DENY events are distinguished from other failed activity. Dashboard, Activity history and LIVE use the same result classification, and history/LIVE filters match the displayed labels; legacy ASCII case and surrounding whitespace in actions are normalized for classification only. An invalid recorded success flag is shown as UNKNOWN, never PASS; it can be filtered without hiding other readable records. The recent execution summary uses the same normalized action and outcome classification; an invalid execution flag makes that summary unavailable rather than inventing a count. Historical execution failures without a code remain unclassified.

## Network recovery

MCP-Pi can optionally monitor the appliance LAN path with the packaged `mcp-gateway-network-recovery.timer`. It is deliberately **disabled by default**: first prove that the current default-route interface is USB-backed, managed by NetworkManager and that its local gateway responds to the bounded probe:

    sudo /bin/sh /home/mcp-gateway/mcp-gateway/config/systemd/mcp-gateway-network-recovery --check

Only after `NETWORK_RECOVERY_CHECK=PASS` should an operator enable it:

    sudo systemctl enable --now mcp-gateway-network-recovery.timer

The timer runs once per minute. Each run re-evaluates the current default-route interface before consulting the saved USB baseline, so a healthy route migration replaces stale baseline state instead of mutating the old interface. Recovery requires three consecutive LAN failures. It first asks NetworkManager to reconnect the currently active/last verified interface; only if that fails, a previously verified USB interface may be unbound/rebound from its recorded driver. USB rebinds are rate-limited to once per 15 minutes. Unknown interfaces, non-USB drivers, a current route that conflicts with stale baseline state, missing baseline state or unavailable bind/unbind controls fail closed without mutation.

The probe targets the current local default gateway, not DNS or Internet. After a verified route change or successful network recovery, it asks systemd to recycle an already-active optional OpenAI tunnel once so stale control-plane connections are discarded. It does not restart required MCP services and never reboots the appliance.

Operational evidence is in journald:

    journalctl -u mcp-gateway-network-recovery.service
    journalctl -u mcp-gateway-network-recovery.timer
    journalctl -k
    journalctl -u NetworkManager.service -u wpa_supplicant.service

Disable the optional timer without changing normal MCP-Pi lifecycle:

    sudo systemctl disable --now mcp-gateway-network-recovery.timer

## Performance

Activity LIVE is opt-in. It shows up to 25 matches within the latest 1,000 audit rows, refreshes every 10 seconds while visible and does not count the whole history. Pause LIVE to search older entries. System reports zram0 allocator-inclusive memory, original data, peak and selected compression algorithm when available; unavailable observations are not interpreted as zero.

MCP admission permits two simultaneous non-health invocations per Core instance. GATEWAY_BUSY means the requested operation was not started; retry after another operation has finished. This is not a global appliance concurrency limit and does not certify capacity under combined MCP/Admin load.


Measure before optimizing:

    sudo -u mcp-gateway mcp-gateway benchmark

The command reports measurements from the current execution. Development-host results are useful for regression detection but are not ARMv6 production evidence.

When performance matters, separate in-process Core latency from MCP HTTP overhead and SSH/network/Target execution, and record the exact deployed commit/hardware/configuration with the result.

Development Registry microbenchmarks: from `mcp-adapter`, run `go test -run '^$' -bench 'Benchmark(HealthSnapshot|ListTargets)$' -benchmem -count=3 ./internal/registry`. Use the same fixture, hardware and settings for comparisons. A race detector or active fuzz campaign unsupported by a development host must run on a supported validation host; seed-case tests alone are not active fuzzing.

## Update

For the published v1.6.16 release, an update on a busy or large Registry can stop at the required pre-install backup deadline. This is a safe refusal, not proof of installation. Do not bypass it. The explicit extended installer backup budget is part of the v1.6.17 candidate; use it only after that version is officially released.

Normal user/operator updates use the same installer as first installation:

    ./install.sh --check     # optional, non-mutating candidate validation
    sudo ./install.sh

The installer preserves the existing Registry/settings and private configuration, stages verified preflight rollback evidence before stopping services, verifies the final stopped Registry snapshot before activation, performs any supported schema migration explicitly, restarts the canonical appliance target and requires readiness/Doctor before reporting `INSTALL_VERIFIED`.

Exact compatibility values belong to `compatibility.json`, `manifest.json`, Registry migrations/tests and `mcp-gateway version --json`. Maintainer exact-commit promotion and release publication belong in `CONTRIBUTING.md`, not in the operator lifecycle.

## Recovery

Failure-oriented diagnosis, backup restore and rollback are in [recovery.md](recovery.md).


### SSH Target reachability

SSH Target reachability is checked by `target_status`, Doctor and the Admin connection test using a complete, bounded, single-line hostname observation. Empty, malformed or truncated output is a failed observation even when SSH exits successfully; optional facts are not requested after invalid hostname output. The hostname is diagnostic evidence, not a substitute for the pinned SSH host key. For target_status and Admin connection/privilege observations, the Target configuration revision is checked after the hostname and again before disclosure; the delegated tool also rechecks the applicable Client grants and gateway kill switch. Observed changes suppress the result and prevent starting further facts probes. Even a verified automatic endpoint recovery requires a fresh status request rather than presenting diagnostics for a changed configuration. A bounded slice of the caller deadline is reserved for these checks so optional backend timeout can still report verified base facts. These safeguards are point-in-time checks, not atomic remote cancellation. The Admin configuration form keeps local pinned identities and cached privilege approvals distinct from current observations; opening or re-rendering it never starts SSH commands or SSH keyscan. Use the explicit Check SSH Host Identity or Check Connection action for fresh observations.

### Optional ADB diagnostics

Doctor's SSH Target checks report Android Wi-Fi Targets as not evaluated. Use Admin Check Connection or the explicitly authorized `android_status` tool. A missing daemon is a controlled failure; MCP-Pi never starts it automatically. Inspect [configuration](configuration.md#android-wi-fi-diagnostics) for setup and revoke access if the device is lost.

### Recovering from MCP and live activity errors

MCP tool execution errors retain the existing code and message and include the request ID when supplied by the adapter. The additive error.recovery object has operation_state, action and guidance. not_started means the dispatch boundary proved the requested action was not started; unknown means there is no such proof. retry_after_capacity applies only to a rejected admission; submit a new authorized request after capacity becomes available, not a tight retry loop. For correct_request, check_access or check_readiness, correct the underlying issue first. For check_task_configuration (INVALID_TASK_DEFINITION), the operator must correct the stored Task before the agent submits a new request. For verify_state, inspect_result or check_target, inspect current state and returned evidence before repeating. An exit failure, timeout, cancellation after dispatch or lost audit result does not prove that remote effects were rolled back. The gateway does not automatically replay operations. Protocol/HTTP failures before a tool result and third-party provider errors may not carry this envelope. Existing codes and authorization remain authoritative; guidance is not permission. Tool outputs and some existing error messages may still contain authorized diagnostics, so do not publish them.

Activity LIVE retains the last successful displayed results when a refresh fails and marks them stale. It pauses new polls for at least 30 seconds after a transient failure, then resumes using the existing visible-tab polling interval; no new queue or process is created. On HTTP 401/403 it stops polling until the user refreshes the page and authenticates as needed. A successful replacement clears the warning. The old table is not evidence of a fresh observation. A normal navigation remains available if JavaScript or connectivity fails.

References reviewed 2026-12-09: MCP Tools specifications 2025-11-25 and 2026-07-28 (https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/specification/2025-11-25/server/tools.mdx and https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/specification/2026-07-28/server/tools.mdx) distinguish tool errors from protocol failures; the recovery fields are project-specific additive data, not standardized MCP retry semantics. HTMX events (https://v2.htmx.org/events/) document beforeRequest, responseError, sendError and timeout; the bundled 2.0.4 client is the compatibility target.

Live appliance observations read required Registry settings and target count first within a two-second context. Optional firmware, service and deployment observations share a five-second context; binary verification checks cancellation between reads and does not reuse recorded verification as a current PASS. Deployment metadata and local binary fingerprints reject non-regular files and observed identity, size or modification changes during reading. A fingerprint requires a non-empty regular file and never represents an incomplete read. Deployment records with duplicate top-level members, invalid UTF-8, malformed JSON or invalid full commit/adapter hashes cannot verify. A recorded live hash is never reused as an observation; invalid expected hashes are rejected before reading the binary. Doctor checks Cloudflare token metadata before streaming the executable fingerprint, so an invalid prerequisite does not trigger a full binary read. Cancellation or a changed observation leaves verification incomplete. An exhausted budget is explicitly reported in System and gateway_status. Firmware and systemd status commands retain bounded complete output and drain their pipes within that same deadline, even if a child exits while descendants retain descriptors. Throttling is a verified hexadecimal bitfield observation or `unknown` (see [Raspberry Pi firmware command reference](https://www.raspberrypi.com/documentation/computers/os.html#get_throttled)); malformed, truncated, nonzero or expired probes do not report a value. [systemctl show](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html) service observations require the selected identity, load and active properties; duplicate or contradictory identity invalidates that unit, and unattributable malformed records leave the snapshot unknown. Other valid local status fields remain available. These are cooperative deadlines, not guarantees against kernel I/O stalls or CPU starvation. Status audit is best-effort with a short budget; it cannot authorize changes. Memory observations require both valid Linux MemTotal and MemAvailable values. If unavailable, System displays Unknown, gateway_status reports memory.available=false with null measurements, and Doctor issues a non-required warning. Measured zero available memory is distinct from unknown and triggers the existing low-memory warning. Unusable uptime, load-average and temperature observations are null (Unknown in System), not zero; invalid load samples invalidate all three intervals, while valid zero measurements remain visible. Root filesystem storage uses statfs available blocks (Bavail), excluding blocks reserved from unprivileged users. Unavailable or inconsistent observations report storage.available=false and null measurements, not zero; maintenance reports disk_free_gb=null. The legacy root_*_gb keys are rounded GiB, root_used_pct counts blocks unavailable to unprivileged users (including reservations), and root_free_bytes is the unrounded available space. Doctor warns on unknown storage or below 512 MiB using exact bytes, not rounded GiB. Optional numeric probe failures do not prevent serialization of the other status observations. Use explicit diagnostics when observations are incomplete.

Target status performs a reachability command and then a separate bounded inventory observation. The inventory's 12-second budget and the focused execution privilege probe's 10-second budget each cover their initial SSH command and any secondary backend verification, rather than restarting the timeout for the selected SSH, Shizuku or Magisk backend. An earlier request deadline still wins. Completed base observations are retained when verification runs out of time, with the selected backend not ready and an explicit budget or cancellation reason. A required privileged request cannot use an unverified backend. These local deadlines do not guarantee termination of a remote process.

Interactive MCP HTTP requests have an absolute 55-second work budget from HTTP ingress, leaving five seconds nominally for response delivery under the 60-second server write timeout. Commands and tasks must fit their requested execution timeout plus two seconds for terminal audit within the remaining budget; the check is repeated after preflight and after the intent write. Requests that do not fit return EXECUTION_BUDGET_EXCEEDED with not_started, rather than silently shortening the timeout. Use an authorized target-side managed job and separate status calls for longer work. Local/non-HTTP execution retains its own limits. This is a local cooperative deadline, not a guarantee of delivery through external providers or interruption of remote side effects. On the Linux appliance, the SSH subprocess budget also covers draining local stdin, stdout and stderr pipes: inherited descriptors cannot keep an operation waiting indefinitely after its deadline. Incomplete capture at the deadline remains a timeout or cancellation, not a completed exit result or a reason to replay. This does not terminate arbitrary descendant processes or remote work. References: Go net/http (https://pkg.go.dev/net/http) and the pinned MCP Go SDK v1.7.0 request context implementation, reviewed 2026-12-17; provider deadlines require independent verification.
