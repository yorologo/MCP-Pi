# Security model

MCP-Pi applies **KISS + Least Privilege + Deny by Default + Fail Closed**.

## Core invariants

- one Go Core and one Registry authority;
- explicit Client/Target/Project/capability scope;
- internal principals cannot be claimed by external clients;
- pinned SSH host keys;
- writes and trusted shell disabled on a fresh Registry;
- no fallback runtime/policy path;
- auditable critical mutations;
- root-owned program files and service-owned mutable state only.

## Grants and scope

A Grant authorizes one explicit capability at a scope:

    Client -> Target -> Project -> Capability -> Enabled

Global/wildcard access exists only as a deliberate configuration choice. The Core policy engine is the authority for both discovery and execution; **Check Effective Access** reuses that policy instead of implementing a UI-only approximation.

A global appliance tool requires global scope, a Target operation requires Target scope, and a Project operation requires its Project scope. A capability being present in the catalog does not widen its execution scope. The catalog evaluates one fresh Client and complete Grant scan per request; it is not an authorization cache. Ordinary and explicit privilege checks also scan the complete typed Grant rows without retaining an inventory. A later unreadable row or Registry error invalidates any earlier match. A live tools/list refresh returns a recoverable error instead of presenting a previously registered catalog as a successful fresh result. Invocation is separately authorized against current state; a catalog observation is not a transaction spanning subsequent actions.

Registry authorization flags require the actual SQLite INTEGER storage class, not a numeric-looking BLOB or text value coerced by the driver. Invalid storage or an out-of-range integer rejects the typed observation and any affected authorization or mutation. Existing representable nonzero INTEGER semantics remain for ordinary Client, Target, Project, Task and Grant flags; Grant detail and inventory use the same interpretation. ADB retains its schema-defined 0/1 contract, and Admin enrollment uses exactly INTEGER 1. A malformed Admin flag cannot authenticate; while any canonical enabled Admin still establishes enrollment, malformed state without such proof fails closed rather than appearing absent for Web bootstrap. Explicit local credential recovery remains available. Migration must not silently normalize an invalid Grant flag into enabled access.

## Scoped read observations

Directory, file metadata, file content, Git status and Search recheck current delegated authorization and the exact Target/Project configuration before remote path preparation, between path observations, and before and after the requested data observation. Revocation or an unverified scope withholds results and remote error detail, even when the transport completed. A prevented data observation reports not_started; a completed observation whose result is withheld does not claim it never started. Search records the observation and separately records a disclosure denial if authorization changes during its Activity write. Trusted direct Core calls retain their existing policy, and Git status retains its existing Project read-flag semantics. These are local point-in-time checks, not atomic remote leases; they cannot detect ABA changes or recall an already dispatched read.

## Structured writes

Structured mutation tools require all applicable gates simultaneously:

- compatible write Grant;
- global writes enabled;
- Project writes enabled;
- enabled Target/Project;
- path/canonicalization/symlink/reparse validation;
- bounds/conflict checks;
- required audit availability.

For an existing-file `write_file`, the read bytes must match the probed size and SHA-256 before returning a dry-run diff or creating recovery evidence. Inconsistent observations return WRITE_CONFLICT without dispatch. A non-dry overwrite requires a new private, non-replacing backup of those exact bytes in the service home; the file and directory entries are synchronized before dispatch. Linked, substituted, or non-private destination directories and publication failures block the write. The audited result identifies the backup path; up to five managed versions per path are retained by best-effort pruning, without removing unrecognized manual files. Export important recovery evidence before retention. This is not a transaction spanning local storage and the remote target; the remote expected-hash check remains required. Registry backup is a different SQLite operation.

Structured file mutations recheck current Client/Grant, gateway/write switches and the exact Target and Project configuration before remote preparation, between remote observations, and around durable intent. A stale or unverified scope prevents mutation; a revoked preview is withheld. If intent was committed, a correlated terminal outcome records not_started when dispatch was prevented, even if cancellation occurs or terminal audit fails (the latter remains explicit AUDIT_UNAVAILABLE). These are local point-in-time checks, not a remote transaction; they cannot detect ABA changes or stop already dispatched work.

Content writes and appends verify the staged input length and SHA-256 before changing the destination. The write receipt must match the requested content, creation mode and previous hash; append must return a complete valid final digest. A failed transport or malformed receipt after dispatch is an uncertain outcome, not proof that no change occurred. The intent and terminal outcome are correlated in Activity, even after caller cancellation when local audit remains available; failure to persist the terminal audit is reported as AUDIT_UNAVAILABLE. A failed overwrite response retains its recovery backup path. Inspect the current authorized file and audit evidence before retrying, especially for non-idempotent append. The digest is not an atomic snapshot against concurrent external writers.

Canonical SSH path responses preserve the exact valid UTF-8 path identity, including whitespace and embedded line breaks on POSIX, using a single NUL-terminated native result on POSIX and a single UTF-8 base64 result on Windows. Invalid encoding, incomplete or ambiguous frames and contradictory path probes fail closed rather than trimming or replacing characters. Caller relative-path normalization retains its existing contract. Structured destination construction preserves the resolved spelling and verifies the resulting destination remains inside the authorized canonical Project, including nested symlink escapes. Copy and move also check the destination in Core before recording intent. Structured file publication addresses the exact destination, not a directory container. POSIX copy stages the file in a private sibling directory and shares the non-replacing move path with move and new-file creation; it rejects a skipped publication even if the native utility exits successfully. Windows uses non-replacing .NET file operations. Copy and move record correlated intent and terminal outcomes; a late collision or uncertain completion must not be replayed blindly. These rules do not make an expected-hash overwrite an atomic compare-and-swap: a concurrent external writer can still replace a leaf between the hash check and rename. The POSIX overwrite addresses the leaf itself and must not follow a late directory link into its target. Underlying filesystem and native utility semantics remain required; unsupported publication fails rather than retrying with forced overwrite.

A structured operation never silently degrades into `run_command`. Unsupported or ambiguous path state is denied.

On Windows, structured path resolution and mutation preflight reject reparse-point ancestors, not just the selected leaf. A linked leaf remains identifiable as such during metadata probing; use a real directory path for the Project and its structured descendants. A missing destination is not proof of safe ancestry: creation still checks the nearest existing ancestor. The rejection occurs before hashing file content. These checks do not make concurrent path replacement atomic.

The structured `git_status` tool lists only changes within the authorized Project directory, even when it is a subdirectory of a larger Git repository. Cross-boundary renames are represented by the in-scope addition or removal, not the outside filename. The short two-column status is preserved, untracked files remain visible, and the command disables optional index refresh and filesystem-monitor hooks. Git may still inspect repository metadata to determine this scoped status; the Target OS account remains the filesystem boundary.

The structured `search` tool resolves the requested search directory within the canonical Project root before reading. Recursive search skips symbolic links discovered below that directory on POSIX and reparse points on Windows; linked Windows ancestors and changed/noncanonical POSIX search roots are rejected. An explicitly selected POSIX directory link is accepted only after its canonical destination has been confirmed inside the Project. These checks do not provide atomic filesystem confinement against concurrent hostile path replacement on a Target; the Target OS account and its access controls remain the final boundary. Search outcomes are recorded best-effort in Activity without the search pattern or resolved paths. Search results preserve filename delimiters and match text; an invalid or incomplete result is a tool failure, not an empty success. POSIX search requires a successful producer completion marker unless an additional in-scope filename proves the requested match cap. The cap does not attest to exhaustive enumeration. Directory and search results reject invalid UTF-8 rather than substituting a different filename or text; POSIX directory entries and cap witnesses must be distinct valid immediate names. Windows producers use strict UTF-16-to-UTF-8 encoding; this does not attest to the original on-disk text encoding selected by PowerShell. Literal valid U+FFFD, whitespace and POSIX filename delimiters remain usable.

## Trusted shell

`run_command` requires ordinary authorization, an explicit Project and the global shell switch. Its Project supplies authorization scope/initial cwd; trusted shell is not a filesystem sandbox.

Prefer structured tools or allowlisted Tasks whenever they cover the required operation.

## Target administrative privilege

OS privilege is a second authorization gate, not another tool and not implied by ordinary shell access.

Privileged execution requires:

    ordinary execution authorization
      AND explicit target_admin
      AND Target privilege policy
      AND required approval / boot identity
      AND verified privilege backend

Wildcard ordinary access does not silently grant Target administrative privilege.

`run_command` and allowlisted `run_task` use the same effective-privilege gate. An already-elevated transport is also treated as privileged and must satisfy that gate.

Before remote execution, commands and Tasks recheck ordinary authorization, applicable kill switches and the exact Target/Project/selected Task revisions used for preparation. The checks occur before and after remote preflight and around the durable intent; guarded execution also rechecks the explicit administrative Grant and any reusable per-boot approval after intent. A stale revision or unavailable authorization fails closed with not_started evidence. If intent was already committed, the terminal audit records that execution did not start; a consumed one-use approval is not automatically restored. These are local observations, not an atomic transaction spanning the remote process; content revisions cannot detect ABA changes and already dispatched work is not cancelled.

Human approval is scoped to the same Client/Target/Project. One-use approval is consumed only after preflight and in the same Registry transaction as the required execution intent; an audit insert failure rolls back consumption. The correlated intent records the approval policy and whether it consumed a one-use approval, without logging boot identity. The HTTP admission transaction reserves the requested execution time and terminal audit budget. Boot-scoped approval fails closed when boot identity cannot be proven and is checked with the intent without consuming a valid reusable approval. A crash, cancellation or deadline after the transaction commits can still leave a consumed approval without remote execution; it is not automatically restored or replayed. A committed intent is not proof of remote execution. The Admin approval form binds the displayed Target configuration, selected Client and Project configuration (including the Project root), the client Grant inventory, and gateway/shell switch values. A per-boot approval also binds the displayed boot identity to a fresh live probe; an unavailable or different boot cannot issue a lease. Policy is still evaluated independently. The Registry rechecks the scope revision in the same transaction as lease creation and successful audit; conflicts require a refreshed approval rather than replacing a lease. Content revisions do not detect an ABA change, and a boot can change after observation; execution still independently verifies privilege and boot identity.

The focused privilege and inventory probes require complete, consistent identity evidence before reporting a verified level. Missing or contradictory UID, elevation, backend or boot identity metadata, duplicate records and truncated captures make the probe unavailable rather than implying ordinary access. An unavailable Windows Administrator check is not a standard identity. An empty optional boot identity remains unavailable for per-boot approval. A Shizuku readiness probe must complete successfully and return exactly UID 0 or 2000; diagnostic text, failed commands and other UIDs do not establish readiness.

Native privilege mechanisms are reused after authorization (for example verified root/Administrator SSH or Shizuku/rish where supported). When a required request selects a configured privileged SSH login, that login must independently verify root/Administrator, even if the ordinary SSH login is already elevated. Failed verification denies the request before intent admission or approval consumption; it never falls back to the ordinary identity. Standard commands and tasks retain the ordinary login and its effective-privilege gate. Execution results identify the alternate backend user only when that login was selected. MCP-Pi does not weaken host sudo/UAC policy or filter arbitrary shell strings as a substitute for authorization.

On Android/Termux devices with Magisk, a detectable /debug_ramdisk/su is an independent privilege elevator. A standard trusted shell on this Target requires scoped target_admin because the shell could invoke su itself. A privilege=required request runs only after a bounded non-interactive Magisk probe returns exactly UID 0; execution then uses the verified native Magisk su, never a counterfeit Shizuku helper. Approval in the Magisk manager remains a separate Android-side prerequisite.


## Kill switches and SSH trust

Disabled gateway/write/shell state denies the operation; it never routes elsewhere. Policy evaluation distinguishes an absent or disabled Client, Target or Project from a failed Registry read. If authorization data cannot be read, the operation fails closed with an authorization unavailable result, not a missing-entity or missing-grant denial. Cancellation during authorization is a pre-dispatch cancellation; it does not grant access. Write authorization uses the Project record already checked by policy; Core independently checks operational write gates before mutation.

Strict host-key checking remains enabled. Endpoint rediscovery may find a new address only for the already pinned Target identity; it cannot replace trust in a changed key. MCP-Pi manages direct host-key pins by exact Target ID or SSH alias. A matching marked `known_hosts` rule (such as `@revoked` or `@cert-authority`) blocks its direct-pin inspection, rediscovery and trust edits until the operator reviews the SSH policy; these rules are not ordinary pins and are not edited by MCP-Pi. OpenSSH remains authoritative for its full pattern and certificate semantics. Host-key scans with an execution, parsing or incomplete-output error do not provide identity evidence. Each single-endpoint scan retains at most 64 KiB of stdout and 16 KiB of stderr; exceeding either limit cancels local capture and rejects the entire result, even if a valid key was present. The existing bounded private IPv4 subnet fallback has a separate aggregate limit of 512 KiB of stdout and 128 KiB of stderr; a larger transcript requires manual identity review instead of accepting partial network coverage. The existing deadline also covers inherited output pipes. The limit does not prove remote activity stopped; excessive or incomplete diagnostics are never a no-key result. Only completed scans or explicit no-key results may be used to evaluate eligible discovery candidates; failed fresh scans do not renew earlier cached matches. Pinning requires a fresh scan matching the reviewed fingerprint and confirmation bound to the displayed Target configuration and direct local pin revision. A stale confirmation is rejected before scanning, and the current Target and pin set are rechecked before publication. The local compare, atomic rewrite and readback are serialized in the Admin process. If the Target changes after publication, the result explicitly requires review rather than silently restoring a potentially newer pin. Independent writers outside that process and changes between observations are not made atomic by this check. A successful pin verifies the local state without a second remote probe. A successful local pin is not proof of reachability or authentication; use Check Connection separately. Trust changes require durable audit intent, and a missing final audit returns an explicit failure rather than claiming success. If the pin was published, inspect current state before retrying; do not blindly restore or overwrite trust. Removing a direct pin is a local operation and does not require Target reachability. It requires an audit attempt before mutation; if the final audit fails after removal, Admin reports the incomplete audit without restoring the trust the operator revoked. Automatic endpoint recovery uses isolated OpenSSH client diagnostics and requires no remote output; ambiguous command failures never trigger automatic replay. Recovery checks that the configured SSH account, alias, platform, privilege policy/backend and enabled state still match before discovery, within the endpoint-only audited update, and again before retry. A concurrent move to the same verified endpoint is usable only with the same security context. A privileged alternate login retains the originally configured Target context for this check. Boot-scoped shell and Task executions repair a verified endpoint but return a fresh-admission requirement instead of automatically replaying on a possibly different boot; a new admissible request may reuse a still-valid same-boot approval. This does not cancel already dispatched work or make separate Registry and remote observations atomic.

## Admin and MCP HTTP

Admin defaults to loopback and enforces Host validation, CSRF protection, signed HttpOnly/SameSite cookies, safe response headers and login rate limiting. The in-memory login limiter stores fixed-size identity digests, prunes expired failure history on subsequent requests, and preserves active lockouts. Login audit keeps short submitted identities quoted and records a SHA-256 fingerprint and byte length for longer ones, including requests already rate-limited; the submitted password field is not recorded. This bounds each identity detail without suppressing events or changing authentication or lockout semantics. Mutating Admin forms accept URL-encoded bodies up to 1 MiB; unsupported encodings and oversized forms are rejected before dispatch. Mini's fixed public SVG uses a content ETag without creating or refreshing a session; sensitive pages retain no-store.

MCP invocation rejects ambiguous raw arguments (duplicate JSON member names at any depth, invalid UTF-8, unpaired surrogate escapes, and explicit non-object values) before Core dispatch. Valid literal Unicode and paired escapes retain their original identity. Core validates supplied optional argument types before remote probing or dispatch. Missing optional fields use their documented defaults; JSON null, non-boolean flags, and non-string execution arguments do not silently select a different operation. The legacy path alias is accepted only when its type is valid and it does not contradict a nonempty relative_path. Environment values must be strings; malformed input returns INVALID_ARGUMENTS with not_started recovery evidence. Authorization still precedes Core argument validation.

MCP bearer material remains outside Git. Invalid supplied credentials or an unauthenticated asserted Client ID are rejected. An anonymous/NONE principal receives no delegated authority.

`/live` proves process liveness only; `/ready` requires initialized Core/Registry.

## Backup and recovery

Registry backup/restore uses SQLite online APIs. Restore requires Registry users quiesced and preserves the source schema exactly. Migration is a separate explicit lifecycle operation.

Private SSH/host/tunnel credentials are reprovisioned from their authoritative secure source; MCP-Pi does not maintain an untested second secret archive.

## Appliance privilege

Services keep `NoNewPrivileges`. Gateway reboot uses systemd-logind and a narrow polkit action; the service account is not granted general sudo. A durable `REBOOT_ATTEMPT` precedes scheduling, and the correlated `REBOOT_SCHEDULE` records logind acceptance or the scheduling error, not proof that the machine restarted. If final audit evidence is unavailable, verify appliance state before retrying; an accepted reboot may already be scheduled.

Delegated backup, maintenance and reboot recheck the current principal and gateway switch after durable intent, before dispatch. Maintenance uses its own capability for the nested backup, then rechecks before additional backup rotation, Doctor and each retention batch. Revocation stops subsequent work; a previously committed backup or deletion remains recorded. These checks are point-in-time observations, not an atomic authorization lease across SQLite and host effects.

Delegated gateway status and Doctor recheck current authorization before observation, around each remote Doctor probe, and before disclosure after Activity recording. Revoked or cancelled requests receive no diagnostic payload; an observation that has already begun is not reported as never started. Direct trusted Admin recovery diagnostics remain available when the gateway switch is disabled. Doctor retains its existing global diagnostic capability and does not expand ADB access.

## Audit

Security-sensitive operations must not report success when required audit persistence fails.

Registry-backed Admin mutations persist state and successful Activity evidence transactionally where applicable. External security mutations require durable audit intent before the external effect plus observed result afterward; MCP-Pi does not pretend SQLite and the host filesystem share one transaction.

Audit data must not contain credentials or private key material.


## Optional Android ADB boundary

ADB is an optional device-level diagnostic channel on Android Targets only, independently disabled by default. The switch changes only ADB access and commits with its audit event. It does not revoke Android's pairing or stop the shared daemon. Ordinary SSH edits cannot modify the ADB selector or switch. Admin passes the reviewed Target revision into Core before recording intent. ADB diagnostics recheck the exact Target revision, global kill switch and applicable Client/Grant after durable intent and before requesting daemon inventory, then again after the probe and before outcome audit. An observed pre-dispatch revocation prevents the inventory request and records a correlated failure with not_started evidence. Revocation after the probe withholds the result even if the observation succeeded; raw probe error text is not exposed. Cancellation does not suppress the bounded local terminal audit. These are point-in-time checks, not an atomic transaction spanning the daemon, and cannot detect ABA changes or recall already-issued observations. ADB results are transient responses; the gateway audit records operation metadata rather than the returned inventory. The authenticated Admin inventory picker does not persist its candidate list, automatically enroll devices or grant access. Future captures, UI and log outputs must be ephemeral by default with explicit persistence and bounded retention; those operations are not implemented. The Registry distinguishes the immutable Wi-Fi service selector from SSH endpoints. The `android_status` capability requires an explicit exact-Target grant without a Project; neither wildcard ordinary capabilities nor target_admin grants imply it. The Core requires attempt and outcome audit evidence before returning success. The protocol request is fixed to `host:devices-l` on the loopback daemon; arbitrary commands, pairing, discovery, external sockets, SSH, shell and writes are not exposed. Wi-Fi identity evidence is limited to an operator-approved service selector and the daemon's inventory; a trusted local daemon and explicit wireless pairing remain prerequisites. Do not expose port 5037 or run ADB as root. Inventory is not independent TLS or peer-identity proof. No device operations may be added on this evidence alone. See [Android Wi-Fi diagnostics](configuration.md#android-wi-fi-diagnostics).

## Admin Web administration boundaries

Routine credential changes use current-password reauthentication, existing login rate limiting, CSRF and an audited compare-and-swap update. Session cookies contain a keyed credential binding, not the password or hash; current account status and binding are verified on authenticated requests. This invalidates old sessions on observed credential change or disable. It does not cancel operations already authorized. No secret is returned by System connector prerequisite checks. A trusted confidential Admin access path is required; an HTTP Host allowlist is not encryption.

Security switches are explicit expected/desired transitions with atomic audit rather than blind inversions. Maintenance verification is limited to existing private backup files in the configured directory and never exposes Registry contents. Long web operations use a bounded request-specific deadline, not a global server timeout expansion or arbitrary privileged command.

ChatGPT tunnel credential configuration is a dedicated authenticated write-only form, not an arbitrary environment editor. It requires current-password reauthentication, rate limiting, CSRF, and a confidential local access path (direct TLS or trusted loopback, normally via SSH forwarding). Forwarded headers alone cannot establish confidentiality. The form uses an opaque keyed revision over file metadata, not a secret hash. It rejects unsafe file metadata, links and ambiguous syntax; it preserves unrelated assignments, publishes the private file atomically, synchronizes it and verifies readback. Audit records contain operation metadata only. Audit intent precedes publication; successful outcome audit is required before success. On failed verification or outcome audit, a compensating restoration is attempted only if the file still matches the attempted change. SQLite and the filesystem are not one atomic transaction: process interruption, concurrent host edits or failed restoration require local review. A restored file is not proof of the running tunnel's state, since an independent restart can consume an intermediate file. Do not edit or restart concurrently. Saving does not start or restart services, create provider credentials, or grant MCP capabilities.

The pre-authentication language choice is session-local. Only successful authentication or a subsequent audited Admin settings action persists the validated language in the Registry. Translated labels do not alter technical identifiers, grants or authorization logic.

Execution intent and outcome events for run_command/run_task exclude raw command, task argv, paths, stdin, environment, stdout, stderr and raw error messages. Search audit excludes the pattern. The terminal event records the actual error code and measured phase durations. An observed terminal audit failure is reported as uncertain, not permission to retry the remote action. Historical audit and backup content is unchanged; other operation families must be reviewed separately before claiming payload-free auditing throughout the gateway.
