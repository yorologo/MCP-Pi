# Configuration

This document is the operator source for Admin Console, Targets/Projects/Clients and optional ingress. Exact CLI flags belong to `mcp-gateway <command> --help`.

## Runtime paths

    runtime:          /home/mcp-gateway/mcp-gateway
    Registry/backups: /home/mcp-gateway/.local/share/mcp-gateway
    private config:   /home/mcp-gateway/.config/mcp-gateway

Runtime files are root-owned. Mutable daemon state belongs to the `mcp-gateway` service account.

`MCP_GATEWAY_DB` can override the SQLite path for CLI/tests. Production uses the persistent data path above.

## Admin access and first login

Admin binds to loopback by default. From a remote workstation use an SSH forward:

    ssh -N -L 127.0.0.1:8080:127.0.0.1:80 USER@APPLIANCE

Replace USER and APPLIANCE with your SSH login and host, keep the tunnel open, and visit `http://127.0.0.1:8080/`. For a fresh Web bootstrap visit `/setup`, privately retrieve the token using the installer's printed command, and choose a password. For an expired token use CLI setup below; do not expose Admin to solve a bootstrap failure.

A fresh non-interactive install exposes the `/setup` credential form only while no enabled Admin exists and a valid one-time bootstrap token is present. The token must be a bounded private regular file, not a symlink, with a modification timestamp within its 15-minute validity window (future timestamps are not valid). When no enabled Admin exists and the token is unavailable or invalid, the setup page shows local CLI recovery instead of a credential form. Successful Web or CLI setup removes the token.

The Web bootstrap commits the initial Admin and its audit in one Registry transaction, conditioned on no enabled Admin existing. A stale submission cannot overwrite a concurrently configured account. Token cleanup follows commit; it is not a filesystem/SQLite transaction. If a response is interrupted, open Login to check the current state instead of repeating setup blindly. System displays residual token metadata without the value. A residual token cannot reopen bootstrap while an enabled Admin exists; review cleanup locally.

Web password verification, initial setup and password changes share one non-queueing credential-work admission per Admin process. The scrypt parameters are unchanged (N=32768,r=8,p=1, approximately 32 MiB for its main working array). Concurrent submissions receive a recoverable 503 with Retry-After and a return link, without replaying credentials. This does not bound all process memory, other processes or local CLI recovery. Stored password verifiers are bounded before key derivation: the complete lowercase Werkzeug digest is required (64 bytes for scrypt, the native digest size for PBKDF2 SHA-256/512), with a nonempty bounded salt. Legacy scrypt parameters must fit the canonical work and primary-array budget; PBKDF2 accepts 1–2,000,000 iterations. Malformed or excessive-cost verifiers fail authentication and do not reopen bootstrap. Preserve a verified Registry backup and use the explicit local password recovery below if needed.

Local first-time setup:

    sudo -u mcp-gateway mcp-gateway setup

Interactive first-time setup requires matching password entry and confirmation. Re-running `setup` with an existing Admin is intentionally idempotent and leaves its password unchanged. Automation or deliberate local credential recovery may use `--password-stdin` with a protected stdin source to replace the configured password explicitly. If the selected Admin account has a malformed stored enabled flag, Web bootstrap and login do not reinterpret it as absent or enabled. After preserving a verified Registry backup, the explicit local password reset for that account can replace its flag with canonical INTEGER 1; ordinary setup and other Registry read failures do not silently repair it.

After signing in, use **Settings → Admin account → Change password** instead of local recovery for routine password changes. The current password is required, the new password must be different and 12–1024 bytes, and credential replacement commits with the audit record. All previously issued sessions (including those from other tabs or devices) must sign in again on their next authenticated request. This also applies after local credential recovery; upgrading from a build without credential-bound sessions requires signing in again. Use a confidential connection such as the trusted SSH forward; plain LAN HTTP does not protect credentials in transit.

Common Admin environment overrides are:

- `MCP_ADMIN_HOST` — bind override; Go supplies the default;
- `MCP_ADMIN_PORT` — port override; Go supplies the default;
- `MCP_ADMIN_ALLOWED_HOSTS` — explicit Host allowlist;
- `MCP_ADMIN_SECRET_FILE` — private cookie-signing secret.
- MCP_ADMIN_TLS_CERT and MCP_ADMIN_TLS_KEY — optional PEM certificate chain and private key (also serve-admin -tls-cert and -tls-key). Both must be present; invalid, expired, mismatched, missing-SAN or inaccessible files prevent startup rather than reverting to HTTP.

For native HTTPS, provision a certificate trusted by the intended clients with the DNS name or IP address they will use, and its matching private key, in the private configuration directory. Use a regular key file readable only by the service account (0600 or stricter), not a symlink. Set both paths in admin.env and explicitly select the intended bind, allowed hosts and port (e.g. 443). Use the canonical administrator-controlled systemd restart. No second HTTP listener or automatic port change is created. Plan local recovery before changing a remote-only Admin endpoint. The browser must trust the issuing CA independently and verify the exact name; the UI cannot establish that trust for itself. Do not bypass certificate warnings. System shows the current transport, leaf certificate SHA-256 (DER), names and validity; it never displays private material or claims browser trust. Replace certificates through the trusted administrator and restart; there is no automatic renewal. The default HTTP configuration is unchanged; unverified LAN HTTP now displays a warning. Confidential credential operations continue to require direct TLS or the existing trusted loopback access path.

References consulted 2026-12-17: Go 1.27.5 net/http (https://pkg.go.dev/net/http), crypto/tls (https://pkg.go.dev/crypto/tls), and crypto/x509 (https://pkg.go.dev/crypto/x509). Native ServeTLS and X509KeyPair avoid a separate proxy or custom cryptographic protocol. Certificate provisioning, client trust and resource costs on ARMv6 remain physical acceptance work.


The Admin signing secret is a regular file with no group or other-user access (for example 0600), exactly 64 bytes; invalid permissions, symlinks or invalid content prevent startup without replacing existing data. A missing secret is generated and published without overwriting a concurrent creation. Regenerating the signing secret invalidates existing Admin sessions. If its contents may have been exposed, rotate it through the trusted appliance administrator rather than only correcting permissions.

`admin_timezone` is the Admin Console display time zone and uses an IANA time zone name. Settings offers common zones as suggestions while still accepting any valid IANA name; server-side validation remains authoritative. It changes presentation and date filters only; audit timestamps remain stored in UTC.

The Settings parameters form binds its seven displayed operational values (execution limits, file limits, audit retention and time zone) to one exact snapshot. A stale or ambiguous submission refreshes Settings with a warning instead of restoring older values; the comparison, update and successful audit share one transaction. Security switches and language use their independent controls. Invalid file limits remain explicitly repairable from a fresh form. The revision compares content, including missing settings, not a monotonic generation.

The interface language (`admin_language`) supports English (`en`, default), Spanish (`es`) and Portuguese (`pt`). Choose it during Web setup or on the login page; the pre-authentication selection is session-local and is persisted in the Registry only after successful authentication. Change it afterward under **Settings → Language and display**. The preference survives restarts and is shared by Admin sessions. Localization is local to the binary; technical identifiers and untranslated diagnostic messages retain their original text. It does not change permissions, protocol fields or audit contents.

## Web administration coverage

The Admin Console is the primary operator interface after installation and trusted first access. It distinguishes editable settings, immutable identities, read-only observations and host-level prerequisites.

| Area | Web control | Boundary |
| --- | --- | --- |
| Registry global switches and limits | Settings: all current default Registry settings, including dry-run diff bytes, display time zone, interface language and audit retention | Security switches use explicit expected/desired state; stale submissions cannot invert current policy |
| Admin account | Change own password with current-password verification; session revocation | First bootstrap token retrieval and forgotten-password recovery remain local |
| Targets and Projects | SSH identity review, host/port/user/alias, privilege policy, Project root/read/write, Tasks and enabled state | Stable IDs and registered ADB selectors are not silently replaced |
| AI Clients and Grants | Client metadata, exact scopes, grouped grants, Check Effective Access and write-only ChatGPT tunnel credential configuration | Provider provisioning, service activation and live verification are separate |
| Android | Target-specific ADB enable/disable, selector, transient inventory and diagnostic | Daemon installation, confidential pairing and underlying connection lifecycle are not yet Web actions |
| System | Effective Admin bind/allowed hosts, current transport, configured TLS public fingerprint/names/validity, service states, deployment identity, hardware observations and optional connector prerequisite metadata | Certificate provisioning and activation remain administrator operations; no credential values, generic root shell or arbitrary environment editing |
| Maintenance | Explicit local/Target Doctor, backup creation and verification, safe maintenance | Restore, package upgrade/rollback and privileged service control still require canonical host lifecycle |

For connector prerequisites, System reports only fixed executable and private file metadata plus bounded local ADB socket reachability. Presence is not proof of correct contents, a trusted daemon, an active session or external client access. No secret is displayed or fingerprinted. Use Maintenance for readiness checks and a real client call for final acceptance.

## Initial model

The normal configuration order is:

    Target -> Project -> Client -> Grants -> Check Effective Access

### Target

Target identity is the configured Target plus its pinned SSH host key. Host/IP/port are mutable endpoint data.

After creation, use **Check SSH Host Identity** to explicitly scan the saved endpoint, verify the presented fingerprint independently, then use **Check Connection** before considering the Target ready. Opening or validating Edit Target shows local pins and configuration only; it does not run SSH commands or scan the remote host. An explicit host-key scan does not log in and can be requested for a disabled Target, while connection and privilege probes require an enabled Target. Diagnostic results are displayed once on the POST response, with no duplicate automatic probe on the configuration page. Each check is bound to the displayed Target configuration; a stale request is rejected and must be reviewed before retrying. Confirmation to trust or replace an SSH key is also bound to the reviewed set of local pins; if either the Target or pins change, check the identity again before authorizing trust. Cached approval and pin revocation remain local actions. Normal SSH operations can recover a moved endpoint after a recognized connection/host-identity failure only when exactly one candidate presents the already pinned key; discovery checks known neighbors first and then an eligible bounded local private IPv4 subnet. The endpoint update is audited and retried once; trust is never rewritten automatically. **Find moved Target** uses the same discovery mechanism but remains a non-mutating administrative check that only reports the candidate.

Admin → Targets → Edit Target provides the public companion of the SSH transport's configured identity (MCP_GATEWAY_SSH_IDENTITY_FILE, otherwise the transport default), canonicalized without comments, and its OpenSSH SHA-256 fingerprint. It does not substitute a different account key or read private material. The public file is not proof that the private key matches: use Check Connection. Copyable installation commands are specific to Linux, Android Termux or standard-user Windows OpenSSH; run as the configured Target account. They preserve existing keys, avoid adding an unrestricted duplicate of an existing key, and assume the standard authorized_keys location. Windows administrators and customized AuthorizedKeysFile or ACL settings require separate configuration; do not blindly loosen permissions. Independently run the provided default host-key fingerprint command on the Target and compare the matching algorithm before trusting. Custom host-key paths may differ. Clipboard access may be unavailable on plain LAN HTTP; the UI selects text for manual copying instead of claiming it was copied.

References reviewed 2026-12-17: [OpenSSH ssh-keygen](https://man.openbsd.org/ssh-keygen.1) (SHA-256 host fingerprints), [Microsoft OpenSSH key management](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_keymanagement) (standard vs administrator account files and ACLs), [Termux OpenSSH package](https://github.com/termux/termux-packages/tree/master/packages/openssh) (PREFIX-specific paths). These are platform conventions, not proof of each installed server's effective configuration.

Target edits, enabled controls and the separate `always_allow` confirmation require the current complete Target configuration revision (including SSH endpoint and Android selector/enable state). These forms cannot silently overwrite a newer configuration or undo a restriction; conflicts reload with a warning, and mutation, cached approval revocation and outcome audit commit together. The Targets list can disable a Target despite unreadable independent Project/Task data, but enabling still requires the complete inventory read. The revision describes configuration content, not a monotonic generation or authorization token, and does not include Project or Task definitions.

### Project

A Project defines the authorized root and read/write policy. Project edits and read/write/enabled controls require the displayed configuration revision. A conflicting change causes the operator to reload and review current values instead of overwriting a newer root or restoring revoked access. The revision does not include independent Task definitions and is not an authorization token. `run_command` requires an explicit Project; MCP-Pi does not guess scope.

The Targets table counts configured Project rows, and the Projects list and Grants scope selectors show configured Project metadata without loading Task definitions. These inventories are not a validation of Task content or effective access. Damaged Task data therefore does not hide unrelated configuration. The Projects list can also turn off the enabled, read or write flag when independent Task data is unreadable; this still requires the current configuration revision and atomic audit/approval revocation. Turning a flag on, full Project detail, Task execution authorization and Grant validation retain the full-read checks. Independently authorized structured file operations, Git status and trusted commands use the typed Project configuration without hydrating unrelated Tasks. A malformed Task does not block those operations, but remains a Registry read failure in full detail and Task execution. No Task is repaired or enabled implicitly, and applicable Client/Grant, Target/Project and operational gates still apply.

Projects can also define typed, allowlisted Tasks for `run_task`. Prefer those or structured tools when they satisfy the job instead of broad trusted shell. Task arguments must be non-empty UTF-8 strings without NUL bytes, and each stored Task must have its own timeout (1–3600 seconds). Invalid decoded definitions are shown in the Project editor for correction or deletion; execution is rejected before remote work and never substitutes the command default for a damaged Task timeout. Malformed JSON or invalid Unicode encoding (including unpaired surrogate escapes) in stored data remains a Registry read failure. Tasks run from the canonical Project root and reject a working directory outside that scope. On Windows, native executable Tasks preserve conventional Windows argv boundaries without passing through the general cmd.exe wrapper. To run a batch or PowerShell script, explicitly configure its interpreter executable and the intended arguments; interpreter-specific parsing remains the responsibility of that Task definition. No implicit script or shell fallback is attempted.

Task add, update and delete forms also require the currently displayed Project revision. Updating or deleting a Task additionally requires a revision of that exact Task's name, arguments, enabled flag and timeout within its Project scope. A changed root or Task definition causes a reload and warning, not a silent overwrite, re-enable or deletion. The check, mutation and successful audit share a Registry transaction. Revisions compare configuration content, not a monotonic generation; they do not protect against changes that return to identical content.

### Client and Grants

Client edits and enable/disable controls require the displayed Client configuration revision. A stale form cannot reverse a newer disable or overwrite changed fields. A conflict reloads the current values with a warning. The transactional recheck, mutation, approval revocation when disabling and outcome audit commit together. This revision is not a credential, Grant revision or monotonic generation.

Each persisted Grant authorizes exactly one capability at an explicit Target/Project scope. Use the narrowest scope and capability that work. Project read/write policy, global kill switches and Target privilege policy remain independent gates.

Admin **Add Grants** can create several capabilities for one common Target/Project scope in a single all-or-nothing operation. The preset controls are interface shortcuts only:

- **Read only** → `read`
- **Structured operator** → `read`, `write`, `tasks`
- **Trusted shell** → `read`, `write`, `tasks`, `target_shell`
- **Privileged shell** → Trusted shell plus explicit `target_admin`
- **Gateway diagnostics** → `status`, `doctor`
- **Gateway maintenance** → diagnostics plus `backup`, `maintenance`
- **Gateway administrator** → `admin`
- **All ordinary access** → `*`

Presets are not roles and are never stored or consulted by Policy. **Advanced / Customize capabilities** exposes the real current Policy capability catalog as ordinary form checkboxes. Whether chosen through a preset or manually, each resulting capability remains a separate Grant and a separately auditable authorization record.

The Grants table presents one access scope per exact Client/Target/Project combination while each capability remains a separate persisted and auditable Grant. **Edit** changes the complete capability set for that scope using the same builder and presets as **Add Grants**; the Target/Project scope itself stays fixed. Existing Grants that remain selected keep their ID and enabled/disabled state, while newly selected capabilities are created enabled. **Enabled** is a scope-level tri-state control: enabled when all Grants are enabled, disabled when all are disabled, and mixed when their persisted states differ. A grouped status change sets every Grant in that scope atomically. **Delete** removes the complete scope. Edit, status changes and Delete reject a stale capability set instead of affecting Grants that changed concurrently. Saving an empty Edit still requires explicit remove-all confirmation.

Selections containing `*` or `target_admin` require explicit **High-impact access** confirmation even for a specific Target and Project. The server repeats this check; JavaScript is only progressive enhancement. `*` covers compatible ordinary capabilities but never grants `target_admin`, and `target_admin` does not grant `target_shell`.

**Check Effective Access** uses the real Policy Engine and the configuration gates of the selected tool. Gateway-wide tools need no Target or Project; target diagnostics require a concrete Target, and Project tools require both. Wildcard Grants do not establish access to every resource, and read-disabled Projects deny the same structured reading tools as runtime. A positive check is not a connectivity, path, task or execution test. For `run_command` the explicit check also evaluates the live Target privilege gate without consuming a pending one-use approval.

## Safety defaults

Fresh Registry defaults keep:

    gateway_enabled=true
    writes_enabled=false
    shell_enabled=false

Enable structured writes or trusted shell only after Project boundaries and grants are correct.

Target administrative privilege is separate from ordinary shell access; see [security.md](security.md).

Command execution uses the configured default_timeout (5–300 seconds) when run_command omits timeout or supplies 0. Explicit execution timeout must be 1–3600 seconds; allowlisted tasks retain their own timeout. The budget applies to execution, not the whole MCP exchange or earlier authorization probes. Transport deadlines may be shorter. For run_command/run_task, the max_output_bytes setting is enforced per captured stream, capped at the historical 262144-byte limit to avoid increasing appliance memory use. Settings and successful execution results expose the effective limit. Result truncation flags report discarded captured bytes; UTF-8 conversion and protocol serialization may use additional memory. These limits do not certify all other tool families or bound concurrent requests globally.

Structured file read, write and dry-run preview byte limits use the existing Admin maximum of 10 MiB each (positive smaller legacy values remain accepted at runtime). Invalid stored limits reject the affected operation before remote path probes, with a Settings diagnostic rather than the raw value. Settings leaves invalid fields blank for explicit repair. Dry-run diffs retain the replacement-hunk format and are emitted only up to the configured byte limit, ending at a valid UTF-8 boundary; `diff_truncated` indicates an incomplete preview, not a different proposed file hash. The file content itself, hashing, transport and JSON encoding still require memory; this is not a total process RSS limit.

## Optional MCP ingress

Private tokens/configuration live under the service config directory and never in Git or release artifacts.

The primary external-client path terminates at the loopback MCP service. Before any secure tunnel is considered healthy, the MCP service must be ready, its private bearer token must exist and the intended client must have effective grants. The tunnel transports MCP; authorization remains in Go Core/Policy.

An optional Gemini ingress has a distinct token and Registry identity and is installed disabled by default. It may be exposed only through deliberately configured trusted/private infrastructure.

The packaged Cloudflare connector is also disabled by default. Its token remains private mutable state. Doctor may report only safe local evidence such as resolved binary path, file size/SHA-256 fingerprint and token ownership/mode; it does not expose token contents or claim external provenance from a locally computed hash.

Admin is not part of the external MCP path and should remain loopback unless the operator deliberately establishes another trusted access model.

## Android Wi-Fi diagnostics

Available since v1.7.0 (Registry schema 7, catalog 6). This optional, read-only integration uses Android Wireless debugging (Android 11+), not USB or legacy ADB TCP/IP on port 5555. Existing Android Termux Targets can optionally enable ADB without changing SSH settings, Projects or grants. All migrated Targets have ADB disabled by default. The Android device does not need Shizuku or Termux for inventory.

1. Open a trusted terminal on the MCP-Pi server (the Raspberry Pi or other appliance), not Termux on the phone. Check that a trusted, supported ADB host package with `adb pair` and mDNS support actually runs on the appliance architecture. Do not assume an ARMhf package runs on ARMv6. No daemon is installed by MCP-Pi automatically. Use a dedicated service account and an administrator-approved private LAN; do not expose the smart socket or device debugging ports to other networks.
2. As the appliance administrator, start the approved host daemon under the dedicated `mcp-gateway` account, bound to loopback: `sudo -H -u mcp-gateway env ADB_USB=0 ADB_LOCAL_TRANSPORT_MAX_PORT=0 ADB_MDNS_AUTO_CONNECT=adb-tls-connect adb -L tcp:localhost:5037 start-server`. Use the literal host name `localhost`, not the numeric host in the `-L` argument: AOSP ADB 37 rejects the latter with “listening on specified hostname currently unsupported”. Confirm the listener is restricted to loopback, then verify the approved executable, account and actual daemon response with `timeout 20s sudo -H -u mcp-gateway adb -H 127.0.0.1 -P 5037 server-status` (for ADB 37) and `sudo -H -u mcp-gateway adb -H 127.0.0.1 -P 5037 mdns check`. Check the reported build, mDNS backend and enabled state. A listening socket is not daemon readiness: first startup may still be generating its private RSA key. If the status call times out, stop before pairing, inspect startup/key-generation progress and resource headroom, and repeat the bounded readiness check only after an observed state change. Keep the service account's private key across normal restarts; do not delete or copy keys to avoid the initialization wait. A timeout is not a successful check. The local client destination may use the numeric address. Reject an unknown daemon or unsupported binary. Do not use `-a`, forward port 5037, or run ADB as root.
3. On the intended phone, open Developer options → Wireless debugging → Pair device with pairing code. At the appliance's trusted local terminal, run `sudo -H -u mcp-gateway adb pair PHONE_IP:PAIRING_PORT` and enter the temporary code at the prompt. Do not put the code in command arguments, MCP calls, Registry or logs. Confirm the host appears in the device's paired-device list. The pairing port and connection port are distinct and can change.
4. From the same account, inspect `adb mdns services` and `adb devices -l`. Use the exact, operator-confirmed full transport selector `adb-…._adb-tls-connect._tcp` from the connected inventory. Do not accept a pairing-service name, raw IP:port, emulator or legacy service as a substitute. If mDNS fails or the service name changes, stop and review rather than guessing a replacement. The upstream daemon may reconnect known paired devices automatically when the LAN and Android permit it.
5. In Admin → Targets → Edit Target, open **Android Wi-Fi diagnostics** for an existing android-termux Target. For an Android device without SSH, create an Android ADB (Wi-Fi diagnostics) Target first. Use Find connected Wi-Fi devices to view eligible inventory entries, explicitly choose the intended device and register its selector with ADB still disabled. Alternatively enter the exact selector manually. Enable ADB access separately, save and use Check ADB Connection. This section is unavailable for Linux and Windows. The selector cannot be changed in place; a changed selector requires fresh operator review and a new Target/grant. ADB configuration is separate from SSH and does not start or stop the daemon. If the Target configuration changes while an ADB form is open, the save is rejected; review the current state before retrying. The Targets list marks enabled ADB access as connection unverified, separately from a disabled Target.
6. In AI Clients → Grants choose the exact Target, All Projects (*) and the explicit `android_status` capability. Check Effective Access and invoke `{"target":"your-android-target"}`. Inspect the response and Activity. Neither wildcard capability nor existing SSH grants confer this access.

The Android Target edit page identifies the server terminal and phone separately. The guide shows the current local ADB executable and socket observations; if the executable is missing or the socket is unavailable, stop before opening the phone pairing code. A reachable port still requires manual identity and runtime verification. Copy attempts use the Clipboard API, then the browser's legacy copy operation; if neither succeeds, select the read-only text and use the browser's manual Copy menu. No pairing code is supplied by the guide. Direct browser pairing remains disabled pending verified native daemon support, confidential transport and secret-handling acceptance. ADB's upstream host pair service passes the temporary password through the daemon; not putting it in shell arguments alone is insufficient to certify logging behavior. References reviewed 2026-12-17: [Android Developers ADB](https://developer.android.com/tools/adb), [AOSP platform-tools 34.0.5](https://android.googlesource.com/platform/packages/modules/adb/+/refs/tags/platform-tools-34.0.5), [AOSP tracing](https://android.googlesource.com/platform/packages/modules/adb/+/refs/heads/main/docs/user/trace.md). The configured armhf package metadata is not an ARMv6 runtime test. An isolated runtime test of Raspbian ADB 1:34.0.5-12+b1 with its missing packaged libraries ended in SIGILL despite ARMv6/VFPv2 ELF attributes. A subsequent strace mapped the fault to android-libbase 1:34.0.5-12+b1, libbase.so.0 file offset 0x147d0, ELF virtual address 0x247d0. The actual instruction word e3002ccb decodes as MOVW r2, #0xccb under ARMv7, with subsequent MOVW/MOVT encodings in the same block. These instructions are not supported by the appliance's original ARMv6 CPU. This identifies an actual incompatible instruction in that library, not proof that all other libraries are compatible or the precise upstream build flag responsible. Do not patch the machine instructions, mix arbitrary packages or weaken Wi-Fi pairing. Prefer an upstream corrected package or reproducibly compiled ARMv6 dependencies, with physical version, daemon, pairing and resource acceptance before activation. References consulted 2026-12-17: [Raspbian package archive](https://archive.raspbian.org/raspbian/pool/main/a/android-platform-tools/) (34.0.5-12 family), [Raspbian FAQ](https://raspbian.org/RaspbianFAQ/) (ARMv6 hard-float target and limits of static contamination checks), [Arm assembler guide instruction summary](https://developer.arm.com/documentation/dui0204/h/arm-and-thumb-instructions/instruction-summary) (ARMv6T2/ARMv7 instructions), [GNU objdump](https://sourceware.org/binutils/docs/binutils/objdump.html) (architecture-specific disassembly). Neither a corrected package nor a successful physical pairing has been verified. Additional review on 2026-12-28: the exact Raspbian 34.0.5-12 source package's `debian/system/adb.mk` generates no-op mDNS discovery and lookup functions. A successful rebuild of libbase alone would not meet the required Wi-Fi service-selector contract. Signed Alpine v3.24 android-tools-adb 35.0.2-r21 and v3.25 37.0.0_p1-r0 armhf packages were verified and inspected without installing; both ADB ELF binaries declare ARMv7, Thumb-2 and VFPv3/NEON. The upstream android-tools 35.0.2 source archive also stubs mDNS requests. A supported ARMv6 installation must use a reproducible build with ARMv6-compatible CPU/FP code throughout and working mDNS (not just `adb version`), or an upstream corrected package that passes those gates. Do not install these packages on ARMv6 or change the selector rules to bypass the missing capability.

**Experimental ARMv6 host validation (2026-12-28).** The experimental, unpublished AOSP ADB binary `37.0.0-android-17.0.0_r1-armv6` built from pinned sources (SHA-256 `736df46606d624eae43368b4564860a187dd4a587a50c76eec1b71b09456af79`, arm1176jzf-s, VFPv2, no ARMv7 assembly in BoringSSL) passed version, private-loopback foreground daemon, LIBADBMDNS status, mDNS check and empty inventory on an isolated ARM1176 QEMU instance. A native Raspberry Pi A+ test with a fresh private home initially opened the listener but `server-status` timed out after 20 s. The subsequent instrumented native run (temporary service account instances, 50% CPU quota, 32 MiB memory limit, USB/emulator scans and auto-connect disabled) observed the listener while the key was absent, traced RSA generation and returned the first status in 10.075 s; the key existed and the process was waiting for events by the next sample at 14 s. Using the same disposable key, native `start-server` on loopback port 5037 succeeded and status returned in 286 ms. Foreground RSS/PSS were 4592/4588 KiB. Both responses reported the exact ARMv6 build, USB_DISABLED, LIBADBMDNS and mDNS enabled; `mdns check` succeeded, inventories were empty, and both instances and their test keys were removed with no remaining listeners and the gateway ready. The [pinned AOSP startup code](https://android.googlesource.com/platform/packages/modules/adb/+/9084198a2d4b0f6a0f174260fb42da33485b684d/client/main.cpp) installs a disabled listener before `adb_auth_init`, which [generates a key when absent](https://android.googlesource.com/platform/packages/modules/adb/+/9084198a2d4b0f6a0f174260fb42da33485b684d/client/auth.cpp). Cold key generation is an observed startup cost, not a proven cause of the earlier 20 s timeout (which was not reproduced), and these timings are not guarantees. The source's `ADB_MDNS_OPENSCREEN=2` selects Adbmdns in this exact 37.0.0 build; do not assume the selector applies to newer releases. This is host-side physical acceptance only, not a published package or persistent installation. Real LAN discovery, device pairing and logging/secret handling remain unverified and are required before deployment.

The gateway queries only `host:devices-l` on the local daemon, with a bounded deadline and response size. It requires an exact unique Wi-Fi selector, device state, a positive transport ID and no USB marker. Transport IDs are assigned across the daemon inventory ([AOSP transport listing](https://android.googlesource.com/platform/packages/modules/adb/+/refs/tags/android-vts-17.0_r1/transport.cpp) and [transport identity](https://android.googlesource.com/platform/packages/modules/adb/+/refs/tags/android-vts-17.0_r1/transport.h), reviewed 2026-12-25). A positive ID reused across distinct rows, including ineligible USB or offline rows, invalidates the entire snapshot; diagnostics and Admin inventory fail closed with ADB_IDENTITY_AMBIGUOUS and disclose no inventory payload. Results are daemon inventory claims, not proof of TLS negotiation, peer identity or Android boot completion; `tls_verified`, `peer_identity_verified` and `boot_verified` are false. Even a TLS-looking service name is not cryptographic identity. The Admin inventory picker is an authenticated, explicit POST, capped at 32 eligible entries and delivered with no-store; its results are not stored in session or Activity. USB, raw endpoints, unready, ambiguous and already registered entries are omitted, including bindings on disabled Targets. Device commands, APK installation, Shizuku replacement, auto-enrollment and in-gateway pairing are not implemented. Keep temporary pairing codes out of the HTTP console until its confidential transport and the deployed daemon's logging behavior are verified. Do not broaden the capability without identity and physical acceptance evidence.

Keep the daemon and its keys under the trusted service account. Local processes able to access its smart socket could bypass gateway policy, so the appliance remains a trusted single-administrator boundary. Disable ADB access in the Target's separate configuration to block new ADB requests without affecting SSH. An inventory response is also withheld when a concurrent Target/ADB disable, global kill switch, Client disable or Grant revocation is observed by the post-probe authorization check. The Admin inventory picker rechecks the unlinked Target and kill switch before displaying candidates. These are point-in-time checks, not a guarantee of cancellation or an atomic revocation barrier for already-started probes. Re-enabling the same selector restores only previously granted access. Disabling the whole Target or revoking its Grant also blocks gateway access; forget the host or disable Wireless debugging on the phone to revoke the underlying ADB connection. Reconnection is not guaranteed after reboot, network change, or OEM power management.

Sources consulted 2026-12-08: [Android Developers — ADB](https://developer.android.com/tools/adb), [AOSP Wi-Fi architecture, revision 8d38c4d](https://android.googlesource.com/platform/packages/modules/adb/+/8d38c4db9e4172fc5f1daec8e8ef761c47d28bc3/docs/dev/adb_wifi.md), [AOSP transport naming, Android VTS 17.0 r1](https://android.googlesource.com/platform/packages/modules/adb/+/refs/tags/android-vts-17.0_r1/transport.h), [ADB command reference](https://android.googlesource.com/platform/packages/modules/adb/+/refs/heads/main/docs/user/adb.1.md), [Debian Bookworm ADB 29.0.6](https://packages.debian.org/bookworm/adb), [Bookworm backports ADB 34.0.5](https://packages.debian.org/bookworm-backports/adb). Android 11+ supports native pairing; host version, exact inventory selector format and ARMv6 compatibility must be confirmed on the deployed daemon. Read-only appliance inspection on 2026-12-08: Raspbian 13 (trixie), armv6l, package candidate adb 1:34.0.5-12+b1 from the configured Raspbian repository, not installed and no listener on port 5037. Termux previously reported ADB 37.0.0. The distribution package and a live Wi-Fi session remain uncertified.

## Connecting AI clients

These procedures cover the two externally validated client paths. Connectivity only transports MCP traffic; Go Core/Policy remains authoritative for discovery and execution.

Complete the base MCP-Pi path before configuring any external AI client:

    install/bootstrap
      -> Target
      -> Project
      -> Client
      -> minimal Grants
      -> Check Effective Access
      -> status / doctor
      -> external client integration

External integrations are optional. MCP-Pi installs their systemd units, but it does not invent provider credentials, buy/configure domains or silently install provider-owned tunnel binaries. A missing external prerequisite is a stop condition, not a reason to weaken the local security model.

Never store MCP bearer tokens, tunnel credentials, OAuth client secrets or private SSH keys in Git. Start with the minimum capability needed for the `health` tool (the explicit `health` grant); it does not grant general Project read access. Verify the complete path, then add a scoped `read` Grant only when needed.

| Client | External prerequisites | Local optional services | Final acceptance |
| --- | --- | --- | --- |
| ChatGPT | OpenAI tunnel access, official `openai-tunnel-client`, tunnel credentials, ChatGPT-side MCP-Pi app/connector provisioned for the account | `mcp-gateway-tunnel.service` | ChatGPT executes live MCP-Pi `health` |
| Gemini Spark | Cloudflare Zero Trust, a controlled HTTPS domain/hostname, official `cloudflared`, Cloudflare Tunnel/MCP Portal access | `mcp-gateway-gemini.service`, `mcp-gateway-cloudflared.service` | Gemini executes live `gemini-main` `health` |

### ChatGPT through the secure OpenAI tunnel

Server-side flow:

    ChatGPT
      -> approved OpenAI secure tunnel
      -> 127.0.0.1:8090/mcp
      -> chatgpt-main
      -> Go Core / Policy
      -> authorized Targets / Projects

#### Prerequisites

Before changing MCP-Pi, obtain through the approved OpenAI product workflow:

- access to the supported OpenAI secure MCP tunnel;
- the official tunnel client, installed as executable `/usr/local/bin/openai-tunnel-client`;
- `CONTROL_PLANE_TUNNEL_ID`;
- `CONTROL_PLANE_API_KEY`;
- the ChatGPT-side MCP-Pi app/connector provisioned for the intended account.

MCP-Pi cannot generate or recover those provider credentials and does not vendor the OpenAI tunnel binary. If any item above is unavailable, stop here. The local preflight intentionally reports `OPENAI_PRODUCT_GATE_PENDING` rather than exposing another ingress path.

Verify the provider binary before continuing:

    test -x /usr/local/bin/openai-tunnel-client

#### Configure MCP-Pi

1. In **AI Clients**, create or reuse `chatgpt-main` and keep it enabled.
2. Add only the Grants required for the intended work. Use **Check Effective Access** before widening scope.
3. Verify local MCP readiness using **Maintenance → Local Doctor**, or the host CLI if needed:

       systemctl is-active mcp-gateway-mcp.service
       curl -fsS http://127.0.0.1:8090/ready

4. Through the confidential Admin access path described above, open **AI Clients → Configure ChatGPT tunnel** (also linked from System). Enter the provider-issued Tunnel ID and Tunnel API key and confirm with the current Admin password. Both values are required initially; an empty configured field retains its existing value. The unit loads packaged, credential-free tunnel defaults first (local MCP endpoint, bearer header references, health and logging) and the private file second, preserving explicit operator overrides. The MCP bearer token is a separate secret and is not edited here.
5. Save and check the configured indicators. The form replaces only the two named entries in the existing private service environment file; it never reveals stored values. It requires a service-owned mode-0700 directory and mode-0600 regular file if present. The supported environment syntax is intentionally limited to unambiguous single-line assignments and comments; unsupported files require trusted local review. Do not edit the file or restart the service concurrently with the save. The save does not activate the service or prove external connectivity; a later restart, including automatic restart, can load the saved values. If a save fails, follow the reported rollback/verification state before activation. Plain LAN HTTP is not allowed for this form; use the SSH forward (native Admin HTTPS is not yet provisioned).

6. Enable the optional tunnel only after MCP readiness and Client policy are correct:

       sudo systemctl enable --now mcp-gateway-tunnel.service
       systemctl is-enabled mcp-gateway-tunnel.service
       systemctl is-active mcp-gateway-tunnel.service
       sudo -u mcp-gateway mcp-gateway doctor

   If the service was already running and the credentials changed, the trusted host administrator must deliberately restart it and repeat the checks. The unit itself runs the credential and backend preflight with its configured environment. A configured indicator does not certify provider acceptance.

#### Connect ChatGPT and verify

1. In ChatGPT, enable/connect the MCP-Pi app/plugin already provisioned for the account.
2. In a chat, invoke MCP-Pi and request `health`.
3. Accept the integration only when ChatGPT returns live MCP-Pi health data through the connector.

If the ChatGPT-side app/connector has not been provisioned, that is an external product gate; changing Grants or exposing Admin/MCP directly will not solve it.

If ChatGPT can see the connector but a tool is missing, inspect `chatgpt-main` Grants and **Check Effective Access** before changing the tunnel. A connected transport does not widen the tool catalog.

### Gemini Spark through Cloudflare

Validated flow:

    Gemini Spark
      -> Cloudflare Managed OAuth / MCP Portal
      -> Cloudflare private tunnel
      -> gemini-mcp.internal:8092/mcp
      -> gemini-main
      -> Go Core / Policy
      -> authorized Targets / Projects

#### Prerequisites

Before enabling the Gemini ingress, prepare:

- a Cloudflare account with Zero Trust/MCP Portal access;
- a controlled domain/HTTPS hostname for the public MCP Portal;
- the official `cloudflared` executable installed at `/usr/local/bin/cloudflared`;
- permission to create a Cloudflare Tunnel and private hostname route;
- a way for the connector host to resolve `gemini-mcp.internal` to the MCP-Pi LAN address.

MCP-Pi installs the `mcp-gateway-cloudflared.service` unit but intentionally does not install or update the provider-owned `cloudflared` binary and does not create the external Cloudflare account/domain configuration.

Install `cloudflared` using Cloudflare's official procedure for the appliance architecture, then verify the exact path expected by the packaged unit:

    test -x /usr/local/bin/cloudflared

#### 1. Prepare MCP-Pi

1. In **AI Clients**, create or reuse `gemini-main`.
2. Grant only the capability required for initial acceptance; `health` is sufficient.
3. Generate the dedicated MCP bearer token using the same native entropy source/format used by the installer:

       sudo -u mcp-gateway sh -c 'umask 077; od -An -N48 -tx1 /dev/urandom | tr -d "[:space:]" > /home/mcp-gateway/.config/mcp-gateway/gemini-mcp.token'

4. Verify the token file without printing its value:

       sudo stat -c '%U:%G %a %s %n' /home/mcp-gateway/.config/mcp-gateway/gemini-mcp.token

   Expected ownership is `mcp-gateway:mcp-gateway`, mode `600`, and a non-zero size.

5. Enable and verify the dedicated ingress:

       sudo systemctl enable --now mcp-gateway-gemini.service
       systemctl is-enabled mcp-gateway-gemini.service
       systemctl is-active mcp-gateway-gemini.service
       curl -fsS http://127.0.0.1:8092/ready

The packaged Gemini unit binds `0.0.0.0:8092` deliberately so a private connector can reach the appliance LAN address. Its explicit Host allowlist still restricts the accepted MCP hostname.

#### 2. Prepare the private Cloudflare route

1. Create a Cloudflare Tunnel and a private hostname route for `gemini-mcp.internal`.
2. When Cloudflare provides the connector/tunnel token, store it through stdin rather than placing the token in a command argument or repository file:

       sudo -u mcp-gateway sh -c 'umask 077; cat > /home/mcp-gateway/.config/mcp-gateway/cloudflared.token'

   Paste only the Cloudflare-issued tunnel token, then press **Ctrl-D**.

3. Verify the file without printing the token:

       sudo stat -c '%U:%G %a %s %n' /home/mcp-gateway/.config/mcp-gateway/cloudflared.token

4. Make `gemini-mcp.internal` resolve from the connector host to the MCP-Pi LAN address. Do not resolve it to `127.0.0.1`.
5. Check system resolution and local overrides before starting the connector:

       getent ahostsv4 gemini-mcp.internal
       grep -n 'gemini-mcp.internal' /etc/hosts

   The effective result must be the appliance LAN address; a stale `/etc/hosts` loopback entry takes precedence over DNS on common NSS configurations.

6. Enable and verify the connector:

       sudo systemctl enable --now mcp-gateway-cloudflared.service
       systemctl is-enabled mcp-gateway-cloudflared.service
       systemctl is-active mcp-gateway-cloudflared.service
       sudo -u mcp-gateway mcp-gateway doctor

The Cloudflare tunnel token and the Gemini MCP bearer token are different secrets and must not be reused.

#### 3. Register the upstream MCP server in Cloudflare

In **Cloudflare Zero Trust -> MCP servers**:

1. create a server for MCP-Pi;
2. use the private upstream URL:

       http://gemini-mcp.internal:8092/mcp

3. route it through Cloudflare Gateway when using the private hostname route;
4. authenticate the upstream with a custom `Authorization: Bearer <GEMINI_MCP_TOKEN>` header whose value matches `gemini-mcp.token`;
5. synchronize capabilities.

The server must reach **Ready/Prepared** and expose only the tools authorized to `gemini-main`.

#### 4. Create the MCP Portal

In **Cloudflare Zero Trust -> MCP Portals**:

1. create a portal on the controlled HTTPS hostname, for example `https://mcp-pi.example.com/mcp`;
2. add the synchronized MCP-Pi server;
3. protect the portal with a narrow Access policy for the intended user/account;
4. enable **Managed OAuth**;
5. keep localhost and loopback redirect clients disabled unless a real client requires them;
6. allow the exact Gemini redirect URI when practical. If Spark uses callbacks under the same Google path, use the narrow path wildcard:

       https://oauth-redirect.googleusercontent.com/r/*

Do not widen this to all of `googleusercontent.com`.

Before opening Gemini, verify the public portal is actually protected: an unauthenticated request to the MCP resource should not return an authorized MCP response, and the protected-resource metadata should be available at:

    https://<PORTAL_HOST>/.well-known/oauth-protected-resource/mcp

#### 5. Connect Gemini Spark

In Gemini Spark:

1. open **Apps connected -> Custom apps**;
2. add the portal URL, for example `https://mcp-pi.example.com/mcp`;
3. let Spark attempt automatic OAuth registration first;
4. complete the Cloudflare Access authorization flow;
5. when the portal asks which server the client may use, select MCP-Pi and continue;
6. confirm Gemini lists the expected MCP-Pi actions, then save/connect the custom app;
7. ask Gemini to execute `health`.

Acceptance requires a real tool result from `gemini-main`, not merely a connected or ready badge in Cloudflare.

#### Gemini OAuth fallback

If Spark says automatic registration could not be completed and asks for **Client ID** and **Client Secret**:

1. use **Copy redirect URI** in Spark and retain that exact HTTPS URI;
2. read the portal protected-resource metadata at `https://<PORTAL_HOST>/.well-known/oauth-protected-resource/mcp`;
3. follow its `authorization_servers` issuer and read `<ISSUER>/.well-known/oauth-authorization-server`;
4. fail closed unless the metadata exposes a `registration_endpoint` and supports `client_secret_post`;
5. register a confidential OAuth client at that endpoint with the exact Spark redirect URI and:

       {
         "client_name": "Gemini Spark - MCP-Pi",
         "redirect_uris": ["<EXACT_SPARK_REDIRECT_URI>"],
         "grant_types": ["authorization_code", "refresh_token"],
         "response_types": ["code"],
         "token_endpoint_auth_method": "client_secret_post"
       }

6. keep the returned `client_id` and `client_secret` outside Git and enter them in Spark;
7. repeat the authorization flow.

If authorization returns to Gemini but Gemini still says the account must be linked, verify `client_secret_post` before assuming the successful callback proved token exchange succeeded.

### External-client acceptance checklist

Before declaring either integration complete:

- the base installation/bootstrap is complete and `status`/Doctor are healthy;
- the intended AI Client is enabled;
- its effective Grants match the requested scope;
- the local MCP ingress is ready;
- each required provider binary/credential preflight passes;
- each required optional tunnel/connector is enabled and active;
- Admin was not exposed as part of the MCP path;
- the external client discovers only the expected tools;
- the external client executes `health` successfully;
- temporary write, shell or `target_admin` access used during troubleshooting has been removed.

### Troubleshooting matrix

| Symptom | Check first |
| --- | --- |
| OpenAI tunnel exits before starting | Run `mcp-gateway-tunnel-check credentials`; missing provider credentials are an external product gate, not an MCP readiness failure. |
| OpenAI tunnel credentials pass but the service waits/fails | Verify `http://127.0.0.1:8090/ready` and `mcp-gateway-mcp.service` before changing tunnel configuration. |
| Gemini service does not start | Verify `gemini-mcp.token` exists, is non-empty and is readable by `mcp-gateway`. |
| Cloudflare connector does not start | Verify both `/usr/local/bin/cloudflared` and the private non-empty `cloudflared.token`. |
| Cloudflare reports **Unable to connect to server** | Verify `gemini-mcp.internal` resolves to the appliance LAN IP, `:8092` is listening and `mcp-gateway-cloudflared.service` is active. |
| Local `127.0.0.1:8092` works but Cloudflare does not | Verify the packaged Gemini unit listens on `0.0.0.0:8092` and the private route uses the LAN address rather than loopback. |
| DNS tooling returns the LAN IP but the connector still uses `127.0.0.1` | Inspect `/etc/hosts` and NSS ordering for a stale local override. |
| MCP rejects the Host header | Re-check private-hostname resolution and the explicit `gemini-mcp.internal` Host path; do not bypass Host validation. |
| Cloudflare is ready but expected tools are missing | Check `gemini-main` Grants and **Check Effective Access**; do not broaden the tunnel. |
| Spark says automatic registration failed | Use the OAuth fallback above with the exact copied redirect URI. |
| Spark returns from OAuth but says the account is not linked | Verify the confidential client uses `client_secret_post` and the token endpoint metadata supports it. |
| Integration stops after an update | Run Doctor, then verify the optional Gemini/Cloudflare/OpenAI units remain enabled and active. The installer preserves explicitly enabled optional ingress. |
