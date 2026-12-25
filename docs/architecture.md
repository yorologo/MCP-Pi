# Architecture

MCP-Pi is a Go-only security gateway. MCP transport, Admin, policy, audit and lifecycle logic share one Core and one SQLite Registry.

## System boundary

    MCP client ---> Go MCP server ----+
                                      |
    Admin browser -> Go Admin --------+-> Go Core -> Policy/Registry -> SSH -> Target
                                                     |
                                                     +-> Audit

OS integrations remain outside the process:

    systemd -> service lifecycle / timer / postboot
    logind + polkit -> controlled reboot
    OpenSSH -> pinned Target transport

There is no per-call bridge process or alternate Core.

## Responsibilities

| Component | Responsibility |
| --- | --- |
| MCP server | stdio/Streamable HTTP transport and bound client identity |
| Go Core | tool behavior, limits, policy orchestration and audit |
| Policy | Client/Grant/Target/Project/capability decisions |
| Registry | settings, Targets, Projects, Clients, Grants and Activity |
| Go Admin | human management of the same Registry/policy model |
| SSH transport | strict-host-key remote execution/native Target operations |
| systemd | appliance lifecycle, maintenance timer, postboot, optional ingress |
| `install.sh` | install/update/migrate/rollback lifecycle |
| `deploy-pi.sh` | maintainer exact-commit transport/acceptance around the installer |

## Identity and request flow

Client identity is bound before tool discovery/invocation. Request arguments cannot replace the authenticated/forced identity.

`tools/list` is projected through the same authorization model used by execution, so a client can see fewer tools than exist in the Core catalog.

Request flow:

1. bind client identity;
2. validate tool/arguments;
3. evaluate global and scoped policy;
4. deny immediately when a precondition fails;
5. execute the bounded local/remote operation;
6. persist required audit evidence;
7. return structured result/error.

Missing Core/Registry state never falls back to another implementation.

## Target execution

Unix-like Targets use native POSIX utilities over pinned SSH; Windows Targets use PowerShell. Target ID plus pinned SSH host key is identity. Address/port are endpoint data.

When OpenSSH reports a recognized connection failure or host-identity mismatch, the transport may rediscover the same pinned identity among kernel neighbors and then a bounded directly attached private IPv4 subnet. Exactly one fingerprint match permits an audited compare-and-swap endpoint update followed by one retry. The original SSH command deadline covers discovery, endpoint persistence and that retry, rather than granting a new execution budget. Rediscovery accepts only one scan at a time, rejects concurrent requests without queuing, and uses at most a 15-second cooperative scan budget (or an earlier caller deadline). Cancellation or expired coverage cannot authorize an endpoint change or a replay. An already committed audited endpoint repair remains valid even if the subsequent command times out. Authentication failures, command execution timeouts, missing pins, ambiguous matches and replacement host keys fail closed without changing trust.

Structured filesystem mutation validates Project root, canonical path, symlink/reparse state, bounds/conflicts and audit availability. It never silently degrades into trusted shell. Windows path probes use native PowerShell literal-path access and preserve the distinction between a missing path and an inaccessible path; generated PowerShell continues to use the existing UTF-16LE -EncodedCommand transport rather than a second execution mechanism.

Privilege is a second authorization gate over an otherwise authorized execution; its security semantics are documented in [security.md](security.md). Trusted shell authorization uses a focused effective-privilege probe (UID/EUID on Unix-like Targets and the effective Windows token on Windows) before policy evaluation. Full Target inventory remains a status/diagnostic concern and is not a prerequisite for ordinary privilege=standard execution. Backend verification is performed only when elevated execution is requested or the transport is already elevated and must be guarded.

## Runtime and Registry

    /home/mcp-gateway/mcp-gateway/               root-owned runtime
    /home/mcp-gateway/.local/share/mcp-gateway/ Registry/backups
    /home/mcp-gateway/.config/mcp-gateway/       private mutable config

Runtime Registry open is non-migrating and requires the runtime's current schema. Read-only inspection is non-migrating. Restore preserves the backup schema exactly.

Schema transformation is explicit and coordinated:

    quiesce Registry users
      -> verified backup
      -> migrate
      -> status
      -> start appliance
      -> Doctor

The exact supported migrations live in Registry migration code/tests rather than duplicated prose.

## Compatibility contract

Machine-readable authority:

- `manifest.json` — package/release contract;
- `compatibility.json` — runtime/API/catalog/schema/protocol contract;
- `mcp-gateway version --json` — exact binary contract;
- Registry constants/migrations/tests — database implementation;
- Core catalog/policy — available and client-visible tool behavior.

Installer and project-contract tests require these sources to agree. Newer-than-runtime or unsupported Registry schemas fail closed.

A declared/cross-built architecture is not production evidence; ARMv6 acceptance still requires the real appliance.

## Installation, lifecycle and deployment

`install.sh` is the single activation/update/rollback engine. `mcp-gateway.target` is the canonical systemd lifecycle unit. Release packaging builds the immutable ARMv6 bundle; maintainer deployment proves exact Git provenance, transports that bundle, delegates activation/rollback to its installer and performs live acceptance.

The human release/deployment workflow belongs in `CONTRIBUTING.md` in a source checkout; executable gates belong in CI/scripts.

## Resource model

The reference appliance is constrained ARMv6 hardware. Tests, frontend builds, vulnerability analysis and cross-compilation belong on a development host; the appliance runs the static gateway, SQLite and system services.

### Observability on the ARMv6 appliance

The gateway uses the existing Registry and Go Core rather than adding an observability daemon, metrics database or new runtime dependency. Keep appliance-specific research, traces and measured baselines in private maintainer evidence outside the published source history. The design principles and public reference sources below remain applicable without those records.

Execution audit stores bounded metadata, not command text, working directories, input, environment or output. RUN_COMMAND and RUN_TASK pair the required intent with a terminal event via request ID, and include monotonic phase timings. The terminal audit has a bounded detached context; if it cannot be written, the response reports AUDIT_UNAVAILABLE and instructs the caller to verify remote state before retrying. This does not make the remote action and SQLite write atomic. Legacy rows and backups may still contain sensitive detail.

Retain the existing single SQLite connection per process, journal policy, and verified-backup-before-prune lifecycle. Prefer bounded ID-based reads and explicit summary requests; index, journal or SSH connection reuse changes require controlled measurements and trust-invalidation tests. No automatic replay of an ambiguous execution. The ARMv6 performance budgets below are proposed acceptance goals, not measured results.

The privacy and outcome design uses the existing server-generated request ID, typed bounded metadata, and a required durable intent before sensitive execution. Never infer orphaned operations from an attempts/outcomes count difference. Unknown outcomes must remain unknown; a failed audit write is not authorization to repeat a side effect. Complete coverage and actor attribution for all MCP tools remain separate acceptance work. Reference sources: OWASP Logging Cheat Sheet (https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html), Go context 1.27.1 (https://pkg.go.dev/context@go1.27.1), SQLite Query Planner (https://www.sqlite.org/queryplanner.html) and Backup API (https://www.sqlite.org/backup.html). These sources describe mechanisms, not measured ARMv6 performance or project-specific durability guarantees.

### ARMv6 resource optimization research (U-0)

Public technical references reviewed in December 2026. This section records candidate design decisions and proposed experiments, not measured appliance improvements.

The reference ARMv6 appliance has constrained RAM and CPU. Discover available memory, firmware GPU reservation, compression, cgroup controllers, pressure metrics, storage and enabled services locally. Do not assume that a controller or metric is present. RSS includes shared mappings, and cumulative fault and swap counters are not rates. Keep private observations, request identifiers and raw measurements outside published source history.

Internal mechanisms already present: ApplianceSnapshot reads memory, zram, load, disk, temperature, throttle and service status; HealthSnapshot uses one SQL statement; one SQLite connection per process, DELETE default journal, 5s busy timeout and verified backup-before-prune; bounded summary last 1000 rows; weekly maintenance Nice=5; SSH pinned host identities with scoped recovery and focused privilege probes; stateless MCP SDK v1.7.0 with request cancellation and 1 MiB body limit; HTTP read/write 60s, 64KiB header cap; Admin heavy-operation budget and request-specific deadline; Activity opt-in LIVE every 10s with hx-sync drop; local HTMX 2.0.4; static FileServer; package already CGO_ENABLED=0 GOARM=6, trimpath, stripped. The minimum Go toolchain is declared in go.mod, and the module includes golang.org/x/sync v0.22.0; exact cached source confirms Weighted.TryAcquire and Acquire. No overall admission budget established across independently running services.

| ID / priority | Recommended solution | Reuse | Source | Trade-off / verification |
| --- | --- | --- | --- | --- |
| OPT-01 P1 | Reclaim GPU reservation: test 32 MiB first, 16 MiB only after firmware/feature compatibility and physical boot recovery. | Existing firmware and config.txt | R1 | Reducing a 64 MiB GPU allocation to 32 or 16 MiB yields a theoretical 32 or 48 MiB respectively; actual Linux-visible gain depends on firmware and reservations. 16 uses cut-down firmware. No remote boot change without separate recovery plan and owner authorization. |
| OPT-02 P2 | Keep existing zram/zstd; expose actual allocated, original, peak, algorithm and deltas of swap/page-fault counters on demand. | ApplianceSnapshot, procfs/sysfs | R2,R3 | Measure original data, allocator overhead and historical peak separately; peak is not sustained use. Compare zstd vs lz4/lzo only in controlled isolated test if CPU/swap pressure warrants. No extra swap on SD or forced swapoff. |
| OPT-03 P1 | Bound concurrent expensive invocations per process and establish appliance-wide budget accounting for both ingress processes, Admin and SSH children. Return structured busy/retry guidance before side effects; preserve cheap health/diagnostics. | Core.Invoke, existing Admin heavy-operation gate, stdlib channel or already-pinned x/sync | R4,R5,R6 | Start with small measured limits; no unbounded queue, no caching grants, no auto-replay; per-process limit is not global. Verify multi-client fairness, cancellation, release of slots and total RSS. |
| OPT-04 P1 | Align execution budget, authorization probes, HTTP write deadline and provider deadline; expose effective bounds and explicit uncertainty for interrupted side effects. | context, net/http ResponseController, existing maintenance budget | R4,R6 | 3600s explicit execution can exceed HTTP 60s write deadline; exact end-to-end failure still needs tests. Do not globally disable timeouts or assume provider accepts long requests. Prefer existing target-side durable jobs for long builds only within approved scope. |
| OPT-05 P2 | Measure Go heap/GC and proc RSS/swap before tuning GOMEMLIMIT/GOGC per Go service. | runtime/metrics, systemd service environment, benchmark | R7,R8 | Soft Go memory limit excludes other processes and some allocations; can trade CPU/latency for RAM. Never use universal low limit or forced GC loops; measure each process with production-like workload. |
| OPT-06 P2 | Use actual cpu/io/pids controllers for relative maintenance priority where supported; keep current Nice=5 until evidence. Mark memory controller/PSI unavailable. | systemd, ApplianceSnapshot | R9,R10 | Do not rely on MemoryHigh/Max when the memory controller is absent; no automatic kernel flag change. TasksMax counts threads too; avoid starving Go/SSH. IOWeight impact depends on scheduler. |
| OPT-07 P2 | Measure duplicate process/service cost; allow intentional optional ingress stop/start and readiness in Admin through narrow lifecycle authority. Evaluate shared MCP listener only if authenticated per-route identity, token separation and revocation remain exact. | Existing systemd units, Core, authenticated client binding | R6,R9,R11 | Preserve both providers and security boundaries; no silently disabled service, no arbitrary systemctl endpoint. Shared Go binary pages already partially share memory; actual PSS/CPU delta required. |
| OPT-08 P2 | Reduce repeated Registry lookups and legacy Activity counts using request-scoped projections, exact filters and cursor pagination, preserving fresh authorization. Test bounded page cache/PRAGMA optimize only after plans and load measurements. | HealthSnapshot, Registry, existing OBS-09 | R12 | No new DB, no unverified indexes or WAL toggle. Keep durability; avoid synchronous OFF, automatic VACUUM and full scans. No authorization cache across calls. |
| OPT-09 P2 | Preserve zram, noatime and journal policy; add on-demand DB/free-page/backup/journal size and maintenance age. | Existing Doctor, maintenance and backup rotation | R2,R12,R13 | Inspect mount options and journal size before any change; no reason to reduce logging without evidence. Keep audit independent of diagnostic rate limits. SD wear not measured. |
| OPT-10 P2 | Pause LIVE polling when browser hidden, increase interval/backoff on failure, use bounded delta/cursor responses instead of repeat full count/render. | HTMX 2.0.4, existing activity template, Page Visibility | R14 | 3s is up to 1200 requests/hour per visible active tab before throttling. Do not enable eval to achieve this; normal polling remains opt-in and summary manual. |
| OPT-11 P3 | Inspect HTTP cache headers and use validated static asset versions / conditional GET for public immutable assets only. | net/http FileServer, embedded assets, build pipeline | R4,R15 | Preserve no-store for authenticated pages, errors with private data and credentials; never cache grants or tool results in shared cache. Precompression only if measured; avoid runtime gzip CPU. |
| OPT-12 P2 conditional | Measure resolve/probe/execute timings and SSH handshake; eliminate provably redundant probes; explicitly reject ambient mux reuse where trust must be checked. Consider native ControlMaster/Persist only after connection-reuse security tests. | OpenSSH 10.0p2 family, phase telemetry | R16 | No trust bypass, replay, weakening crypto or shared privileged master; idle sockets and CPU costs must be measured. |
| OPT-13 P3 conditional | Compare Cloudflared QUIC vs HTTP/2 only if measured tunnel transport dominates; read bounded local connector diagnostics, not a monitoring stack. | Existing cloudflared metrics and transport auto selection | R11 | Current connector version not verified; keep auto and both providers. Do not expose metrics or change TLS settings. Cumulative CPU usage cannot rank current load. |
| OPT-14 P3 conditional | Profile representative isolated ARMv6 workloads; evaluate Go PGO only when CPU hotspot established and reproduce exact-profile build provenance. | Existing benchmark, go test -benchmem, runtime/pprof, cross-build | R7,R17 | No continuous profiler or public debug listener, no unsafe compiler flags, no ARMv7 binary. Existing stripped package retained; compare peak RSS, size, CPU and latency. |
| OPT-15 P1 | Provide agent-facing actionable error taxonomy, safe discovery of effective capabilities and limits, and compact diagnostics; complete audit privacy, correlation, coverage and outcome correctness before aggregate claims. | Core.Invoke, MCP ToolAnnotations, existing Check Effective Access and summary | R6 | Stateless/no persistent conversational content remains default. No generic retries for ambiguous actions, no caching authority, no new local LLM. Verify tools/list and tool results via real provider routes. |

External source register, all consulted 2026-12-08/09; public sources only. Living documentation is not a physical benchmark:
- R1 https://www.raspberrypi.com/documentation/computers/legacy_config_txt.html and https://www.raspberrypi.com/documentation/computers/config_txt.html — legacy BCM2835 GPU split; 16 MiB firmware feature trade-off, actual boot compatibility untested.
- R2 https://docs.kernel.org/6.18/admin-guide/blockdev/zram.html — Linux 6.18, mm_stat including allocator overhead, algorithms; does not predict Pi CPU costs.
- R3 https://docs.kernel.org/6.18/filesystems/proc.html and https://docs.kernel.org/6.18/accounting/psi.html — Linux 6.18; PSI may be unavailable on the appliance; counters must be sampled as deltas, PSS depends on permissions.
- R4 https://pkg.go.dev/net/http@go1.27.1 — Go 1.27.1 server timeout semantics; proxy deadlines separate.
- R5 https://pkg.go.dev/golang.org/x/sync/semaphore — living package API; exact v0.22.0 online URL was inaccessible, exact local cached v0.22.0 source verified; semaphore cannot coordinate across processes.
- R6 https://pkg.go.dev/github.com/modelcontextprotocol/go-sdk@v1.7.0/mcp and https://modelcontextprotocol.io/specification/2026-07-28/basic/transports — SDK version and protocol, stateless/cancellation/body size; no guarantee of provider behavior.
- R7 https://go.dev/doc/gc-guide and https://pkg.go.dev/runtime/debug@go1.27.1 — Go GC and soft memory limit; measure CPU trade-off on ARMv6.
- R8 https://pkg.go.dev/runtime/metrics — runtime metrics API, living doc; check exact metric availability on Go 1.27.1; Go memory not process RSS.
- R9 https://www.freedesktop.org/software/systemd/man/257/systemd.resource-control.html — systemd 257 family (doc 257.13); kernel controller availability required.
- R10 https://docs.kernel.org/6.18/admin-guide/cgroup-v2.html — Linux 6.18; inspect actual root controllers; no inference about enabling absent controllers.
- R11 https://developers.cloudflare.com/tunnel/reference/run-parameters/ and https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/monitor-tunnels/metrics/ — living docs; installed version and metric names must be verified, no assumed relative QUIC efficiency.
- R12 https://www.sqlite.org/pragma.html ; https://www.sqlite.org/lang_analyze.html ; https://www.sqlite.org/lang_vacuum.html ; https://www.sqlite.org/howtocorrupt.html — applicable to candidate SQLite 3.53.4 (upstream dependency, production runtime version unverified); optimize may write stats, VACUUM rewrites DB, no durability relaxation.
- R13 https://manpages.debian.org/trixie/systemd/journald.conf.5.en.html — trixie systemd family; diagnostic log rate limits can drop messages; not audit retention.
- R14 https://htmx.org/attributes/hx-trigger/ ; https://htmx.org/docs/ ; https://developer.mozilla.org/en-US/docs/Web/API/Page_Visibility_API — HTMX 2.x living docs; local 2.0.4 verified, upstream current examples newer, validate against bundled JS and existing CSP.
- R15 https://www.rfc-editor.org/rfc/rfc9111.html — HTTP caching standard June 2022; only public assets, no private content.
- R16 https://manpages.debian.org/trixie/openssh-client/ssh_config.5.en.html — OpenSSH 10.0 family; control socket lifetime/trust validation required.
- R17 https://go.dev/doc/diagnostics ; https://go.dev/doc/pgo — official Go profiling/build guidance; representative profile and reproducibility needed.

Acceptance sequence: first non-mutating diagnostics and bounded work/timeout correctness (OPT-03/04/15 and remaining audit correctness work), then UI/database work reduction (OPT-08/10), separately planned physical boot experiment OPT-01, then repeatable physical comparison of OPT-02/05/06/07/12/13/14 as justified. No new service or dependency by default. Baseline vs candidate at identical workload: p50/p95/p99, failures, CPU delta, RSS/PSS and peak, MemAvailable minimum, swap in/out and major-fault deltas, database/write volume, thermal/throttle and tunnel readiness. Repeat at least three times on isolated fixtures, including concurrent clients and maintenance overlap; no stress on live Registry. Keep proposed budgets (<=2 MiB added steady RSS, <=5% p95 regression, <=2s bounded summary) as unverified goals; separately test overload, cancellation, permission revocation and recovery. Do not accept resource savings that reduce security, durability or provider connectivity.

#### Implemented resource controls (OPT-02, OPT-03, OPT-10)

Core admission bounds non-health MCP operations to two simultaneously per Core instance using a native buffered channel. Authorization is still evaluated before admission; excess operations return GATEWAY_BUSY without remote execution or waiting for a slot. Health remains outside this gate. The current independent MCP processes, direct Admin/CLI operations and requests before admission are not globally bounded by this control. Two is an initial conservative candidate limit, not measured appliance capacity. Validate concurrent ingress load before establishing a global budget.

Admin Activity LIVE uses a ten-second refresh while visible, a two-second query budget and the latest 1,000-row window by ID before filters, with at most 25 displayed rows. No full-history count is executed in LIVE; pause for historical search. Existing HTMX synchronization drops overlapping requests. The document-level beforeRequest listener cancels new hidden-tab polls, without changing CSP or affecting other actions. This reduces scheduled requests from 1,200 to 360 per hour per continuously visible tab (theoretical maximum); actual CPU/IO savings require physical measurement.

ApplianceSnapshot reads zram0 mm_stat and the selected algorithm from comp_algorithm. Structured zram availability distinguishes missing/invalid observations from genuine zero allocation. Legacy zram_used_mb remains a rounded-down compatibility field; consumers needing reliable availability must use the structured zram observation. No change to swap configuration or firmware.

Implementation sources checked in December 2026: Go Memory Model (https://go.dev/ref/mem) documents buffered-channel admission; native Go 1.27.1 requires no new dependency. HTMX 2.x events (https://v2.htmx.org/events/) and MDN Document.hidden (https://developer.mozilla.org/en-US/docs/Web/API/Document/hidden) support cancellation of hidden-page requests; verify actual bundled HTMX 2.0.4. Linux 6.18 zram ABI (https://docs.kernel.org/6.18/admin-guide/blockdev/zram.html) defines mm_stat and bracketed active algorithm; synthetic parser fixtures exercise the ABI, not live candidate measurements.
