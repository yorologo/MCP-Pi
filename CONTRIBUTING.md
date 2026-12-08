# Contributing to MCP-Pi

Keep changes small, reviewable and aligned with **KISS + Reuse First + Least Privilege + Fail Closed + Evidence Before PASS**.

## Branches and authority

`develop` is integration and `main` is stable release history. Feature branches are not production authority.

Source/API/schema/protocol truth comes from Go code/tests plus `manifest.json`, `compatibility.json` and `mcp-gateway version --json`. The shared validation scripts define the executable repository gates; GitHub Actions is one execution environment. Live production is authoritative only for its deployed commit/runtime/Registry/service evidence.

## Development flow

1. prove the repository, branch and worktree state;
2. inspect and reuse the existing mechanism;
3. change only the required surface;
4. add tests for meaningful contracts/regressions;
5. run focused validation;
6. run the full relevant repository gates;
7. update the canonical documentation instead of adding parallel prose;
8. review the complete diff before commit.

For quick feedback during development, run the following subset (not a release certification):

    cd mcp-adapter
    go test -count=1 ./...
    go vet ./...
    go mod tidy -diff
    cd ..
    scripts/verify-go-only.sh
    node mcp-adapter/internal/admin/app_js_test.mjs
    (cd tailwind && npm run build)
    ./install.sh --check
    git diff --check

Full certification additionally requires vulnerability reachability analysis, native race/fuzz and Windows tests, shell and systemd analysis, browser smoke tests, and ARMv6 package inspection.

## Frontend

Go Admin templates/static files are canonical:

    mcp-adapter/internal/admin/templates
    mcp-adapter/internal/admin/static

Tailwind writes directly to the embedded static directory. Do not create a second asset tree/framework without a concrete requirement.

## Documentation

### Public project website

`site/` is a static presentation and educational demo, separate from Go Admin and
the appliance release bundle. Its small vanilla-JavaScript preferences and local
Tailwind styles derive from `yorologo/Me` at commit
`1d4b98c80e5ee150071db3ee8b099845ba228dbc`; product copy and scenarios are MCP-Pi-specific.
No project license has been declared; do not advertise MIT licensing.

Edit HTML and both languages in `site/assets/js/site.js`. Keep the HTML Spanish
fallback consistent. The demo generator reads only the frozen policy fixture;
Go policy tests validate that fixture. It displays internal policy decisions,
not MCP responses, execution results or real Activity records. A passing
`target_admin` grant check is only one gate of privileged execution.

    node site/scripts/build-demo.mjs
    (cd tailwind && npm ci)
    node site/scripts/build-css.mjs
    node --test site/tests/*.test.mjs
    node site/scripts/build-demo.mjs --check
    npx --yes --package=vnu-jar@26.8.30 vnu --errors-only site/index.html site/demo/index.html site/guide/index.html site/404.html

The site uses the same locked Tailwind development dependencies as Admin. The shared validation gates audit this lockfile and reject known moderate or higher vulnerabilities. The Pages workflow also runs the relevant Go policy tests and compares rebuilt
CSS with committed CSS. It stages only the explicit public file allowlist;
tests, source tooling, private files and symlinks are excluded. Only a push to
`main` can deploy the validated artifact. Before enabling Pages, restrict the
`github-pages` environment to `main`; repository settings are a separate operator
step. Check real HTTPS pages after deployment, including `/MCP-Pi/demo/` and
`/MCP-Pi/guide/`. Do not copy `Me/CNAME` or change operational ingress.

Use a normal browser for visual acceptance in both languages/themes at mobile,
tablet and desktop widths. DOM tests and terminal-browser screenshots do not
certify visual quality or WCAG compliance.

Mini is the sole official MCP-Pi visual identity and mascot. The five canonical
SVGs live in `mcp-adapter/internal/brand/assets/`; the frontal pose identifies
the product, Admin and MCP server, while happy and thoughtful poses decorate
the demo and guide/404. Monochrome and silhouette variants are available for
special uses. The site copies must match the canonical SVGs byte for byte.
Keep the artwork offline, static and free of external references; do not use
decorative poses as authorization or health signals. To update artwork, copy
the canonical SVGs into `site/assets/brand/`, regenerate the social composition
and PNG when affected, and run the site and Go regression tests. The old shield
and pi badge are retired; Git history preserves them.

The guide pins a published ARMv6 package and checksum. When changing that example,
verify actual release asset names and extraction directory, and update its
regression check. Keep full installation and client instructions in README and
`docs/configuration.md` rather than duplicating them in the website.

### Canonical operator guides

Current documentation has one onboarding entry point and responsibility-based guides:

- `README.md` — obtain/install/bootstrap/first run and navigation;
- `docs/configuration.md` — Admin/Targets/Projects/Clients/ingress;
- `docs/operations.md` — lifecycle/health/update/maintenance/logs/performance;
- `docs/recovery.md` — rollback/troubleshooting/restore/disaster recovery;
- `docs/architecture.md` — system and compatibility semantics;
- `docs/security.md` — grants/writes/shell/privilege/security;
- `CHANGELOG.md` — repository change history.

`AGENTS.md` contains only automation-specific operating rules. Historical reconstruction belongs to Git history rather than a second documentation tree in HEAD.

Do not duplicate numeric compatibility values, SQL definitions, CLI flags, systemd dependency graphs or validation command lists in prose when code/metadata/`--help`/units/shared gate scripts are the better authority.

## Dependencies and security-sensitive changes

Prefer the standard library/platform or an existing dependency. A new runtime dependency needs a concrete operational reason; release bundles must not require development tooling.

Policy, grants, filesystem confinement, trusted shell, Target privilege, SSH identity, backup/restore, Admin sessions and deployment changes require explicit negative/fail-closed tests.

## Release candidate workflow

A release tag is created only after the exact pushed candidate commit has passed all required gates. Use GitHub Actions when available or the same shared gates on trusted, authorized local hosts. Neither path weakens the required checks.

Before certification, complete local gates and diff review, commit and push the exact integration SHA. Use a clean checkout of that SHA on each host; run profiles sequentially if they share a checkout because dependency installation and CSS generation write local files. Do not copy credentials, production databases, or private configuration into test environments.

```sh
SHA=$(git rev-parse HEAD)
git push origin develop
```

### Distributed certification (independent of GitHub Actions)

The canonical executable gate is `scripts/validate-release.sh <profile> <exact-sha> <evidence-root>`. The profiles are `portable`, `linux`, `windows`, `web-static`, and `browser`. Each writes an isolated evidence directory outside the checkout, including tool versions, log, SHA and a success receipt only after every check passes. Use Git Bash for the Windows profile with native Go and Windows PowerShell. Use native Linux with race/fuzz support, shellcheck, and systemd-analyze for the Linux profile; provision the unit verification fixtures from the CI setup step **only on a disposable validation host**, never on a running appliance. A Chrome-compatible executable can be selected with `CHROME_BIN`; use a non-root user and normal browser sandbox. Static HTML validation and vulnerability scanning need access to their pinned tools/data. Missing tools, offline dependency failures, skipped required tests and unavailable hosts are blockers, not waivers.

Copy complete evidence directories from the trusted hosts via authorized channels. Verify the five results and the portable profile's exact artifact:

```sh
scripts/verify-release-evidence.sh "$SHA" <portable-dir> <linux-dir> <windows-dir> <web-static-dir> <browser-dir>
```

Review the logs and tool versions, and retain the evidence outside Git, using the repository's resumable jobs where appropriate. SHA-256 detects mismatches; these are maintainer-controlled records, not cryptographic attestations of remote execution. Physical acceptance and lifecycle-specific validation remain additional requirements. A result from a different commit is not an exact-SHA certificate.

Once the maintainer has authorized promotion and all evidence is satisfactory, fast-forward main, create an immutable annotated version tag, and publish the exact verified portable package and its checksum via GitHub CLI (`gh release create <tag> <package> <package.sha256> --verify-tag --generate-notes`). Check that no release or conflicting tag already exists, recheck the remote tag commit, verify the downloaded assets, and do not silently replace an existing asset. For the distributed path, include the exact line `release-authority: maintainer-local` in the annotated tag message. The tag workflow still validates source but does not build or publish an asset for that tag. A regular annotated tag selects the existing Actions publisher. This avoids competing builds on different hosts; the marker is a publisher selection, not proof of certification. Never use it to bypass any gate. Publishing GitHub Pages is separate from publishing the appliance package.

### GitHub Actions execution

The existing workflows invoke the same profiles. Confirm successful CI and Pages runs on the exact SHA before tagging. If a push produces no run, verify the remote SHA and Actions availability; manual dispatch requests the same checks, never a release. Confirm both the resulting `headSha` and successful conclusion. An Actions startup failure is not a code failure or certification. If neither execution path satisfies the required gates, do not tag or deploy. Tag CI validates the source and publishes or verifies the canonical ARMv6 bundle and checksum as GitHub Release assets.

Do not reuse an already published version identifier for changed software.

## Exact-commit appliance deployment

Deployment is a maintainer workflow around the same installer used by users; it is not another lifecycle engine.

Configure the destination explicitly through environment or ignored `.mcp-pi.local.env`:

    MCP_PI_HOST=<appliance-host>
    MCP_PI_USER=<ssh-user>
    MCP_PI_IDENTITY_FILE=<optional-key-path>

No repository-specific host/user fallback is allowed.

Launch through the resumable wrapper:

    scripts/run-resumable.sh start --expect-marker DEPLOYMENT_VERIFIED <job-id> -- scripts/deploy-pi.sh <exact-sha>

Use `scripts/run-resumable.sh status <job-id>` / `log <job-id>` after a control-session interruption instead of starting a second deployment.

The deployer proves Git/source provenance, builds/transfers/verifies the canonical bundle, validates the candidate and systemd units, delegates activation/rollback to bundled `install.sh`, performs production acceptance and records deployed commit/package/binary evidence.

If acceptance fails after activation, rollback remains the installer's responsibility.

## Production acceptance

Source/CI PASS is not production PASS. For operator-facing changes, walk the documented download/checksum, install, bootstrap, least-privilege configuration, live client call, audit, maintenance and recovery journey. Verify actual commands, links, exit statuses and the published asset names. Use fresh synthetic Registries to exercise incomplete setup and unavailable data; distinguish local Core health from transport and effective client access. Do not claim visual or full installation acceptance from template tests alone.

For Android ADB changes, verify malformed and truncated smart-socket responses, missing/unauthorized/offline and duplicate serials, non-USB transport, exact grants, audit failures and isolation from SSH. Keep schema migration and rollback tests. Physical acceptance requires a deliberately authorized USB device and a trusted loopback ADB daemon; protocol fixtures and ARMv6 compilation alone do not certify a real device. Do not install a daemon, pair, grant USB access or stop services merely to make a test pass.

Verify, as applicable:

For bulk Registry maintenance changes, measure synthetic data matching the observed backlog on the destination architecture. Separate fixture creation from the real operation deadline, record each phase and verify backup coverage and atomic audit evidence. Verify the test filesystem and available memory first: use a private disk-backed temporary directory on the destination filesystem type for storage benchmarks, not a RAM-backed /tmp. Small tmpfs tests prove functional behavior only; they do not establish disk latency or memory headroom. A local or CI pass does not establish an ARMv6 latency budget. Stop repeated physical stress runs when unrelated control-plane requests time out; do not extend production deadlines merely to hide a failed test.


- exact deployed commit/package/binary hashes;
- root-owned runtime and expected persistent ownership;
- `mcp-gateway.target`, required services, maintenance timer and postboot;
- MCP liveness/readiness;
- Registry integrity/compatibility;
- Doctor and Target reachability;
- explicitly enabled optional ingress;
- critical negative security behavior;
- ARMv6 performance when performance changed.

Commit, tag, release and deployment are separate evidence boundaries.
