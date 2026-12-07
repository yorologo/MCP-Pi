# Contributing to MCP-Pi

Keep changes small, reviewable and aligned with **KISS + Reuse First + Least Privilege + Fail Closed + Evidence Before PASS**.

## Branches and authority

`develop` is integration and `main` is stable release history. Feature branches are not production authority.

Source/API/schema/protocol truth comes from Go code/tests plus `manifest.json`, `compatibility.json` and `mcp-gateway version --json`. CI defines the executable repository gates. Live production is authoritative only for its deployed commit/runtime/Registry/service evidence.

## Development flow

1. prove the repository, branch and worktree state;
2. inspect and reuse the existing mechanism;
3. change only the required surface;
4. add tests for meaningful contracts/regressions;
5. run focused validation;
6. run the full relevant repository gates;
7. update the canonical documentation instead of adding parallel prose;
8. review the complete diff before commit.

Local gates mirror CI as closely as the development host allows:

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

CI additionally performs vulnerability reachability analysis, shell static analysis, ARMv6 cross-build and release-package inspection.

## Frontend

Go Admin templates/static files are canonical:

    mcp-adapter/internal/admin/templates
    mcp-adapter/internal/admin/static

Tailwind writes directly to the embedded static directory. Do not create a second asset tree/framework without a concrete requirement.

## Documentation

### Public project website

`site/` is a static presentation and educational demo, separate from Go Admin and
the appliance release bundle. Its small vanilla-JavaScript preferences and local
Tailwind 3.4.17 styles derive from `yorologo/Me` at commit
`1d4b98c80e5ee150071db3ee8b099845ba228dbc`; product copy and scenarios are MCP-Pi-specific.
No project license has been declared; do not advertise MIT licensing.

Edit HTML and both languages in `site/assets/js/site.js`. Keep the HTML Spanish
fallback consistent. The demo generator reads only the frozen policy fixture;
Go policy tests validate that fixture. It displays internal policy decisions,
not MCP responses, execution results or real Activity records. A passing
`target_admin` grant check is only one gate of privileged execution.

    node site/scripts/build-demo.mjs
    node site/scripts/build-css.mjs
    node --test site/tests/*.test.mjs
    node site/scripts/build-demo.mjs --check
    npx --yes --package=vnu-jar@26.8.30 vnu --errors-only site/index.html site/demo/index.html site/guide/index.html site/404.html

The Pages workflow also runs the relevant Go policy tests and compares rebuilt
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

Do not duplicate numeric compatibility values, SQL definitions, CLI flags, systemd dependency graphs or CI command lists in prose when code/metadata/`--help`/units/CI are the better authority.

## Dependencies and security-sensitive changes

Prefer the standard library/platform or an existing dependency. A new runtime dependency needs a concrete operational reason; release bundles must not require development tooling.

Policy, grants, filesystem confinement, trusted shell, Target privilege, SSH identity, backup/restore, Admin sessions and deployment changes require explicit negative/fail-closed tests.

## Release candidate workflow

A release tag is created only after the exact pushed candidate commit has passed remote CI.

Before pushing a candidate:

1. complete local gates and diff review;
2. cross-build Linux ARMv6;
3. build/inspect the canonical release bundle from the exact clean commit;
4. ensure CURRENT docs have no parallel lifecycle/release path.

Then push the exact integration SHA and verify its CI run:

    SHA=$(git rev-parse HEAD)
    git push origin develop
    gh run list --commit "$SHA" --limit 10
    gh run watch <run-id> --exit-status
    test "$(gh run view <run-id> --json headSha --jq .headSha)" = "$SHA"

If a push produces no CI run, first verify the remote branch SHA and check Actions availability. Once the default branch contains the manual CI trigger, use `gh workflow run ci.yml --ref develop` to request the same validation, then verify the resulting run's exact `headSha` and successful conclusion. Manual dispatch never publishes a release. If the trigger is not yet available or the run is missing, do not tag or deploy without successful exact-SHA CI.

Only after that evidence create/push the immutable annotated version tag. Tag CI reruns validation and the release job publishes or verifies the canonical ARMv6 bundle plus checksum as GitHub Release assets.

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

Source/CI PASS is not production PASS. Verify, as applicable:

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
