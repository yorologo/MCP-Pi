#!/usr/bin/env bash
set -Eeuo pipefail

# Exercise the real maintainer script against an isolated local fake SSH/scp
# peer. No actual ssh/scp, real host, service, installer or credentials can be
# reached. Only the narrow read-only identity heredoc is executed locally.
root="$(cd "$(dirname "$0")/.." && pwd -P)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/repo/scripts" "$tmp/bin"
cp "$root/scripts/deploy-pi.sh" "$tmp/repo/scripts/"
export FIXTURE_ROOT="$tmp"
export FIXTURE_NEW_SHA=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
export FIXTURE_OLD_SHA=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
: > "$tmp/identity"
cat > "$tmp/bin/git" <<'STUB'
#!/usr/bin/env bash
set -eu
[ "$1" = -C ] && [ "$2" = "$FIXTURE_ROOT/repo" ]; shift 2
case "$1" in
    rev-parse) printf '%s\n' "$FIXTURE_NEW_SHA" ;;
    branch) echo develop ;;
    status|fetch) : ;;
    *) exit 91 ;;
esac
STUB
cat > "$tmp/bin/file" <<'STUB'
#!/bin/sh
echo "fixture: ELF 32-bit LSB executable, ARM"
STUB
for cmd in go sudo systemd-analyze; do
    printf '#!/bin/sh\nexit 92\n' > "$tmp/bin/$cmd"
done
cat > "$tmp/bin/systemctl" <<'STUB'
#!/usr/bin/env bash
set -eu
[ "$#" -eq 3 ] && [ "$1" = is-active ] && [ "$2" = --quiet ] || exit 92
case "$3" in mcp-gateway-admin|mcp-gateway-mcp) ;; *) exit 92 ;; esac
[ "$FIXTURE_CASE" != service_not_ready ]
STUB
cat > "$tmp/bin/curl" <<'STUB'
#!/usr/bin/env bash
set -eu
[ "$#" -eq 4 ] && [ "$1" = --max-time ] && [ "$2" = 5 ] && [ "$3" = -fsS ] || exit 92
case "$4" in http://127.0.0.1/login|http://127.0.0.1:8090/ready) ;; *) exit 92 ;; esac
[ "$FIXTURE_CASE" != http_not_ready ]
STUB
cat > "$tmp/bin/scp" <<'STUB'
#!/usr/bin/env bash
set -eu
for last; do :; done
[[ "$last" = fixture@fixture.invalid:/tmp/mcp-gateway-deploy-* ]]
echo transfer >> "$FIXTURE_TRACE"
STUB
cat > "$tmp/repo/scripts/build-release-package.sh" <<'STUB'
#!/usr/bin/env bash
set -eu
[ "$1" = "$FIXTURE_NEW_SHA" ]
mkdir -p "$2/staging/MCP-Pi-fixture/bin"
printf 'candidate bytes' > "$2/staging/MCP-Pi-fixture/bin/mcp-gateway-adapter"
chmod 0755 "$2/staging/MCP-Pi-fixture/bin/mcp-gateway-adapter"
tar -czf "$2/MCP-Pi-fixture-linux-armv6-test.tar.gz" -C "$2/staging" MCP-Pi-fixture
STUB
cat > "$tmp/bin/ssh" <<'STUB'
#!/usr/bin/env bash
set -eu
while [ "$#" -gt 0 ]; do
    case "$1" in
        -i|-o) shift 2 ;;
        fixture@fixture.invalid) shift; break ;;
        *) echo "unexpected fixture SSH arg" >&2; exit 91 ;;
    esac
done
[ "$#" -gt 0 ]
if [ "$1" = bash ]; then
    [ "$2" = -s ] && [ "$3" = -- ]
    body=$(cat)
    case "$4" in
        /home/mcp-gateway/mcp-gateway)
            case "$#" in
                5)
                    # The read-only identity heredoc executes only against
                    # the disposable mirror, never the canonical host path.
                    case "$5" in preflight|ready) ;; *) exit 91 ;; esac
                    echo identity >> "$FIXTURE_TRACE"
                    if [ "$FIXTURE_CASE" = preflight_io ] || { [ "$FIXTURE_CASE" = verify_io ] && grep -q '^rollback$' "$FIXTURE_TRACE"; }; then
                        exit 17
                    fi
                    if [ "$FIXTURE_CASE" = preflight_bad_frame ] || { [ "$FIXTURE_CASE" = verify_bad_frame ] && [ "$5" = ready ]; }; then
                        echo "unexpected identity frame"
                    else
                        printf '%s\n' "$body" | bash -s -- "$FIXTURE_REMOTE" "$5"
                    fi
                    ;;
                9)
                    echo acceptance >> "$FIXTURE_TRACE"
                    if [ "$FIXTURE_CASE" = acceptance_failure ]; then exit 17; fi
                    [ "$5" = "$(sha256sum < "$FIXTURE_REMOTE/bin/mcp-gateway-adapter" | awk '{print $1}')" ]
                    ;;
                6)
                    echo provenance_verify >> "$FIXTURE_TRACE"
                    if [ "$FIXTURE_CASE" = provenance_failure ]; then exit 17; fi
                    [ "$5" = "$(cat "$FIXTURE_REMOTE/.deployed-git-sha")" ]
                    [ "$6" = "$(sha256sum < "$FIXTURE_REMOTE/bin/mcp-gateway-adapter" | awk '{print $1}')" ]
                    ;;
                *) exit 91 ;;
            esac
            ;;
        /tmp/mcp-gateway-deploy-*)
            case "$#" in
                6) echo candidate_check >> "$FIXTURE_TRACE" ;;
                4)
                    echo activation >> "$FIXTURE_TRACE"
                    printf 'candidate bytes' > "$FIXTURE_REMOTE/bin/mcp-gateway-adapter"
                    printf '%s\n' "$FIXTURE_NEW_SHA" > "$FIXTURE_REMOTE/.deployed-git-sha"
                    if [ "$FIXTURE_CASE" = activation_disconnect ]; then echo "INSTALL_VERIFIED"; exit 255; fi
                    if [ "$FIXTURE_CASE" = activation_no_receipt ]; then echo "unverified installer response"
                    else echo "INSTALL_VERIFIED"; fi
                    ;;
                *) exit 91 ;;
            esac
            ;;
        *) echo "unexpected fixture SSH script" >&2; exit 91 ;;
    esac
    exit 0
fi
[ "$#" -eq 1 ] || exit 91
case "$1" in
    "test -d "*) echo preflight >> "$FIXTURE_TRACE";;
    "cat "*) cat "$FIXTURE_REMOTE/.deployed-git-sha" 2>/dev/null || true ;;
    "systemctl is-enabled"*) exit 1 ;;
    "mkdir -p "*) echo upload >> "$FIXTURE_TRACE" ;;
    "sudo rm -rf "*) echo cleanup >> "$FIXTURE_TRACE" ;;
    "sudo install -o root "*) echo provenance_write >> "$FIXTURE_TRACE" ;;
    "sudo '/home/mcp-gateway/mcp-gateway/install.sh' --rollback")
        echo rollback >> "$FIXTURE_TRACE"
        if [ "$FIXTURE_CASE" = rollback_fail ]; then echo "ROLLBACK_VERIFIED"; exit 17; fi
        printf 'old runtime bytes' > "$FIXTURE_REMOTE/bin/mcp-gateway-adapter"
        if [ "$FIXTURE_CASE" = absent_commit ] || [ "$FIXTURE_CASE" = wrong_absence ]; then rm "$FIXTURE_REMOTE/.deployed-git-sha"
        elif [ "$FIXTURE_CASE" = wrong_commit ]; then printf '%s\n' "$FIXTURE_NEW_SHA" > "$FIXTURE_REMOTE/.deployed-git-sha"
        else printf '%s\n' "$FIXTURE_OLD_SHA" > "$FIXTURE_REMOTE/.deployed-git-sha"; fi
        if [ "$FIXTURE_CASE" = wrong_binary ]; then printf 'wrong runtime bytes' > "$FIXTURE_REMOTE/bin/mcp-gateway-adapter"; fi
        if [ "$FIXTURE_CASE" = missing_receipt ]; then echo "installer output without receipt"
        else echo "ROLLBACK_VERIFIED"; fi
        ;;
    "test "*)
        # The old code expands cat LOCALLY before SSH. Record that fact,
        # fail the old remote assertion; do not execute an arbitrary command.
        echo "legacy_verify:$1" >> "$FIXTURE_TRACE"
        exit 1
        ;;
    *) echo "unrecognized fixture SSH command: $1" >&2; exit 91 ;;
esac
STUB
chmod 0700 "$tmp/bin/"* "$tmp/repo/scripts/build-release-package.sh"
export PATH="$tmp/bin:$PATH" MCP_PI_HOST=fixture.invalid MCP_PI_USER=fixture
export MCP_PI_IDENTITY_FILE="$tmp/identity" MCP_DEPLOY_ALLOW_DIRECT=1 MCP_DEPLOY_FORCE=1 MCP_DEPLOY_INJECT_FAILURE=after-activation
export TMPDIR="$tmp"
failed=0
for scenario in success absent_commit rollback_fail missing_receipt wrong_commit wrong_binary verify_io service_not_ready http_not_ready activation_disconnect activation_no_receipt preflight_io preflight_bad_frame corrupt_commit marker_symlink adapter_symlink wrong_absence verify_bad_frame acceptance_failure provenance_failure verified_deploy; do
    export FIXTURE_CASE="$scenario" FIXTURE_REMOTE="$tmp/remote-$scenario" FIXTURE_TRACE="$tmp/trace-$scenario"
    mkdir -p "$FIXTURE_REMOTE/bin"
    : > "$FIXTURE_TRACE"
    printf 'old runtime bytes' > "$FIXTURE_REMOTE/bin/mcp-gateway-adapter"
    chmod 0755 "$FIXTURE_REMOTE/bin/mcp-gateway-adapter"
    if [ "$scenario" = corrupt_commit ]; then printf 'invalid marker\n' > "$FIXTURE_REMOTE/.deployed-git-sha"
    elif [ "$scenario" != absent_commit ]; then printf '%s\n' "$FIXTURE_OLD_SHA" > "$FIXTURE_REMOTE/.deployed-git-sha"; fi
    case "$scenario" in
        marker_symlink)
            mv "$FIXTURE_REMOTE/.deployed-git-sha" "$FIXTURE_REMOTE/marker-decoy"
            ln -s "$FIXTURE_REMOTE/marker-decoy" "$FIXTURE_REMOTE/.deployed-git-sha"
            ;;
        adapter_symlink)
            mv "$FIXTURE_REMOTE/bin/mcp-gateway-adapter" "$FIXTURE_REMOTE/bin/adapter-decoy"
            ln -s "$FIXTURE_REMOTE/bin/adapter-decoy" "$FIXTURE_REMOTE/bin/mcp-gateway-adapter"
            ;;
    esac
    export MCP_DEPLOY_INJECT_FAILURE=after-activation
    expected=90
    case "$scenario" in
        success|absent_commit|preflight_io|preflight_bad_frame|corrupt_commit|marker_symlink|adapter_symlink) expected=1 ;;
        acceptance_failure|provenance_failure) expected=17; MCP_DEPLOY_INJECT_FAILURE="" ;;
        verified_deploy) expected=0; MCP_DEPLOY_INJECT_FAILURE="" ;;
    esac
    rc=0
    bash "$tmp/repo/scripts/deploy-pi.sh" "$FIXTURE_NEW_SHA" >"$tmp/log-$scenario" 2>&1 || rc=$?
    ok=1
    if [ "$rc" -ne "$expected" ]; then ok=0; fi
    case "$scenario" in
        success|absent_commit|acceptance_failure|provenance_failure)
            grep -q '^ROLLBACK_VERIFIED old_sha=' "$tmp/log-$scenario" || ok=0
            grep -qx 'CONTROL_PLANE_RESTORED reason=rollback' "$tmp/log-$scenario" || ok=0
            grep -qx 'old runtime bytes' "$FIXTURE_REMOTE/bin/mcp-gateway-adapter" || ok=0
            grep -qx cleanup "$FIXTURE_TRACE" || ok=0
            [ "$(grep -c '^identity$' "$FIXTURE_TRACE")" -eq 2 ] || ok=0
            if grep -q '^legacy_verify:' "$FIXTURE_TRACE"; then ok=0; fi
            expected_digest="$(printf 'old runtime bytes' | sha256sum | awk '{print $1}')"
            expected_commit="$FIXTURE_OLD_SHA"
            [ "$scenario" != absent_commit ] || expected_commit=absent
            grep -Fxq "ROLLBACK_VERIFIED old_sha=$expected_commit adapter_sha256=$expected_digest" "$tmp/log-$scenario" || ok=0
            ;;
        preflight_io|preflight_bad_frame|corrupt_commit|marker_symlink|adapter_symlink)
            [ "$(grep -c '^identity$' "$FIXTURE_TRACE")" -eq 1 ] || ok=0
            if grep -Eq '^(upload|activation|rollback|cleanup)$' "$FIXTURE_TRACE"; then ok=0; fi
            ;;
        activation_disconnect|activation_no_receipt)
            grep -q '^ACTIVATION_UNVERIFIED' "$tmp/log-$scenario" || ok=0
            if grep -Eq '^(rollback|cleanup)$' "$FIXTURE_TRACE"; then ok=0; fi
            if grep -Eq '^INSTALL_VERIFIED|^CONTROL_PLANE_RESTORED reason=deploy' "$tmp/log-$scenario"; then ok=0; fi
            ;;
        verified_deploy)
            grep -qx DEPLOYMENT_VERIFIED "$tmp/log-$scenario" || ok=0
            grep -qx acceptance "$FIXTURE_TRACE" || ok=0
            grep -qx provenance_verify "$FIXTURE_TRACE" || ok=0
            grep -qx cleanup "$FIXTURE_TRACE" || ok=0
            grep -qx 'candidate bytes' "$FIXTURE_REMOTE/bin/mcp-gateway-adapter" || ok=0
            ;;
        *)
            grep -q '^ROLLBACK_FAILED:' "$tmp/log-$scenario" || ok=0
            case "$scenario" in
                rollback_fail) reason='stage=installer exit=17' ;;
                missing_receipt) reason=stage=installer_receipt ;;
                wrong_commit|wrong_binary|wrong_absence) reason=stage=previous_identity_mismatch ;;
                *) reason=stage=remote_identity_or_readiness ;;
            esac
            grep -Fxq "ROLLBACK_PROOF_FAILED $reason" "$tmp/log-$scenario" || ok=0
            if grep -qx cleanup "$FIXTURE_TRACE"; then ok=0; fi
            ;;
    esac
    case "$scenario" in success|absent_commit|acceptance_failure|provenance_failure) ;; *)
        if grep -Eq '^ROLLBACK_VERIFIED|^CONTROL_PLANE_RESTORED reason=rollback' "$tmp/log-$scenario"; then ok=0; fi
        ;;
    esac
    if [ "$scenario" != verified_deploy ] && grep -Eq '^DEPLOYMENT_VERIFIED' "$tmp/log-$scenario"; then ok=0; fi
    if [ "$ok" = 1 ]; then printf 'PASS %s\n' "$scenario"
    else
        printf 'FAIL %s rc=%s expected=%s\n' "$scenario" "$rc" "$expected"
        cat "$FIXTURE_TRACE" "$tmp/log-$scenario"
        failed=1
    fi
done
[ "$failed" -eq 0 ] || exit 1
echo DEPLOY_ROLLBACK_FIXTURE_PASS
