#!/usr/bin/env bash
set -Eeuo pipefail
# Shared release gates. Run from an exact clean checkout; evidence is private
# and outside the worktree. No publication or production mutation here.
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$root"
fail(){ echo "ERROR: $*" >&2; exit 1; }
[ "$#" -eq 3 ] || fail "usage: $0 <portable|linux|windows|web-static|browser> <exact-sha> <evidence-directory>"
profile="$1"
case "$profile" in portable|linux|windows|web-static|browser) ;; *) fail "unknown profile";; esac
sha="$(git rev-parse HEAD)"
[ "$2" = "$sha" ] || fail "expected exact HEAD"
[ -z "$(git status --porcelain --untracked-files=normal)" ] || fail "clean worktree required"
umask 077
mkdir -p "$3"
out="$(cd "$3" && pwd -P)"
case "$out/" in "$root/"*) fail "evidence must be outside checkout";; esac
dir="$(mktemp -d "$out/$profile.XXXXXX")"
echo "EVIDENCE_DIR=$dir"
go_native(){
  [ "$(go env GOOS)" = "$(go env GOHOSTOS)" ] && [ "$(go env GOARCH)" = "$(go env GOHOSTARCH)" ] || fail "native Go execution required"
  go version
  case "$(go env GOVERSION)" in go1.27.*) ;; *) fail "Go 1.27.x required";; esac
}
node_version(){
  node --version
  [ "$(node -p 'Number(process.versions.node.split(".")[0])')" -ge 22 ] || fail "Node >=22 required"
}
run_profile(){
  printf 'commit=%s\nprofile=%s\nstarted=%s\n' "$sha" "$profile" "$(date -u +%FT%TZ)"
  uname -sm
  case "$profile" in
    portable)
      go_native
      node_version
      (cd mcp-adapter && go test -count=1 ./... && go vet ./... && go mod tidy -diff)
      scripts/verify-go-only.sh
      sh -n install.sh
      sh -n config/systemd/mcp-gateway-network-recovery
      for f in scripts/*.sh; do bash -n "$f"; done
      scripts/test-release-evidence.sh
      scripts/test-cli-wrapper.sh
      scripts/test-deploy-rollback.sh
      (cd tailwind && npm ci --no-audit && npm audit --audit-level=moderate)
      node mcp-adapter/internal/admin/app_js_test.mjs
      (cd tailwind && npm run build)
      git diff --check
      git diff --exit-code
      scripts/build-release-package.sh "$sha" "$dir"
      pkg="$(find "$dir" -maxdepth 1 -name 'MCP-Pi-*-linux-armv6-*.tar.gz' -print -quit)"
      test -n "$pkg"
      mkdir "$dir/extract"
      tar -tzf "$pkg" > "$dir/package.contents"
      grep -q '/bin/mcp-gateway-adapter$' "$dir/package.contents"
      grep -q '/install.sh$' "$dir/package.contents"
      if grep -E '/src/mcp_gateway|/requirements[.]txt$|[.]py$' "$dir/package.contents"; then fail "unexpected Python payload"; fi
      (umask 022; tar -xzf "$pkg" -C "$dir/extract")
      bundle="$(find "$dir/extract" -mindepth 1 -maxdepth 1 -type d -name 'MCP-Pi-*' -print -quit)"
      test -n "$bundle"
      for executable in bin/mcp-gateway-adapter bin/mcp-gateway bin/mcp-gateway-client-stdio install.sh; do test -x "$bundle/$executable"; done
      if grep -R -E 'backup-appliance[.]sh|build-armv6[.]sh|mcp-gateway repair|--skip-password' "$bundle/docs"; then fail "retired lifecycle path"; fi
      for f in manifest.json compatibility.json mcp-adapter/internal/brand/assets/mini-web.svg; do cmp "$f" "$bundle/$f"; done
      test -z "$(find "$bundle" -type d ! -perm -0005 -print -quit)"
      (cd "$bundle" && sha256sum -c SHA256SUMS)
      (cd "$dir" && sha256sum "$(basename "$pkg")" > "$(basename "$pkg").sha256")
      cat "$pkg.sha256"
      ;;
    linux)
      go_native
      [ "$(go env GOOS)" = linux ] || fail "native Linux Go host required"
      # Do not provision users, system files, or services on an operator host.
      # The disposable CI host or administrator supplies required unit fixtures.
      command -v shellcheck >/dev/null
      command -v systemd-analyze >/dev/null
      shellcheck --version
      systemd-analyze --version
      (cd mcp-adapter && go test -race -count=1 ./... &&
        go test -run '^$' -fuzz '^FuzzParseServiceStates$' -fuzztime=10s -parallel=2 ./internal/core &&
        go test -run '^$' -fuzz '^FuzzSelectADBDevice$' -fuzztime=10s -parallel=2 ./internal/remote &&
        go test -run '^$' -fuzz '^FuzzParsePOSIXSearch$' -fuzztime=10s -parallel=2 ./internal/remote &&
        go run golang.org/x/vuln/cmd/govulncheck@v1.8.0 ./...)
      shellcheck --severity=warning bin/mcp-gateway install.sh scripts/*.sh config/systemd/mcp-gateway-network-recovery
      systemd-analyze verify config/systemd/*.service config/systemd/*.timer config/systemd/*.target
      ;;
    windows)
      go_native
      [ "$(go env GOOS)" = windows ] || fail "native Windows Go host required"
      command -v powershell.exe >/dev/null
      (cd mcp-adapter && go test -count=1 -v ./internal/remote -run '(TestGeneratedWindowsScripts(HaveBalancedBlocks|ParseWithNativePowerShell)|TestGeneratedSSHSetupParseWithNativePowerShell|TestParseWindowsDirectoryListing|TestWindowsSearchSkipsReparsePointsWithNativePowerShell|TestWindowsSearchResultsWithNativePowerShell|TestWindowsTaskArgvWithNativePowerShell|TestWindowsPathAncestryWithNativePowerShell|TestWindowsGitStatusScopesNativeGit|TestWindowsPrivilegeFactsWithNativePowerShell|TestWindowsMetadataWithNativePowerShell|TestWindowsContentMutationWithNativePowerShell|TestWindowsPublicationWithNativePowerShell)$') >"$dir/windows-test.log" 2>&1 || { cat "$dir/windows-test.log"; fail "Windows regression failed"; }
      cat "$dir/windows-test.log"
      grep -Fq -- '--- PASS: TestGeneratedWindowsScriptsParseWithNativePowerShell' "$dir/windows-test.log"
      grep -Fq -- '--- PASS: TestGeneratedWindowsScriptsHaveBalancedBlocks' "$dir/windows-test.log"
      grep -Fq -- '--- PASS: TestGeneratedSSHSetupParseWithNativePowerShell' "$dir/windows-test.log"
      grep -Fq -- '--- PASS: TestParseWindowsDirectoryListing' "$dir/windows-test.log"
      grep -Fq -- '--- PASS: TestWindowsSearchSkipsReparsePointsWithNativePowerShell' "$dir/windows-test.log"
      grep -Fq -- '--- PASS: TestWindowsSearchResultsWithNativePowerShell' "$dir/windows-test.log"
      grep -Fq -- '--- PASS: TestWindowsTaskArgvWithNativePowerShell' "$dir/windows-test.log"
      grep -Fq -- '--- PASS: TestWindowsPathAncestryWithNativePowerShell' "$dir/windows-test.log"
      grep -Fq -- '--- PASS: TestWindowsGitStatusScopesNativeGit' "$dir/windows-test.log"
      grep -Fq -- '--- PASS: TestWindowsPrivilegeFactsWithNativePowerShell' "$dir/windows-test.log"
      grep -Fq -- '--- PASS: TestWindowsMetadataWithNativePowerShell' "$dir/windows-test.log"
      grep -Fq -- '--- PASS: TestWindowsContentMutationWithNativePowerShell' "$dir/windows-test.log"
      grep -Fq -- '--- PASS: TestWindowsPublicationWithNativePowerShell' "$dir/windows-test.log"
      if grep -Fq -- '--- SKIP:' "$dir/windows-test.log"; then fail "required Windows test skipped"; fi
      ;;
    web-static)
      go_native
      node_version
      (cd tailwind && npm ci --no-audit && npm audit --audit-level=moderate)
      npx --yes --package=vnu-jar@26.8.30 vnu --errors-only site/index.html site/demo/index.html site/guide/index.html site/404.html
      (cd mcp-adapter && go test -count=1 ./internal/policy -run 'Test(Authorization|PrivilegeAuthorization)MatchesFrozenPythonPolicy')
      node site/scripts/build-demo.mjs --check
      node --test site/tests/*.test.mjs
      node site/scripts/build-css.mjs
      git diff --exit-code
      node site/scripts/stage-site.mjs "$dir/pages"
      ;;
    browser)
      go_native
      node_version
      chrome="${CHROME_BIN:-google-chrome}"
      command -v "$chrome" >/dev/null
      "$chrome" --version
      "$chrome" --headless=new --disable-gpu --disable-dev-shm-usage --remote-debugging-port=0 --user-data-dir="$dir/chrome" about:blank >"$dir/chrome.log" 2>&1 &
      pid=$!
      trap 'kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true' EXIT
      ready=0
      for ((attempt=0; attempt<150; attempt++)); do
        kill -0 "$pid" 2>/dev/null || break
        if [ -s "$dir/chrome/DevToolsActivePort" ]; then
          port="$(head -n 1 "$dir/chrome/DevToolsActivePort")"
          if [[ "$port" =~ ^[0-9]+$ ]] && curl --fail --silent "http://127.0.0.1:$port/json/version" >/dev/null; then ready=1; break; fi
        fi
        sleep 0.2
      done
      if [ "$ready" -ne 1 ]; then cat "$dir/chrome.log"; fail "Chrome failed to start within 30 seconds"; fi
      node site/scripts/browser-smoke.mjs "http://127.0.0.1:$port"
      (cd mcp-adapter && MCP_ADMIN_BROWSER_CDP="http://127.0.0.1:$port" go test -count=1 -v -run '^TestAdminBrowserSmoke$' ./internal/admin) | tee "$dir/admin-browser.log"
      grep -Fq "ADMIN_BROWSER_PASS 84 " "$dir/admin-browser.log"
      grep -Fq "ADMIN_LIVE_VISIBILITY_PASS" "$dir/admin-browser.log"
      grep -Fq "ADMIN_LIVE_RECOVERY_PASS" "$dir/admin-browser.log"
      grep -Fq "ADMIN_OPERATOR_JOURNEY_PASS" "$dir/admin-browser.log"
      grep -Fq "ADMIN_CLIENT_TASK_REVISION_PASS" "$dir/admin-browser.log"
      grep -Fq "ADMIN_CLIENT_INVENTORY_PASS" "$dir/admin-browser.log"
      grep -Fq "ADMIN_EFFECTIVE_ACCESS_PARITY_PASS" "$dir/admin-browser.log"
      grep -Fq "ADMIN_SETTINGS_REVISION_PASS" "$dir/admin-browser.log"
      grep -Fq "ADMIN_ACTIVITY_PAGINATION_PASS" "$dir/admin-browser.log"
      grep -Fq "ADMIN_ACTIVITY_DETAIL_PASS" "$dir/admin-browser.log"
      grep -Fq "ADMIN_CONNECTION_GUIDE_PASS" "$dir/admin-browser.log"
      grep -Fq "ADMIN_ADB_CLIPBOARD_PASTE_PASS" "$dir/admin-browser.log"
      grep -Fq -- "--- PASS: TestAdminBrowserSmoke" "$dir/admin-browser.log"
      ;;
  esac
  test "$(git rev-parse HEAD)" = "$sha"
  test -z "$(git status --porcelain --untracked-files=normal)"
}
# pipefail ensures a failing gate never creates a successful receipt.
( run_profile ) 2>&1 | tee "$dir/checks.log"
log_digest="$(sha256sum "$dir/checks.log" | awk '{print $1}')"
[[ "$log_digest" =~ ^[0-9a-f]{64}$ ]] || fail "invalid evidence digest"
package_digest=""
if [ "$profile" = portable ]; then
  pkg="$(find "$dir" -maxdepth 1 -name 'MCP-Pi-*-linux-armv6-*.tar.gz' -print -quit)"
  package_digest="$(sha256sum "$pkg" | awk '{print $1}')"
  [[ "$package_digest" =~ ^[0-9a-f]{64}$ ]] || fail "invalid package digest"
fi
{
  printf 'commit=%s\nprofile=%s\nstatus=PASS\nfinished=%s\n' "$sha" "$profile" "$(date -u +%FT%TZ)"
  printf 'log_sha256=%s\n' "$log_digest"
  if [ "$profile" = portable ]; then printf 'package_sha256=%s\n' "$package_digest"; fi
} > "$dir/result.txt"

echo "VALIDATION_PROFILE_PASS $profile $sha $dir"
