#!/usr/bin/env bash
set -Eeuo pipefail
# Verify trusted maintainer receipts without evaluating them as shell code.
cd "$(dirname "${BASH_SOURCE[0]}")/.."
fail(){ echo "ERROR: $*" >&2; exit 1; }
[ "$#" -eq 6 ] || fail "usage: $0 <sha> <portable-dir> <linux-dir> <windows-dir> <web-static-dir> <browser-dir>"
sha="$1"; shift
[ "$(git rev-parse HEAD)" = "$sha" ] || fail "expected exact HEAD"
[ -z "$(git status --porcelain --untracked-files=normal)" ] || fail "clean worktree required"
field(){
  awk -F= -v key="$2" '$1==key {n++; value=substr($0,length(key)+2)} END {if(n!=1 || value=="") exit 1; print value}' "$1"
}
digest(){ sha256sum "$1" | awk '{print $1}'; }
regular(){ [ -f "$1" ] && [ ! -L "$1" ]; }
for profile in portable linux windows web-static browser; do
  dir="$1"; shift
  receipt="$dir/result.txt"
  log="$dir/checks.log"
  regular "$receipt" && regular "$log" && [ -s "$log" ] || fail "missing $profile receipt or log"
  [ "$(field "$receipt" commit)" = "$sha" ] || fail "$profile SHA mismatch"
  [ "$(field "$receipt" profile)" = "$profile" ] || fail "$profile identity mismatch"
  [ "$(field "$receipt" status)" = PASS ] || fail "$profile not PASS"
  [ "$(field "$receipt" log_sha256)" = "$(digest "$log")" ] || fail "$profile log checksum mismatch"
  grep -Fxq "commit=$sha" "$log" && grep -Fxq "profile=$profile" "$log" || fail "$profile log identity missing"
  if [ "$profile" = portable ]; then
    version="$(awk -F'"' '/GatewayVersion[[:space:]]*=/{print $2; exit}' mcp-adapter/internal/buildinfo/buildinfo.go)"
    name="MCP-Pi-$version-linux-armv6-${sha:0:12}.tar.gz"
    regular "$dir/$name" && regular "$dir/$name.sha256" || fail "verified package missing"
    [ "$(field "$receipt" package_sha256)" = "$(digest "$dir/$name")" ] || fail "package checksum mismatch"
    [ "$(cat "$dir/$name.sha256")" = "$(digest "$dir/$name")  $name" ] || fail "release checksum file mismatch"
    echo "PACKAGE=$dir/$name"
  fi
  echo "VERIFIED_RECEIPT=$profile"
done
echo "RELEASE_EVIDENCE_VERIFIED $sha"
