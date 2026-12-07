#!/usr/bin/env bash
set -Eeuo pipefail
# Exercise the evidence verifier using an explicitly synthetic Git repository.
# The fixture is never used to certify a product release.
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
repo="$tmp/test-repository"
mkdir -p "$repo/scripts" "$repo/mcp-adapter/internal/buildinfo" "$tmp/evidence"
cp "$root/scripts/verify-release-evidence.sh" "$repo/scripts/"
printf 'package buildinfo\nconst GatewayVersion = "0.0.0-test-fixture"\n' > "$repo/mcp-adapter/internal/buildinfo/buildinfo.go"
git -C "$repo" init -q
git -C "$repo" add .
git -C "$repo" -c user.name='Synthetic test' -c user.email='fixture@example.invalid' -c commit.gpgsign=false commit -qm 'Synthetic verifier fixture, NOT release evidence'
sha="$(git -C "$repo" rev-parse HEAD)"
profiles=()
for profile in portable linux windows web-static browser; do
    dir="$tmp/evidence/$profile"
    profiles+=("$dir")
    mkdir "$dir"
    printf 'commit=%s\nprofile=%s\nsynthetic-test-only\n' "$sha" "$profile" > "$dir/checks.log"
    printf 'commit=%s\nprofile=%s\nstatus=PASS\nlog_sha256=%s\n' "$sha" "$profile" "$(sha256sum "$dir/checks.log" | awk '{print $1}')" > "$dir/result.txt"
done
portable="${profiles[0]}"
name="MCP-Pi-0.0.0-test-fixture-linux-armv6-${sha:0:12}.tar.gz"
printf 'not an appliance package: synthetic fixture only\n' > "$portable/$name"
(cd "$portable" && sha256sum "$name" > "$name.sha256")
printf 'package_sha256=%s\n' "$(sha256sum "$portable/$name" | awk '{print $1}')" >> "$portable/result.txt"
verify(){ "$repo/scripts/verify-release-evidence.sh" "$sha" "${profiles[@]}"; }
reject(){
    if verify > "$tmp/reject.log" 2>&1; then
        echo "ERROR: verifier accepted $1" >&2
        exit 1
    fi
    grep -Fq "ERROR:" "$tmp/reject.log"
    echo "REJECTED: $1"
}
verify > "$tmp/success.log"
grep -Fxq "RELEASE_EVIDENCE_VERIFIED $sha" "$tmp/success.log"
echo "Synthetic positive fixture accepted"
receipt="$tmp/evidence/linux/result.txt"
cp "$receipt" "$tmp/original"
rm "$receipt"; reject "missing receipt"; cp "$tmp/original" "$receipt"
sed 's/^status=PASS$/status=FAIL/' "$tmp/original" > "$receipt"; reject "failed result"
sed "s/^commit=.*/commit=0000000000000000000000000000000000000000/" "$tmp/original" > "$receipt"; reject "different SHA"
sed 's/^profile=linux$/profile=windows/' "$tmp/original" > "$receipt"; reject "wrong profile"
cp "$tmp/original" "$receipt"
printf '\nstatus=PASS\n' >> "$receipt"; reject "duplicate field"
cp "$tmp/original" "$receipt"
printf 'tamper\n' >> "$tmp/evidence/linux/checks.log"; reject "modified log"
sed -i '$d' "$tmp/evidence/linux/checks.log"
printf 'tamper\n' >> "$portable/$name"; reject "modified package"
sed -i '$d' "$portable/$name"
printf 'invalid checksum file\n' > "$portable/$name.sha256"; reject "modified checksum file"
(cd "$portable" && sha256sum "$name" > "$name.sha256")
verify > "$tmp/success.log"
touch "$repo/untracked"
reject "dirty worktree"
echo "RELEASE_EVIDENCE_REGRESSION_PASS"
