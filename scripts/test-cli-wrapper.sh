#!/bin/sh
# Exercise the installed CLI link without touching appliance paths or privileges.
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
fixture=$(mktemp -d)
trap 'rm -rf "$fixture"' EXIT
bin="$fixture/runtime with spaces/bin"
links="$fixture/usr/local/bin"
mkdir -p "$bin" "$links"
cp "$root/bin/mcp-gateway" "$bin/mcp-gateway"
cat > "$bin/mcp-gateway-adapter" <<'ADAPTER'
#!/bin/sh
printf 'adapter:%s\n' "$@"
printf 'adapter stderr\n' >&2
exit 42
ADAPTER
chmod +x "$bin/mcp-gateway-adapter"
ln -s "$bin/mcp-gateway" "$links/mcp-gateway"
ln -s ../../../'runtime with spaces/bin/mcp-gateway' "$links/relative"
ln -s relative "$links/chain"
check() {
    label=$1
    shift
    rc=0
    "$@" 'one two' '' '--json' >"$fixture/stdout" 2>"$fixture/stderr" || rc=$?
    printf 'adapter:one two\nadapter:\nadapter:--json\n' >"$fixture/expected"
    if [ "$rc" -ne 42 ] || ! cmp -s "$fixture/stdout" "$fixture/expected" ||
        [ "$(cat "$fixture/stderr")" != 'adapter stderr' ]; then
        printf 'FAIL %s (exit=%s)\n' "$label" "$rc" >&2
        return 1
    fi
    printf 'PASS %s\n' "$label"
}
failures=0
check direct "$bin/mcp-gateway" || failures=$((failures+1))
check install-link "$links/mcp-gateway" || failures=$((failures+1))
check relative-link "$links/relative" || failures=$((failures+1))
check chain "$links/chain" || failures=$((failures+1))
PATH="$links:$PATH" check PATH mcp-gateway || failures=$((failures+1))
cat > "$links/mcp-gateway-adapter" <<'DECOY'
#!/bin/sh
printf 'wrong adapter\n'
exit 0
DECOY
chmod +x "$links/mcp-gateway-adapter"
check sibling-decoy "$links/mcp-gateway" || failures=$((failures+1))
reject() {
    label=$1
    rc=0
    "$links/mcp-gateway" --json >"$fixture/stdout" 2>"$fixture/stderr" || rc=$?
    if [ "$rc" -ne 127 ] || [ -s "$fixture/stdout" ] ||
        ! grep -q 'Go binary not found or not executable' "$fixture/stderr"; then
        printf 'FAIL %s (exit=%s)\n' "$label" "$rc" >&2
        return 1
    fi
    printf 'PASS %s\n' "$label"
}
chmod -x "$bin/mcp-gateway-adapter"
reject non-executable || failures=$((failures+1))
rm "$bin/mcp-gateway-adapter"
reject missing || failures=$((failures+1))
[ "$failures" -eq 0 ] || exit 1
echo CLI_WRAPPER_PASS
