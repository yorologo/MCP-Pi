#!/bin/sh
# Go-only installer/updater for MCP Gateway.
set -eu

fail(){ echo "ERROR: $*" >&2; exit 1; }
warn(){ echo "WARNING: $*" >&2; }

usage() {
cat <<'USAGE'
Usage: ./install.sh [--check] [--rollback] [--no-setup]
  --check      Validate this source/release candidate without changing the system.
  --rollback   Restore previous installer-managed runtime, Registry and units.
  --no-setup   Skip interactive admin bootstrap.
USAGE
}

MODE=install
RUN_SETUP=1
while [ "$#" -gt 0 ]; do
    case "$1" in
        --check) MODE=check ;;
        --rollback) MODE=rollback ;;
        --no-setup) RUN_SETUP=0 ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; fail "unknown argument: $1" ;;
    esac
    shift
done

SOURCE_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
SERVICE_USER=mcp-gateway
SERVICE_GROUP=mcp-gateway
SERVICE_HOME=/home/mcp-gateway
INSTALL_DIR=${MCP_GATEWAY_INSTALL_DIR:-${SERVICE_HOME}/mcp-gateway}
PREVIOUS_DIR=${SERVICE_HOME}/mcp-gateway.previous-install
DATA_DIR=${SERVICE_HOME}/.local/share/mcp-gateway
CONFIG_DIR=${SERVICE_HOME}/.config/mcp-gateway
UNIT_BACKUP=${DATA_DIR}/install-unit-backup
UNIT_BACKUP_OLD=${DATA_DIR}/install-unit-backup.previous
SYSTEMD_DIR=/etc/systemd/system
POLKIT_DIR=/etc/polkit-1/rules.d
POLKIT_RULE=${POLKIT_DIR}/49-mcp-gateway-reboot.rules
BIN_DIR=/usr/local/bin
TOKEN_FILE=${CONFIG_DIR}/tunnel-mcp.token
ADMIN_ENV=${CONFIG_DIR}/admin.env
BOOTSTRAP_TOKEN=${CONFIG_DIR}/admin-bootstrap.token
TUNNEL_CHECK=${BIN_DIR}/mcp-gateway-tunnel-check
CLI_LINK=${BIN_DIR}/mcp-gateway
DB_PATH=${DATA_DIR}/gateway.db
RUNTIME_UNITS="mcp-gateway.target mcp-gateway-admin.service mcp-gateway-mcp.service mcp-gateway-gemini.service mcp-gateway-cloudflared.service mcp-gateway-tunnel.service mcp-gateway-maintenance.service mcp-gateway-maintenance.timer mcp-gateway-network-recovery.service mcp-gateway-network-recovery.timer mcp-gateway-postboot.service"
OPTIONAL_UNITS="mcp-gateway-gemini.service mcp-gateway-cloudflared.service mcp-gateway-tunnel.service"
BASE_ENABLED_UNITS="mcp-gateway.target"

required_source() {
    for path in         bin/mcp-gateway         bin/mcp-gateway-client-stdio         config/systemd/mcp-gateway.target         config/systemd/mcp-gateway-admin.service         config/systemd/mcp-gateway-mcp.service         config/systemd/mcp-gateway-gemini.service         config/systemd/mcp-gateway-cloudflared.service         config/systemd/mcp-gateway-tunnel.service         config/systemd/tunnel.env.example         config/systemd/mcp-gateway-maintenance.service         config/systemd/mcp-gateway-maintenance.timer         config/systemd/mcp-gateway-network-recovery.service         config/systemd/mcp-gateway-network-recovery.timer         config/systemd/mcp-gateway-network-recovery         config/systemd/mcp-gateway-postboot.service         config/systemd/mcp-gateway-tunnel-check         config/polkit/49-mcp-gateway-reboot.rules         compatibility.json manifest.json; do
        [ -e "${SOURCE_DIR}/${path}" ] || fail "release source is missing: ${path}"
    done
}

copy_adapter() {
    dest=$1
    adapter=""
    if [ -n "${MCP_GATEWAY_ADAPTER_BINARY:-}" ]; then
        adapter=${MCP_GATEWAY_ADAPTER_BINARY}
    elif [ -x "${SOURCE_DIR}/bin/mcp-gateway-adapter" ]; then
        adapter=${SOURCE_DIR}/bin/mcp-gateway-adapter
    else
        arch=$(uname -m)
        case "$arch" in
            armv6*) candidate=${SOURCE_DIR}/bin/mcp-gateway-adapter-linux-armv6 ;;
            armv7*) candidate=${SOURCE_DIR}/bin/mcp-gateway-adapter-linux-armv7 ;;
            aarch64|arm64) candidate=${SOURCE_DIR}/bin/mcp-gateway-adapter-linux-arm64 ;;
            x86_64|amd64) candidate=${SOURCE_DIR}/bin/mcp-gateway-adapter-linux-amd64 ;;
            *) candidate="" ;;
        esac
        [ -n "$candidate" ] && [ -x "$candidate" ] && adapter=$candidate
    fi

    if [ -n "$adapter" ]; then
        [ -r "$adapter" ] || fail "gateway binary is not readable: $adapter"
        cp "$adapter" "$dest"
        chmod 0755 "$dest"
        return
    fi

    if command -v go >/dev/null 2>&1 && [ -d "${SOURCE_DIR}/mcp-adapter" ]; then
        arch=$(uname -m)
        case "$arch" in
            armv6*) goarch=arm; goarm=6 ;;
            armv7*) goarch=arm; goarm=7 ;;
            aarch64|arm64) goarch=arm64; goarm= ;;
            x86_64|amd64) goarch=amd64; goarm= ;;
            *) fail "cannot build gateway automatically for architecture: $arch" ;;
        esac
        echo "      No matching prebuilt binary; building because Go is already installed..."
        (
            cd "${SOURCE_DIR}/mcp-adapter"
            if [ -n "$goarm" ]; then
                CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" GOARM="$goarm" go build -trimpath -ldflags='-s -w' -o "$dest" .
            else
                CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" go build -trimpath -ldflags='-s -w' -o "$dest" .
            fi
        )
        chmod 0755 "$dest"
        return
    fi
    fail "no compatible Go binary is present; use an official release bundle or build on a development host"
}

json_string_file() {
    file=$1
    key=$2
    sed -n "s/.*\"${key}\":[[:space:]]*\"\([^\"]*\)\".*/\1/p" "$file" | head -n1
}

json_number_file() {
    file=$1
    key=$2
    sed -n "s/.*\"${key}\":[[:space:]]*\([0-9][0-9]*\).*/\1/p" "$file" | head -n1
}

json_string_text() {
    text=$1
    key=$2
    printf '%s\n' "$text" | sed -n "s/.*\"${key}\":[[:space:]]*\"\([^\"]*\)\".*/\1/p" | head -n1
}

json_number_text() {
    text=$1
    key=$2
    printf '%s\n' "$text" | sed -n "s/.*\"${key}\":[[:space:]]*\([0-9][0-9]*\).*/\1/p" | head -n1
}

json_number_array_file() {
    file=$1
    key=$2
    sed -n "/\"${key}\"[[:space:]]*:/,/]/p" "$file" | grep -Eo '[0-9][0-9]*' | tr '\n' ' '
}

verify_source_integrity() {
    if [ -f "${SOURCE_DIR}/SHA256SUMS" ]; then
        command -v sha256sum >/dev/null 2>&1 || fail "sha256sum is required to verify release bundles"
        (cd "$SOURCE_DIR" && sha256sum -c SHA256SUMS) || fail "release bundle checksum verification failed"
    elif [ ! -d "${SOURCE_DIR}/mcp-adapter" ]; then
        fail "release bundle is missing SHA256SUMS"
    fi
}
validate_adapter() {
    adapter=$1
    [ -x "$adapter" ] || fail "gateway binary is not executable: $adapter"
    version_json=$("$adapter" version --json 2>/dev/null) || fail "gateway binary cannot execute on this architecture"

    bin_version=$(json_string_text "$version_json" gateway_version)
    bin_core=$(json_number_text "$version_json" core_api_version)
    bin_bridge=$(json_number_text "$version_json" bridge_api_version)
    bin_tools=$(json_number_text "$version_json" tool_catalog_version)
    bin_schema=$(json_number_text "$version_json" registry_schema_version)
    bin_protocol=$(json_string_text "$version_json" mcp_protocol)

    [ -n "$bin_version" ] && [ -n "$bin_core" ] && [ -n "$bin_bridge" ] &&
        [ -n "$bin_tools" ] && [ -n "$bin_schema" ] && [ -n "$bin_protocol" ] ||
        fail "gateway binary version contract is incomplete"

    [ "$bin_version" = "$(json_string_file "${SOURCE_DIR}/manifest.json" version)" ] ||
        fail "gateway binary version does not match manifest.json"
    [ "$bin_version" = "$(json_string_file "${SOURCE_DIR}/compatibility.json" gateway_version)" ] ||
        fail "gateway binary version does not match compatibility.json"
    [ "$bin_core" = "$(json_number_file "${SOURCE_DIR}/manifest.json" core_api)" ] ||
        fail "Core API does not match manifest.json"
    [ "$bin_core" = "$(json_number_file "${SOURCE_DIR}/compatibility.json" core_api_version)" ] ||
        fail "Core API does not match compatibility.json"
    [ "$bin_bridge" = "$(json_number_file "${SOURCE_DIR}/manifest.json" bridge_api)" ] ||
        fail "Bridge API does not match manifest.json"
    [ "$bin_bridge" = "$(json_number_file "${SOURCE_DIR}/compatibility.json" bridge_api_version)" ] ||
        fail "Bridge API does not match compatibility.json"
    [ "$bin_tools" = "$(json_number_file "${SOURCE_DIR}/manifest.json" tool_catalog)" ] ||
        fail "Tool catalog does not match manifest.json"
    [ "$bin_tools" = "$(json_number_file "${SOURCE_DIR}/compatibility.json" tool_catalog_version)" ] ||
        fail "Tool catalog does not match compatibility.json"
    [ "$bin_schema" = "$(json_number_file "${SOURCE_DIR}/manifest.json" registry_schema)" ] ||
        fail "Registry schema does not match manifest.json"
    [ "$bin_schema" = "$(json_number_file "${SOURCE_DIR}/compatibility.json" registry_schema_version)" ] ||
        fail "Registry schema does not match compatibility.json"
    [ "$bin_protocol" = "$(json_string_file "${SOURCE_DIR}/manifest.json" mcp_protocol)" ] ||
        fail "MCP protocol does not match manifest.json"
    [ "$bin_protocol" = "$(json_string_file "${SOURCE_DIR}/compatibility.json" protocol)" ] ||
        fail "MCP protocol does not match compatibility.json"
}

validate_source() {
    required_source
    for cmd in grep sed head mktemp rm cp chmod uname readlink; do command -v "$cmd" >/dev/null 2>&1 || fail "$cmd is required"; done
    verify_source_integrity
    tmp=$(mktemp -d "${TMPDIR:-/tmp}/mcp-install-check.XXXXXX")
    trap 'rm -rf "$tmp"' 0 HUP INT TERM
    copy_adapter "$tmp/mcp-gateway-adapter"
    validate_adapter "$tmp/mcp-gateway-adapter"
    rm -rf "$tmp"
    trap - 0 HUP INT TERM
}
host_preflight() {
    state=$(systemctl is-system-running 2>/dev/null || true)
    case "$state" in
        running) ;;
        degraded) warn "systemd manager is degraded; installation preconditions remain available" ;;
        *) fail "systemd manager is not ready for installation (state=${state:-unknown})" ;;
    esac
}

as_service() {
    if command -v runuser >/dev/null 2>&1; then
        runuser -u "$SERVICE_USER" -- "$@"
    elif command -v sudo >/dev/null 2>&1; then
        sudo -u "$SERVICE_USER" "$@"
    else
        fail "runuser or sudo is required"
    fi
}

wait_url() {
    url=$1
    tries=$2
    i=1
    while [ "$i" -le "$tries" ]; do
        curl -fsS --max-time 2 "$url" >/dev/null 2>&1 && return 0
        i=$((i+1))
        sleep 1
    done
    return 1
}

generate_secret() {
    [ -r /dev/urandom ] || fail "/dev/urandom is required"
    od -An -N48 -tx1 /dev/urandom | tr -d '[:space:]'
    printf '
'
}

save_system_files() {
    destination=$1
    rm -rf "$destination"
    mkdir -p "$destination"
    chmod 0700 "$destination"
    for unit in $RUNTIME_UNITS; do
        if [ -f "${SYSTEMD_DIR}/${unit}" ]; then
            cp "${SYSTEMD_DIR}/$unit" "$destination/$unit"
        else
            touch "$destination/$unit.absent"
        fi
        if systemctl is-enabled --quiet "$unit" 2>/dev/null; then
            touch "$destination/$unit.enabled"
        fi
    done
    if [ -f "$POLKIT_RULE" ]; then
        cp "$POLKIT_RULE" "$destination/49-mcp-gateway-reboot.rules"
    else
        touch "$destination/49-mcp-gateway-reboot.rules.absent"
    fi
    if [ -e "$TUNNEL_CHECK" ] || [ -L "$TUNNEL_CHECK" ]; then
        cp -a "$TUNNEL_CHECK" "$destination/mcp-gateway-tunnel-check"
    else
        touch "$destination/mcp-gateway-tunnel-check.absent"
    fi
    if [ -e "$CLI_LINK" ] || [ -L "$CLI_LINK" ]; then
        cp -a "$CLI_LINK" "$destination/mcp-gateway-cli"
    else
        touch "$destination/mcp-gateway-cli.absent"
    fi
}
restore_system_files() {
    [ -d "$UNIT_BACKUP" ] || return 0
    for unit in $RUNTIME_UNITS; do
        if [ -f "$UNIT_BACKUP/$unit" ]; then
            install -m 0644 "$UNIT_BACKUP/$unit" "${SYSTEMD_DIR}/${unit}"
        elif [ -f "$UNIT_BACKUP/$unit.absent" ]; then
            rm -f "${SYSTEMD_DIR}/${unit}"
        fi
    done
    if [ -d "$POLKIT_DIR" ]; then
        if [ -f "$UNIT_BACKUP/49-mcp-gateway-reboot.rules" ]; then
            install -o root -g root -m 0644 "$UNIT_BACKUP/49-mcp-gateway-reboot.rules" "$POLKIT_RULE"
        elif [ -f "$UNIT_BACKUP/49-mcp-gateway-reboot.rules.absent" ]; then
            rm -f "$POLKIT_RULE"
        fi
    fi
    if [ -f "$UNIT_BACKUP/mcp-gateway-tunnel-check" ]; then
        install -m 0755 "$UNIT_BACKUP/mcp-gateway-tunnel-check" "$TUNNEL_CHECK"
    elif [ -f "$UNIT_BACKUP/mcp-gateway-tunnel-check.absent" ]; then
        rm -f "$TUNNEL_CHECK"
    fi
    if [ -e "$UNIT_BACKUP/mcp-gateway-cli" ] || [ -L "$UNIT_BACKUP/mcp-gateway-cli" ]; then
        rm -f "$CLI_LINK"
        cp -a "$UNIT_BACKUP/mcp-gateway-cli" "$CLI_LINK"
    elif [ -f "$UNIT_BACKUP/mcp-gateway-cli.absent" ]; then
        rm -f "$CLI_LINK"
    fi
    systemctl daemon-reload
    for unit in $RUNTIME_UNITS; do
        systemctl disable "$unit" >/dev/null 2>&1 || true
        if [ -f "$UNIT_BACKUP/$unit.enabled" ] && [ -f "${SYSTEMD_DIR}/${unit}" ]; then
            systemctl enable "$unit" >/dev/null
        fi
    done
}
recover_interrupted_rollback_set() {
    if [ ! -d "$UNIT_BACKUP" ] && [ -d "$UNIT_BACKUP_OLD" ]; then
        warn "recovering rollback metadata from an interrupted promotion"
        mv "$UNIT_BACKUP_OLD" "$UNIT_BACKUP"
    elif [ -d "$UNIT_BACKUP" ] && [ -d "$UNIT_BACKUP_OLD" ]; then
        rm -rf "$UNIT_BACKUP_OLD"
    fi
}

# The service's backup rotation needs only the Registry rollback pointer
# (or the verified-absent marker), not write access to the rollback set.
publish_rollback_registry_metadata() {
    state=$1
    metadata=$2
    chown "root:$SERVICE_GROUP" "$state" "$state/$metadata"
    chmod 0640 "$state/$metadata"
    chmod 0710 "$state"
}

promote_rollback_set() {
    candidate=$1
    [ -d "$candidate" ] || fail "prepared rollback set is missing: $candidate"
    rm -rf "$UNIT_BACKUP_OLD"
    if [ -d "$UNIT_BACKUP" ]; then
        mv "$UNIT_BACKUP" "$UNIT_BACKUP_OLD"
    fi
    if mv "$candidate" "$UNIT_BACKUP"; then
        ROLLBACK_SET_PROMOTED=1
        rm -rf "$UNIT_BACKUP_OLD"
        return 0
    fi
    if [ -d "$UNIT_BACKUP_OLD" ] && [ ! -e "$UNIT_BACKUP" ]; then
        mv "$UNIT_BACKUP_OLD" "$UNIT_BACKUP"
    fi
    fail "could not promote prepared rollback set"
}
detach_component_boot_links() {
    for unit in mcp-gateway-admin.service mcp-gateway-mcp.service mcp-gateway-maintenance.timer mcp-gateway-network-recovery.timer mcp-gateway-postboot.service $OPTIONAL_UNITS; do
        systemctl disable "$unit" >/dev/null 2>&1 || true
    done
}

stop_runtime() {
    # Stop is best-effort for compatibility with absent/older units; callers
    # must prove quiescence before any Registry/runtime mutation.
    if systemctl cat mcp-gateway.target >/dev/null 2>&1; then
        systemctl stop mcp-gateway.target 2>/dev/null || true
        systemctl stop mcp-gateway-maintenance.service mcp-gateway-network-recovery.timer mcp-gateway-network-recovery.service 2>/dev/null || true
    else
        systemctl stop mcp-gateway-maintenance.timer mcp-gateway-maintenance.service mcp-gateway-network-recovery.timer mcp-gateway-network-recovery.service mcp-gateway-tunnel mcp-gateway-cloudflared mcp-gateway-gemini mcp-gateway-postboot mcp-gateway-mcp mcp-gateway-admin 2>/dev/null || true
    fi
}

require_runtime_quiescent() {
    attempts=0
    while [ "$attempts" -lt 30 ]; do
        active=""
        for unit in $RUNTIME_UNITS; do
            load_state=$(systemctl show "$unit" -p LoadState --value 2>/dev/null) || {
                echo "Could not query systemd load state for $unit" >&2
                return 1
            }
            case "$load_state" in
                loaded|masked|not-found) ;;
                *) echo "Could not determine runtime unit state for $unit: load=${load_state:-empty}" >&2; return 1 ;;
            esac

            state=$(systemctl show "$unit" -p ActiveState --value 2>/dev/null) || {
                echo "Could not query systemd active state for $unit" >&2
                return 1
            }
            # A missing unit file does not prove an already loaded process stopped.
            if [ "$load_state" = not-found ] && [ "$state" != inactive ]; then
                echo "Could not determine runtime unit state for $unit: load=$load_state active=${state:-empty}" >&2
                return 1
            fi
            case "$state" in
                inactive|failed) ;;
                active|activating|deactivating|reloading|maintenance|refreshing)
                    active="${active}${active:+ }${unit}=${state}"
                    ;;
                *)
                    echo "Could not determine runtime unit state for $unit: load=$load_state active=${state:-empty}" >&2
                    return 1
                    ;;
            esac
        done

        [ -z "$active" ] && return 0
        attempts=$((attempts + 1))
        [ "$attempts" -lt 30 ] && sleep 1
    done

    echo "Runtime did not quiesce within 30s: $active" >&2
    return 1
}

restart_runtime() {
    systemctl reset-failed mcp-gateway-admin mcp-gateway-mcp mcp-gateway-gemini mcp-gateway-cloudflared mcp-gateway-tunnel mcp-gateway-network-recovery mcp-gateway-postboot 2>/dev/null || true
    if systemctl cat mcp-gateway.target >/dev/null 2>&1; then
        systemctl restart mcp-gateway.target
    else
        # Compatibility for rollback to the immediately previous release, which predates mcp-gateway.target.
        systemctl restart mcp-gateway-admin
        wait_url http://127.0.0.1/login 45 || fail "mcp-gateway-admin did not become ready"
        systemctl restart mcp-gateway-mcp
        wait_url http://127.0.0.1:8090/ready 60 || fail "mcp-gateway-mcp did not become ready"
        if systemctl is-enabled --quiet mcp-gateway-gemini 2>/dev/null; then
            systemctl restart mcp-gateway-gemini
        fi
        if systemctl is-enabled --quiet mcp-gateway-cloudflared 2>/dev/null; then
            systemctl restart mcp-gateway-cloudflared
        fi
        if systemctl is-enabled --quiet mcp-gateway-tunnel 2>/dev/null; then
            systemctl restart mcp-gateway-tunnel
        fi
        systemctl restart mcp-gateway-postboot.service
        systemctl start mcp-gateway-maintenance.timer
    fi
    if systemctl is-enabled --quiet mcp-gateway-network-recovery.timer 2>/dev/null; then
        systemctl start mcp-gateway-network-recovery.timer
    fi
    wait_url http://127.0.0.1/login 45 || fail "mcp-gateway-admin did not become ready"
    wait_url http://127.0.0.1:8090/ready 60 || fail "mcp-gateway-mcp did not become ready"
    if systemctl is-enabled --quiet mcp-gateway-gemini 2>/dev/null; then
        [ -s "${CONFIG_DIR}/gemini-mcp.token" ] || fail "Gemini MCP service is enabled but gemini-mcp.token is missing"
        wait_url http://127.0.0.1:8092/ready 60 || fail "mcp-gateway-gemini did not become ready"
    fi
    if systemctl is-enabled --quiet mcp-gateway-cloudflared 2>/dev/null; then
        [ -s "${CONFIG_DIR}/cloudflared.token" ] && [ -x /usr/local/bin/cloudflared ] || fail "Cloudflare connector is enabled but cloudflared/token is incomplete"
        systemctl is-active --quiet mcp-gateway-cloudflared || fail "mcp-gateway-cloudflared is enabled but not active"
    fi
    if systemctl is-enabled --quiet mcp-gateway-tunnel 2>/dev/null; then
        [ -s "${CONFIG_DIR}/tunnel.env" ] && [ -x /usr/local/bin/openai-tunnel-client ] || fail "OpenAI tunnel is enabled but credentials/client are incomplete"
        systemctl is-active --quiet mcp-gateway-tunnel || fail "mcp-gateway-tunnel is enabled but not active"
    fi
    systemctl is-active --quiet mcp-gateway-maintenance.timer || fail "maintenance timer is not active"
    if systemctl is-enabled --quiet mcp-gateway-network-recovery.timer 2>/dev/null; then
        systemctl is-active --quiet mcp-gateway-network-recovery.timer || fail "network recovery timer is enabled but not active"
    fi
    systemctl is-active --quiet mcp-gateway-postboot.service || fail "postboot verification is not active"
}

# The previous runtime may predate standalone-backup verification. Check
# this inexpensive path boundary before asking that runtime about its schema.
standalone_rollback_snapshot() (
    snapshot=$1
    [ -f "$snapshot" ] && [ ! -L "$snapshot" ] || return 1
    resolved_snapshot=$(readlink -e -- "$snapshot") || return 1
    links=$(stat -c '%h' -- "$resolved_snapshot") || return 1
    [ "$links" = 1 ] || return 1
    for suffix in -wal -shm -journal; do
        [ ! -e "$resolved_snapshot$suffix" ] && [ ! -L "$resolved_snapshot$suffix" ] || return 1
    done
)

validate_rollback_preconditions() {
    registry_backup=""
    [ -d "$PREVIOUS_DIR" ] || fail "previous installer-managed runtime is missing: $PREVIOUS_DIR"
    [ -x "$PREVIOUS_DIR/bin/mcp-gateway" ] || fail "previous runtime CLI is missing or not executable: $PREVIOUS_DIR/bin/mcp-gateway"
    [ -x "$PREVIOUS_DIR/bin/mcp-gateway-adapter" ] || fail "previous runtime adapter is missing or not executable: $PREVIOUS_DIR/bin/mcp-gateway-adapter"
    [ -d "$UNIT_BACKUP" ] || fail "installer rollback metadata is missing: $UNIT_BACKUP"

    if [ -f "$UNIT_BACKUP/registry.absent" ]; then
        [ ! -f "$UNIT_BACKUP/registry-backup.path" ] || fail "rollback metadata contains conflicting Registry state"
        return 0
    fi

    [ -f "$UNIT_BACKUP/registry-backup.path" ] || fail "rollback Registry metadata is missing"
    registry_backup=$(cat "$UNIT_BACKUP/registry-backup.path")
    [ -n "$registry_backup" ] || fail "rollback Registry backup path is empty"
    [ -s "$registry_backup" ] || fail "rollback Registry backup is missing: $registry_backup"
    [ -x "$INSTALL_DIR/bin/mcp-gateway-adapter" ] || fail "current Go binary is required to restore Registry"
    standalone_rollback_snapshot "$registry_backup" ||
        fail "rollback Registry snapshot is not a standalone regular backup; no rollback mutation performed"
    # The snapshot must be readable by the runtime that will actually consume
    # it. A nonempty file (or a schema supported by the current restore command)
    # does not establish integrity or compatibility with the previous runtime.
    as_service "$PREVIOUS_DIR/bin/mcp-gateway-adapter" status -db "$registry_backup" >/dev/null ||
        fail "rollback Registry snapshot failed previous runtime validation; no rollback mutation performed"
    standalone_rollback_snapshot "$registry_backup" ||
        fail "rollback Registry snapshot changed during previous runtime validation; no rollback mutation performed"
}

rollback_snapshot_still_available() {
    if [ -z "$registry_backup" ]; then
        [ -f "$UNIT_BACKUP/registry.absent" ] && [ ! -f "$UNIT_BACKUP/registry-backup.path" ]
        return
    fi
    [ ! -f "$UNIT_BACKUP/registry.absent" ] &&
        [ "$(cat "$UNIT_BACKUP/registry-backup.path")" = "$registry_backup" ] &&
        standalone_rollback_snapshot "$registry_backup"
}

restore_registry_for_rollback() {
    [ -d "$UNIT_BACKUP" ] || return 0
    if [ -f "$UNIT_BACKUP/registry.absent" ]; then
        rm -f "$DB_PATH" "$DB_PATH-shm" "$DB_PATH-wal"
        return
    fi
    [ -f "$UNIT_BACKUP/registry-backup.path" ] || return 0
    registry_backup=$(cat "$UNIT_BACKUP/registry-backup.path")
    [ -s "$registry_backup" ] || fail "rollback Registry backup is missing: $registry_backup"
    [ -x "$INSTALL_DIR/bin/mcp-gateway-adapter" ] || fail "current Go binary is required to restore Registry"
    as_service "$INSTALL_DIR/bin/mcp-gateway-adapter" restore -db "$DB_PATH" "$registry_backup" >/dev/null
}

rollback_runtime() {
    echo "ROLLBACK: restoring previous installer-managed runtime..." >&2
    validate_rollback_preconditions
    stop_runtime
    if ! require_runtime_quiescent; then
        warn "rollback aborted before mutation because runtime services did not stop cleanly; restoring current lifecycle"
        restart_runtime
        fail "rollback aborted because runtime services did not stop cleanly"
    fi
    if ! rollback_snapshot_still_available; then
        warn "rollback aborted before mutation because the standalone snapshot is no longer available; restoring current lifecycle"
        restart_runtime
        fail "rollback Registry snapshot changed after stopping services"
    fi
    restore_registry_for_rollback
    failed="${SERVICE_HOME}/mcp-gateway.failed-install.$(date -u +%Y%m%dT%H%M%SZ)"
    [ ! -d "$INSTALL_DIR" ] || mv "$INSTALL_DIR" "$failed"
    mv "$PREVIOUS_DIR" "$INSTALL_DIR"
    restore_system_files
    restart_runtime
    as_service "$INSTALL_DIR/bin/mcp-gateway" doctor -db "$DB_PATH" >/dev/null
    rm -rf "$failed" "$UNIT_BACKUP"
    echo "ROLLBACK_VERIFIED"
}

if [ "$MODE" = check ]; then
    echo "=== MCP Gateway Go-only candidate check ==="
    validate_source
    echo "CANDIDATE_CHECK=PASS"
    exit 0
fi

[ "$(id -u)" = "0" ] || fail "install.sh must run as root"
for cmd in systemctl useradd install cp mv rm mktemp touch curl od tr grep sed head find mkdir chmod chown ln cat date uname readlink stat; do
    command -v "$cmd" >/dev/null 2>&1 || fail "$cmd is required"
done
if ! command -v runuser >/dev/null 2>&1 && ! command -v sudo >/dev/null 2>&1; then
    fail "runuser or sudo is required"
fi
recover_interrupted_rollback_set
if [ "$MODE" = rollback ]; then
    rollback_runtime
    exit 0
fi
host_preflight

required_source
verify_source_integrity
GEMINI_ENABLED=0
CLOUDFLARED_ENABLED=0
TUNNEL_ENABLED=0
NETWORK_RECOVERY_ENABLED=0
systemctl is-enabled --quiet mcp-gateway-gemini.service 2>/dev/null && GEMINI_ENABLED=1 || true
systemctl is-enabled --quiet mcp-gateway-cloudflared.service 2>/dev/null && CLOUDFLARED_ENABLED=1 || true
systemctl is-enabled --quiet mcp-gateway-tunnel.service 2>/dev/null && TUNNEL_ENABLED=1 || true
systemctl is-enabled --quiet mcp-gateway-network-recovery.timer 2>/dev/null && NETWORK_RECOVERY_ENABLED=1 || true
arch=$(uname -m)
case "$arch" in armv6*|armv7*|aarch64|arm64|x86_64|amd64) ;; *) warn "architecture $arch is not in the verified compatibility set" ;; esac

echo "=================================================="
echo "=== MCP Gateway Go-only Installer / Updater     ==="
echo "=================================================="
echo "Source: ${SOURCE_DIR}"
echo "Target: ${INSTALL_DIR}"

if id -u "$SERVICE_USER" >/dev/null 2>&1; then
    echo "[1/9] Service user exists."
else
    echo "[1/9] Creating service user ${SERVICE_USER}..."
    useradd -r -s /bin/bash -m -d "$SERVICE_HOME" "$SERVICE_USER"
fi

mkdir -p "$DATA_DIR/backups" "$CONFIG_DIR"
chmod 0700 "$DATA_DIR" "$CONFIG_DIR"
# Do not make existing installer-owned rollback metadata writable by
# the service while preparing a new candidate.
chown "$SERVICE_USER:$SERVICE_GROUP" "$DATA_DIR"
find "$DATA_DIR" -mindepth 1 \
    \( -path "$UNIT_BACKUP" -o -path "$UNIT_BACKUP_OLD" -o -path "$DATA_DIR/install-unit-backup.next.*" \) -prune \
    -o -exec chown -h "$SERVICE_USER:$SERVICE_GROUP" {} +
chown -R "$SERVICE_USER:$SERVICE_GROUP" "$CONFIG_DIR"

STAGE=$(mktemp -d "${SERVICE_HOME}/mcp-gateway.install.XXXXXX")
ROLLBACK_STAGE=$(mktemp -d "${DATA_DIR}/install-unit-backup.next.XXXXXX")
chmod 0700 "$ROLLBACK_STAGE"
ACTIVATED=0
CONTROL_PLANE_STOPPED=0
ROLLBACK_SET_PROMOTED=0
install_exit() {
    rc=$?
    trap - 0 HUP INT TERM
    if [ "$rc" -ne 0 ]; then
        if [ "$ACTIVATED" -eq 1 ] && [ -d "$PREVIOUS_DIR" ]; then
            rollback_runtime
        elif [ "$ACTIVATED" -eq 1 ]; then
            stop_runtime
            if ! require_runtime_quiescent; then
                warn "failed install cleanup aborted: runtime not proven stopped; preserving runtime, Registry and rollback metadata"
                exit "$rc"
            fi
            restore_registry_for_rollback
            rm -rf "$INSTALL_DIR"
            [ "$ROLLBACK_SET_PROMOTED" -eq 0 ] || restore_system_files
        elif [ "$CONTROL_PLANE_STOPPED" -eq 1 ] && [ -d "$PREVIOUS_DIR" ]; then
            [ -d "$INSTALL_DIR" ] || mv "$PREVIOUS_DIR" "$INSTALL_DIR"
            [ "$ROLLBACK_SET_PROMOTED" -eq 0 ] || restore_system_files || true
            restart_runtime
        elif [ "$CONTROL_PLANE_STOPPED" -eq 1 ] && [ -d "$INSTALL_DIR" ]; then
            [ "$ROLLBACK_SET_PROMOTED" -eq 0 ] || restore_system_files || true
            restart_runtime || true
        fi
    fi
    if [ "$ACTIVATED" -eq 0 ]; then
        rm -rf "$STAGE" 2>/dev/null || true
    fi
    if [ "$ROLLBACK_SET_PROMOTED" -eq 0 ]; then
        rm -rf "$ROLLBACK_STAGE" 2>/dev/null || true
    fi
    if [ -d "$UNIT_BACKUP" ]; then
        rm -rf "$UNIT_BACKUP_OLD" 2>/dev/null || true
    fi
    exit "$rc"
}

trap install_exit 0
trap 'exit 130' HUP INT TERM

echo "[2/9] Staging Go-only release tree..."
chmod 0755 "$STAGE"
# The staged adapter runs under the service identity for the preflight and
# final Registry backups, before the activated tree's permission normalization.
# Neither a restrictive nor an overly permissive caller umask may control it.
install -d -m 0755 "$STAGE/bin"
cp -a "$SOURCE_DIR/config" "$STAGE/"
cp "$SOURCE_DIR/bin/mcp-gateway" "$SOURCE_DIR/bin/mcp-gateway-client-stdio" "$STAGE/bin/"
cp "$SOURCE_DIR/compatibility.json" "$SOURCE_DIR/manifest.json" "$SOURCE_DIR/install.sh" "$STAGE/"
chmod 0755 "$STAGE/bin/mcp-gateway" "$STAGE/bin/mcp-gateway-client-stdio" "$STAGE/install.sh"
copy_adapter "$STAGE/bin/mcp-gateway-adapter"
validate_adapter "$STAGE/bin/mcp-gateway-adapter"

echo "[3/9] Preparing local secrets and safe runtime defaults..."
if [ ! -s "$TOKEN_FILE" ]; then umask 077; generate_secret > "$TOKEN_FILE"; chmod 0600 "$TOKEN_FILE"; chown "$SERVICE_USER:$SERVICE_GROUP" "$TOKEN_FILE"; fi
if [ ! -e "$ADMIN_ENV" ]; then
    host=$(hostname -s 2>/dev/null || printf 'mcp-pi')
    host_lower=$(printf '%s' "$host" | tr '[:upper:]' '[:lower:]')
    if [ "$host_lower" != "mcp-pi" ]; then
        printf 'MCP_ADMIN_ALLOWED_HOSTS=127.0.0.1,localhost,%s\n' "$host" > "$ADMIN_ENV"
        chmod 0600 "$ADMIN_ENV"
        chown "$SERVICE_USER:$SERVICE_GROUP" "$ADMIN_ENV"
    fi
fi

echo "[4/9] Preparing verified rollback set (no migration while services are active)..."
save_system_files "$ROLLBACK_STAGE"
# Reuse the same verified SQLite backup contract for both snapshots.
verified_install_registry_backup() {
    db_backup=$1
    backup_output=$(as_service "$STAGE/bin/mcp-gateway-adapter" backup -timeout 3m -db "$DB_PATH" "$db_backup") ||
        fail "Registry backup failed: $db_backup"
    printf '%s\n' "$backup_output" | grep -Fq 'SQLite integrity: ok;' || fail "Registry backup failed integrity validation"
    backup_schema=$(printf '%s\n' "$backup_output" | sed -n 's/.*schema: \([0-9][0-9]*\);.*/\1/p' | head -n1)
    [ -n "$backup_schema" ] || fail "Registry backup did not report a schema version"
    supported_backup_schemas=$(json_number_array_file "${SOURCE_DIR}/manifest.json" registry_upgrade_from)
    case " $supported_backup_schemas " in
        *" $backup_schema "*) ;;
        *) fail "Registry backup schema $backup_schema is not supported by this candidate" ;;
    esac
    echo "      Registry backup: $db_backup"
}
FRESH_REGISTRY=0
if [ -f "$DB_PATH" ]; then
    stamp=$(date -u +%Y%m%dT%H%M%SZ)
    verified_install_registry_backup "${DATA_DIR}/backups/gateway-pre-install-${stamp}-preflight.db"
    printf '%s\n' "$db_backup" > "$ROLLBACK_STAGE/registry-backup.path"
    rollback_registry_metadata=registry-backup.path
else
    [ ! -e "$DB_PATH" ] && [ ! -L "$DB_PATH" ] || fail "Registry path is not a regular database: $DB_PATH"
    FRESH_REGISTRY=1
    touch "$ROLLBACK_STAGE/registry.absent"
    rollback_registry_metadata=registry.absent
fi
publish_rollback_registry_metadata "$ROLLBACK_STAGE" "$rollback_registry_metadata"

echo "[5/9] Activating root-owned runtime and migrating Registry with services stopped..."
stop_runtime
CONTROL_PLANE_STOPPED=1
require_runtime_quiescent || fail "runtime services did not stop cleanly; refusing activation"
# The first online snapshot protects preflight, but a writer may have committed
# between its completion and stop. Only the stopped Registry is the rollback
# source for activation. Preserve the online backup even if this copy fails.
if [ "$FRESH_REGISTRY" -eq 0 ]; then
    [ -f "$DB_PATH" ] || fail "Registry disappeared before activation; refusing activation"
    verified_install_registry_backup "${DATA_DIR}/backups/gateway-pre-install-${stamp}-stopped.db"
    require_runtime_quiescent || fail "runtime restarted during final Registry backup; refusing activation"
    printf '%s\n' "$db_backup" > "$ROLLBACK_STAGE/registry-backup.path"
else
    [ ! -e "$DB_PATH" ] && [ ! -L "$DB_PATH" ] || fail "Registry appeared before activation; refusing activation"
fi
rm -rf "$PREVIOUS_DIR"
[ ! -d "$INSTALL_DIR" ] || mv "$INSTALL_DIR" "$PREVIOUS_DIR"
promote_rollback_set "$ROLLBACK_STAGE"
detach_component_boot_links
mv "$STAGE" "$INSTALL_DIR"
ACTIVATED=1
chown -R root:root "$INSTALL_DIR"
find "$INSTALL_DIR" -type d -exec chmod 0755 {} +
chmod 0755 "$INSTALL_DIR/bin/mcp-gateway" "$INSTALL_DIR/bin/mcp-gateway-client-stdio" "$INSTALL_DIR/bin/mcp-gateway-adapter" "$INSTALL_DIR/install.sh"
as_service "$INSTALL_DIR/bin/mcp-gateway-adapter" migrate -db "$DB_PATH"
as_service "$INSTALL_DIR/bin/mcp-gateway-adapter" status -db "$DB_PATH" >/dev/null
if [ "$FRESH_REGISTRY" -eq 1 ]; then
    rm -f "$BOOTSTRAP_TOKEN"
    if [ "$RUN_SETUP" -ne 1 ] || [ ! -t 0 ]; then
        umask 077
        generate_secret > "$BOOTSTRAP_TOKEN"
        chmod 0600 "$BOOTSTRAP_TOKEN"
        chown "$SERVICE_USER:$SERVICE_GROUP" "$BOOTSTRAP_TOKEN"
    fi
fi

echo "[6/9] Installing systemd and least-privilege policy assets..."
for unit in $RUNTIME_UNITS; do
    install -o root -g root -m 0644 "$INSTALL_DIR/config/systemd/$unit" "${SYSTEMD_DIR}/${unit}"
done
install -o root -g root -m 0755 "$INSTALL_DIR/config/systemd/mcp-gateway-tunnel-check" "$TUNNEL_CHECK"
if [ -d "$POLKIT_DIR" ]; then
    install -o root -g root -m 0644 "$INSTALL_DIR/config/polkit/49-mcp-gateway-reboot.rules" "$POLKIT_RULE"
else
    warn "polkit rules directory unavailable; gateway_reboot remains fail-closed"
fi
ln -sf "$INSTALL_DIR/bin/mcp-gateway" "$CLI_LINK"
systemctl daemon-reload
systemctl enable $BASE_ENABLED_UNITS >/dev/null
[ "$GEMINI_ENABLED" -eq 0 ] || systemctl enable mcp-gateway-gemini.service >/dev/null
[ "$CLOUDFLARED_ENABLED" -eq 0 ] || systemctl enable mcp-gateway-cloudflared.service >/dev/null
[ "$TUNNEL_ENABLED" -eq 0 ] || systemctl enable mcp-gateway-tunnel.service >/dev/null
[ "$NETWORK_RECOVERY_ENABLED" -eq 0 ] || systemctl enable mcp-gateway-network-recovery.timer >/dev/null

echo "[7/9] Starting and verifying Go services..."
restart_runtime

echo "[8/9] Running Doctor..."
as_service "$CLI_LINK" doctor -db "$DB_PATH"

echo "[9/9] Initial admin bootstrap..."
BOOTSTRAP_STATE=complete
bootstrap_rc=0
as_service "$INSTALL_DIR/bin/mcp-gateway" setup -check -db "$DB_PATH" >/dev/null || bootstrap_rc=$?
case "$bootstrap_rc" in
    0) echo "      Admin already configured; credentials unchanged." ;;
    3)
        BOOTSTRAP_STATE=required
        if [ "$RUN_SETUP" -eq 1 ] && [ -t 0 ]; then
            as_service "$INSTALL_DIR/bin/mcp-gateway" setup -db "$DB_PATH" || fail "initial setup did not complete"
            as_service "$INSTALL_DIR/bin/mcp-gateway" setup -check -db "$DB_PATH" >/dev/null || fail "Admin setup could not be verified"
            BOOTSTRAP_STATE=complete
        else
            if [ "$FRESH_REGISTRY" -eq 1 ] && [ -s "$BOOTSTRAP_TOKEN" ]; then
                echo "      Initial Web setup: http://127.0.0.1/setup"
                echo "      Bootstrap token: sudo cat $BOOTSTRAP_TOKEN"
                echo "      The token expires after 15 minutes and is deleted after successful setup."
            fi
            echo "      Local setup: sudo -u ${SERVICE_USER} mcp-gateway setup -db ${DB_PATH}"
        fi
        ;;
    *) fail "could not verify Admin bootstrap state" ;;
esac

trap - 0 HUP INT TERM
echo "INSTALL_VERIFIED"
echo "runtime=go-only"
echo "admin_bind_default=127.0.0.1"
echo "bootstrap=$BOOTSTRAP_STATE"
