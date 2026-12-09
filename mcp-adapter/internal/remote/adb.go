package remote

import (
	"context"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"mcp-gateway-adapter/internal/registry"
)

const adbServerAddress = "127.0.0.1:5037"

// AndroidStatus asks only for the documented ADB host inventory. It cannot
// start a daemon, open a remote shell, pair, connect or change any device.
func AndroidStatus(ctx context.Context, serial string) (map[string]any, error) {
	if !registry.ValidADBSerial(serial) {
		return nil, NewError("ADB_INVALID_SERIAL", "Invalid configured ADB Wi-Fi selector", -1)
	}
	return androidStatusAt(ctx, adbServerAddress, serial)
}

// Testable socket boundary; production always passes the fixed loopback address.
func androidStatusAt(ctx context.Context, address, serial string) (map[string]any, error) {
	data, err := adbInventoryAt(ctx, address)
	if err != nil {
		return nil, err
	}
	return selectADBDevice(data, serial)
}

func adbInventoryAt(ctx context.Context, address string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded || !time.Now().Before(deadline) {
			return "", NewError("ADB_TIMEOUT", "ADB inventory exceeded its deadline", -1)
		}
		if ctx.Err() != nil {
			return "", NewError("ADB_CANCELLED", "ADB diagnostic cancelled", -1)
		}
		return "", NewError("ADB_UNAVAILABLE", "Local ADB server unavailable; contact the appliance administrator", -1)
	}
	defer conn.Close()
	if err := conn.SetDeadline(deadline); err != nil {
		return "", err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	result, err := readADBInventory(conn)
	if ctx.Err() == context.DeadlineExceeded || !time.Now().Before(deadline) {
		return "", NewError("ADB_TIMEOUT", "ADB inventory exceeded its deadline", -1)
	}
	if ctx.Err() != nil {
		return "", NewError("ADB_CANCELLED", "ADB diagnostic cancelled", -1)
	}
	return result, err
}

func adbInventory(conn io.ReadWriter, serial string) (map[string]any, error) {
	data, err := readADBInventory(conn)
	if err != nil {
		return nil, err
	}
	return selectADBDevice(data, serial)
}

func readADBInventory(conn io.ReadWriter) (string, error) {
	const request = "host:devices-l"
	if _, err := fmt.Fprintf(conn, "%04x%s", len(request), request); err != nil {
		return "", NewError("ADB_PROTOCOL_ERROR", "ADB inventory request failed", -1)
	}
	var header [4]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil || string(header[:]) != "OKAY" {
		return "", NewError("ADB_PROTOCOL_ERROR", "ADB server did not acknowledge inventory", -1)
	}
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return "", NewError("ADB_PROTOCOL_ERROR", "Missing ADB inventory length", -1)
	}
	for _, ch := range header {
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')) {
			return "", NewError("ADB_PROTOCOL_ERROR", "Invalid ADB inventory length", -1)
		}
	}
	size, err := strconv.ParseUint(string(header[:]), 16, 16)
	if err != nil {
		return "", NewError("ADB_PROTOCOL_ERROR", "Invalid ADB inventory length", -1)
	}
	data := make([]byte, int(size))
	if _, err := io.ReadFull(conn, data); err != nil {
		return "", NewError("ADB_PROTOCOL_ERROR", "Incomplete ADB inventory", -1)
	}
	return string(data), nil
}

func selectADBDevice(inventory, serial string) (map[string]any, error) {
	if !registry.ValidADBSerial(serial) {
		return nil, NewError("ADB_INVALID_SERIAL", "Invalid configured ADB Wi-Fi selector", -1)
	}
	var selected []string
	for _, line := range strings.Split(inventory, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != serial {
			continue
		}
		if selected != nil {
			return nil, NewError("ADB_IDENTITY_AMBIGUOUS", "Configured device serial is ambiguous", -1)
		}
		selected = fields
	}
	return parseADBDevice(selected)
}

func parseADBDevice(selected []string) (map[string]any, error) {
	if len(selected) < 2 {
		return nil, NewError("ADB_DEVICE_NOT_FOUND", "Configured Wi-Fi transport is not present", -1)
	}
	if selected[1] != "device" {
		return nil, NewError("ADB_DEVICE_NOT_READY", "Configured device is not in authorized ADB device state", -1)
	}
	// AOSP uses the full TLS mDNS service name as the transport name.
	// This is a selector, not cryptographic proof of the peer or TLS session.
	// Refuse USB-marked transports, raw endpoints, and missing transport IDs.
	facts := map[string]any{"transport": "adb-wifi", "adb_state": "device", "reachable": true, "boot_verified": false, "peer_identity_verified": false, "tls_verified": false}
	transportID := false
	for _, field := range selected[2:] {
		key, value, ok := strings.Cut(field, ":")
		if !ok {
			continue
		}
		switch key {
		case "usb":
			return nil, NewError("ADB_TRANSPORT_UNVERIFIED", "USB transport is not supported", -1)
		case "transport_id":
			id, err := strconv.ParseUint(value, 10, 64)
			if transportID || err != nil || id == 0 {
				return nil, NewError("ADB_TRANSPORT_UNVERIFIED", "Invalid or ambiguous ADB transport ID", -1)
			}
			transportID = true
		case "model", "product", "device":
			if len(value) <= 128 && safeADBMetadata(value) {
				facts[key] = value
			}
		}
	}
	if !transportID {
		return nil, NewError("ADB_TRANSPORT_UNVERIFIED", "ADB transport ID is missing", -1)
	}

	return facts, nil
}

func safeADBMetadata(value string) bool {
	for _, ch := range value {
		if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.') {
			return false
		}
	}
	return value != ""
}

// ADBCandidate is an ephemeral Admin-only inventory item, never a Grant or
// an attestation that pairing or peer identity was verified by MCP-Pi.
type ADBCandidate struct {
	Selector string
	Model    string
}

func AndroidCandidates(ctx context.Context) ([]ADBCandidate, error) {
	data, err := adbInventoryAt(ctx, adbServerAddress)
	if err != nil {
		return nil, err
	}
	return selectADBCandidates(data)
}

func selectADBCandidates(inventory string) ([]ADBCandidate, error) {
	seen := map[string]bool{}
	candidates := map[string]ADBCandidate{}
	for _, line := range strings.Split(inventory, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || !registry.ValidADBSerial(fields[0]) {
			continue
		}
		selector := fields[0]
		if seen[selector] {
			delete(candidates, selector)
			continue
		}
		seen[selector] = true
		facts, err := parseADBDevice(fields)
		if err != nil {
			continue
		}
		model, _ := facts["model"].(string)
		candidates[selector] = ADBCandidate{Selector: selector, Model: model}
	}
	// Do not silently truncate or choose an arbitrary device on overflow.
	if len(candidates) > 32 {
		return nil, NewError("ADB_INVENTORY_LIMIT", "Too many Wi-Fi inventory candidates", -1)
	}
	out := make([]ADBCandidate, 0, len(candidates))
	for _, candidate := range candidates {
		out = append(out, candidate)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Selector < out[j].Selector })
	return out, nil
}
