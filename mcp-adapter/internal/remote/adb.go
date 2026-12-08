package remote

import (
	"context"
	"fmt"
	"io"
	"net"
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
		return nil, NewError("ADB_INVALID_SERIAL", "Invalid configured USB serial", -1)
	}
	return androidStatusAt(ctx, adbServerAddress, serial)
}

// Testable socket boundary; production always passes the fixed loopback address.
func androidStatusAt(ctx context.Context, address, serial string) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded || !time.Now().Before(deadline) {
			return nil, NewError("ADB_TIMEOUT", "ADB inventory exceeded its deadline", -1)
		}
		if ctx.Err() != nil {
			return nil, NewError("ADB_CANCELLED", "ADB diagnostic cancelled", -1)
		}
		return nil, NewError("ADB_UNAVAILABLE", "Local ADB server unavailable; contact the appliance administrator", -1)
	}
	defer conn.Close()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	result, err := adbInventory(conn, serial)
	if ctx.Err() == context.DeadlineExceeded || !time.Now().Before(deadline) {
		return nil, NewError("ADB_TIMEOUT", "ADB inventory exceeded its deadline", -1)
	}
	if ctx.Err() != nil {
		return nil, NewError("ADB_CANCELLED", "ADB diagnostic cancelled", -1)
	}
	return result, err
}

func adbInventory(conn io.ReadWriter, serial string) (map[string]any, error) {
	const request = "host:devices-l"
	if _, err := fmt.Fprintf(conn, "%04x%s", len(request), request); err != nil {
		return nil, NewError("ADB_PROTOCOL_ERROR", "ADB inventory request failed", -1)
	}
	var header [4]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil || string(header[:]) != "OKAY" {
		return nil, NewError("ADB_PROTOCOL_ERROR", "ADB server did not acknowledge inventory", -1)
	}
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return nil, NewError("ADB_PROTOCOL_ERROR", "Missing ADB inventory length", -1)
	}
	for _, ch := range header {
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')) {
			return nil, NewError("ADB_PROTOCOL_ERROR", "Invalid ADB inventory length", -1)
		}
	}
	size, err := strconv.ParseUint(string(header[:]), 16, 16)
	if err != nil {
		return nil, NewError("ADB_PROTOCOL_ERROR", "Invalid ADB inventory length", -1)
	}
	data := make([]byte, int(size))
	if _, err := io.ReadFull(conn, data); err != nil {
		return nil, NewError("ADB_PROTOCOL_ERROR", "Incomplete ADB inventory", -1)
	}
	return selectADBDevice(string(data), serial)
}

func selectADBDevice(inventory, serial string) (map[string]any, error) {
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
	if len(selected) < 2 {
		return nil, NewError("ADB_DEVICE_NOT_FOUND", "Configured USB device is not present", -1)
	}
	if selected[1] != "device" {
		return nil, NewError("ADB_DEVICE_NOT_READY", "Configured device is not in authorized ADB device state", -1)
	}
	// The serial must correspond to an actual USB transport, not a network
	// endpoint or emulator. AOSP emits usb:<path> in long inventory on Linux.
	usb := false
	facts := map[string]any{"transport": "adb-usb", "adb_state": "device", "reachable": true, "boot_verified": false}
	for _, field := range selected[2:] {
		key, value, ok := strings.Cut(field, ":")
		if !ok || value == "" {
			continue
		}
		switch key {
		case "usb":
			usb = true
		case "model", "product", "device":
			if len(value) <= 128 && safeADBMetadata(value) {
				facts[key] = value
			}
		}
	}
	if !usb {
		return nil, NewError("ADB_TRANSPORT_UNVERIFIED", "USB transport evidence is missing", -1)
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
