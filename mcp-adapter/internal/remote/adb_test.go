package remote

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

type adbWire struct {
	*bytes.Reader
	sent bytes.Buffer
}

func (w *adbWire) Write(p []byte) (int, error) { return w.sent.Write(p) }

func TestADBInventoryProtocol(t *testing.T) {
	inventory := "adb-SERIAL1-Abc123._adb-tls-connect._tcp device product:sample model:Phone device:unit transport_id:7\nOTHER device usb:2-1 model:PrivateOther\n"
	for _, tc := range []struct{ name, wire, code string }{
		{"valid", fmt.Sprintf("OKAY%04x%s", len(inventory), inventory), ""},
		{"fail", "FAIL0004oops", "ADB_PROTOCOL_ERROR"},
		{"malformed", "OKAYzzzz", "ADB_PROTOCOL_ERROR"},
		{"short", "OKAY0010x", "ADB_PROTOCOL_ERROR"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &adbWire{Reader: bytes.NewReader([]byte(tc.wire))}
			result, err := adbInventory(w, "adb-SERIAL1-Abc123._adb-tls-connect._tcp")
			if ErrorCode(err) != tc.code {
				t.Fatalf("err=%v result=%v", err, result)
			}
			if w.sent.String() != "000ehost:devices-l" {
				t.Fatalf("unexpected request %q", w.sent.String())
			}
			if tc.code == "" && (err != nil || result["model"] != "Phone" || result["boot_verified"] != false || result["peer_identity_verified"] != false || result["tls_verified"] != false || strings.Contains(fmt.Sprint(result), "PrivateOther")) {
				t.Fatalf("unexpected result %v err=%v", result, err)
			}
		})
	}
}

func TestADBInventoryRejectsWrongOrUnreadyDevice(t *testing.T) {
	for _, tc := range []struct{ inventory, code string }{
		{"OTHER device usb:1-2", "ADB_DEVICE_NOT_FOUND"},
		{"adb-SERIAL1-Abc123._adb-tls-connect._tcp unauthorized usb:1-2", "ADB_DEVICE_NOT_READY"},
		{"adb-SERIAL1-Abc123._adb-tls-connect._tcp offline usb:1-2", "ADB_DEVICE_NOT_READY"},
		{"adb-SERIAL1-Abc123._adb-tls-connect._tcp recovery usb:1-2", "ADB_DEVICE_NOT_READY"},
		{"adb-SERIAL1-Abc123._adb-tls-connect._tcp device model:Phone", "ADB_TRANSPORT_UNVERIFIED"},
		{"adb-SERIAL1-Abc123._adb-tls-connect._tcp device usb: transport_id:7", "ADB_TRANSPORT_UNVERIFIED"},
		{"adb-SERIAL1-Abc123._adb-tls-connect._tcp device transport_id:7 transport_id:8", "ADB_TRANSPORT_UNVERIFIED"},
		{"adb-SERIAL1-Abc123._adb-tls-connect._tcp device transport_id:0", "ADB_TRANSPORT_UNVERIFIED"},
		{"adb-SERIAL1-Abc123._adb-tls-connect._tcp device usb:1-2\nadb-SERIAL1-Abc123._adb-tls-connect._tcp offline usb:2-2", "ADB_IDENTITY_AMBIGUOUS"},
	} {
		if result, err := selectADBDevice(tc.inventory, "adb-SERIAL1-Abc123._adb-tls-connect._tcp"); result != nil || ErrorCode(err) != tc.code {
			t.Fatalf("inventory=%q result=%v err=%v", tc.inventory, result, err)
		}
	}
}

func TestADBLoopbackProtocolAndCancellation(t *testing.T) {
	for _, stall := range []bool{false, true} {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				done <- err
				return
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(2 * time.Second))
			request := make([]byte, 18)
			if _, err := io.ReadFull(conn, request); err != nil {
				done <- err
				return
			}
			if string(request) != "000ehost:devices-l" {
				done <- fmt.Errorf("unexpected request %q", request)
				return
			}
			if stall {
				_, err = conn.Read(make([]byte, 1))
				if err != io.EOF {
					done <- fmt.Errorf("expected closed connection, got %v", err)
					return
				}
				done <- nil
				return
			}
			payload := "adb-SERIAL1-Abc123._adb-tls-connect._tcp device transport_id:7 model:Phone\n"
			for _, piece := range []string{"OK", "AY", fmt.Sprintf("%04x", len(payload)), payload} {
				if _, err := io.WriteString(conn, piece); err != nil {
					done <- err
					return
				}
			}
			done <- nil
		}()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		if stall {
			cancel()
			ctx, cancel = context.WithTimeout(context.Background(), 100*time.Millisecond)
		}
		result, err := androidStatusAt(ctx, ln.Addr().String(), "adb-SERIAL1-Abc123._adb-tls-connect._tcp")
		cancel()
		ln.Close()
		if stall {
			if ErrorCode(err) != "ADB_TIMEOUT" || result != nil {
				t.Fatalf("timeout=%v result=%v", err, result)
			}
		} else if err != nil || result["model"] != "Phone" {
			t.Fatalf("result=%v err=%v", result, err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

func FuzzSelectADBDevice(f *testing.F) {
	f.Add("adb-SERIAL1-Abc123._adb-tls-connect._tcp device transport_id:7 model:Phone")
	f.Add("adb-SERIAL1-Abc123._adb-tls-connect._tcp unauthorized usb:1-2")
	f.Add("adb-SERIAL1-Abc123._adb-tls-connect._tcp device model:network")
	f.Fuzz(func(t *testing.T, inventory string) {
		result, err := selectADBDevice(inventory, "adb-SERIAL1-Abc123._adb-tls-connect._tcp")
		if err == nil && (result["transport"] != "adb-wifi" || result["adb_state"] != "device" || result["boot_verified"] != false || result["peer_identity_verified"] != false || result["tls_verified"] != false) {
			t.Fatalf("invalid success %v", result)
		}
		if err != nil && result != nil {
			t.Fatal("failure exposed device metadata")
		}
	})
}

func TestADBCandidatesExcludeAmbiguousUnreadyAndNonWiFi(t *testing.T) {
	inventory := strings.Join([]string{
		"adb-Beta._adb-tls-connect._tcp device model:Beta transport_id:12",
		"adb-Alpha._adb-tls-connect._tcp device model:Alpha transport_id:13",
		"adb-Duplicate._adb-tls-connect._tcp device model:PrivateDuplicate transport_id:14",
		"adb-Duplicate._adb-tls-connect._tcp offline transport_id:15",
		"adb-Offline._adb-tls-connect._tcp offline transport_id:16",
		"adb-Unauthorized._adb-tls-connect._tcp unauthorized transport_id:17",
		"adb-USB._adb-tls-connect._tcp device usb:1-2 transport_id:18",
		"192.0.2.5:5555 device model:PrivateLegacy transport_id:19",
		"adb-Pair._adb-tls-pairing._tcp device transport_id:20",
		"adb-NoID._adb-tls-connect._tcp device",
		"adb-InvalidID._adb-tls-connect._tcp device transport_id:0",
	}, "\n")
	got, err := selectADBCandidates(inventory)
	if err != nil || len(got) != 2 || got[0].Selector != "adb-Alpha._adb-tls-connect._tcp" || got[0].Model != "Alpha" || got[1].Model != "Beta" {
		t.Fatalf("unexpected candidates %+v err=%v", got, err)
	}
	for i := 0; i < 33; i++ {
		inventory += fmt.Sprintf("\nadb-Extra%d._adb-tls-connect._tcp device transport_id:%d", i, i+100)
	}
	if got, err = selectADBCandidates(inventory); got != nil || ErrorCode(err) != "ADB_INVENTORY_LIMIT" {
		t.Fatalf("oversized inventory accepted %+v %v", got, err)
	}
}
