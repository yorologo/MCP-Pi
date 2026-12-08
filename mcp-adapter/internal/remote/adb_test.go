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
	inventory := "SERIAL1 device usb:1-2 product:sample model:Phone device:unit transport_id:7\nOTHER device usb:2-1 model:PrivateOther\n"
	for _, tc := range []struct{ name, wire, code string }{
		{"valid", fmt.Sprintf("OKAY%04x%s", len(inventory), inventory), ""},
		{"fail", "FAIL0004oops", "ADB_PROTOCOL_ERROR"},
		{"malformed", "OKAYzzzz", "ADB_PROTOCOL_ERROR"},
		{"short", "OKAY0010x", "ADB_PROTOCOL_ERROR"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &adbWire{Reader: bytes.NewReader([]byte(tc.wire))}
			result, err := adbInventory(w, "SERIAL1")
			if ErrorCode(err) != tc.code {
				t.Fatalf("err=%v result=%v", err, result)
			}
			if w.sent.String() != "000ehost:devices-l" {
				t.Fatalf("unexpected request %q", w.sent.String())
			}
			if tc.code == "" && (err != nil || result["model"] != "Phone" || result["boot_verified"] != false || strings.Contains(fmt.Sprint(result), "PrivateOther")) {
				t.Fatalf("unexpected result %v err=%v", result, err)
			}
		})
	}
}

func TestADBInventoryRejectsWrongOrUnreadyDevice(t *testing.T) {
	for _, tc := range []struct{ inventory, code string }{
		{"OTHER device usb:1-2", "ADB_DEVICE_NOT_FOUND"},
		{"SERIAL1 unauthorized usb:1-2", "ADB_DEVICE_NOT_READY"},
		{"SERIAL1 offline usb:1-2", "ADB_DEVICE_NOT_READY"},
		{"SERIAL1 recovery usb:1-2", "ADB_DEVICE_NOT_READY"},
		{"SERIAL1 device model:Phone", "ADB_TRANSPORT_UNVERIFIED"},
		{"SERIAL1 device usb:", "ADB_TRANSPORT_UNVERIFIED"},
		{"SERIAL1 device usb:1-2\nSERIAL1 offline usb:2-2", "ADB_IDENTITY_AMBIGUOUS"},
	} {
		if result, err := selectADBDevice(tc.inventory, "SERIAL1"); result != nil || ErrorCode(err) != tc.code {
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
			payload := "SERIAL1 device usb:1-2 model:Phone\n"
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
		result, err := androidStatusAt(ctx, ln.Addr().String(), "SERIAL1")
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
	f.Add("SERIAL1 device usb:1-2 model:Phone")
	f.Add("SERIAL1 unauthorized usb:1-2")
	f.Add("SERIAL1 device model:network")
	f.Fuzz(func(t *testing.T, inventory string) {
		result, err := selectADBDevice(inventory, "SERIAL1")
		if err == nil && (result["transport"] != "adb-usb" || result["adb_state"] != "device" || result["boot_verified"] != false) {
			t.Fatalf("invalid success %v", result)
		}
		if err != nil && result != nil {
			t.Fatal("failure exposed device metadata")
		}
	})
}
