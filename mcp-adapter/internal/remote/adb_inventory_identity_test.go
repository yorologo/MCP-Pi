package remote

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

func TestADBInventoryRejectsSharedTransportIDs(t *testing.T) {
	const serial = "adb-Fixture._adb-tls-connect._tcp"
	const row = serial + " device model:Fixture transport_id:7"
	for _, tc := range []struct{ name, other string }{
		{"another wifi", "adb-Other._adb-tls-connect._tcp device model:PrivateOther transport_id:7"},
		{"usb", "USB-FIXTURE device usb:1-2 model:PrivateOther transport_id:7"},
		{"legacy tcp", "192.0.2.10:5555 device transport_id:7"},
		{"offline", "adb-Other._adb-tls-connect._tcp offline transport_id:7"},
		{"numeric alias", "adb-Other._adb-tls-connect._tcp device transport_id:007"},
		{"ambiguous other row", "adb-Other._adb-tls-connect._tcp device transport_id:8 transport_id:7"},
	} {
		for _, reverse := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/reverse=%v", tc.name, reverse), func(t *testing.T) {
				payload := row + "\n" + tc.other + "\n"
				if reverse {
					payload = tc.other + "\n" + row + "\n"
				}
				wire := &adbWire{Reader: bytes.NewReader([]byte(fmt.Sprintf("OKAY%04x%s", len(payload), payload)))}
				result, err := adbInventory(wire, serial)
				if result != nil || ErrorCode(err) != "ADB_IDENTITY_AMBIGUOUS" || strings.Contains(fmt.Sprint(err), "PrivateOther") {
					t.Errorf("diagnostic=%v err=%v", result, err)
				}
				if wire.sent.String() != "000ehost:devices-l" {
					t.Fatalf("changed request: %q", wire.sent.String())
				}
				candidates, err := selectADBCandidates(payload)
				if candidates != nil || ErrorCode(err) != "ADB_IDENTITY_AMBIGUOUS" || strings.Contains(fmt.Sprint(err), "PrivateOther") {
					t.Errorf("candidates=%v err=%v", candidates, err)
				}
			})
		}
	}
}

func TestADBInventoryIdentityUnambiguousAndMalformedSeparateRows(t *testing.T) {
	const serial = "adb-Fixture._adb-tls-connect._tcp"
	payload := strings.Join([]string{
		serial + " device model:Fixture transport_id:7",
		"adb-Other._adb-tls-connect._tcp device model:Other transport_id:8",
		"USB-FIXTURE device usb:1-2 transport_id:9",
		"adb-Malformed._adb-tls-connect._tcp device transport_id:10 transport_id:10",
		"adb-Offline._adb-tls-connect._tcp offline transport_id:11",
		"adb-NoID._adb-tls-connect._tcp device",
	}, "\n")
	result, err := selectADBDevice(payload, serial)
	if err != nil || result["model"] != "Fixture" || result["peer_identity_verified"] != false || result["tls_verified"] != false {
		t.Fatalf("result=%v err=%v", result, err)
	}
	candidates, err := selectADBCandidates(payload)
	if err != nil || len(candidates) != 2 || candidates[0].Selector != serial || candidates[1].Model != "Other" {
		t.Fatalf("candidates=%v err=%v", candidates, err)
	}
	if result, err = selectADBDevice(payload, "adb-Malformed._adb-tls-connect._tcp"); result != nil || ErrorCode(err) != "ADB_TRANSPORT_UNVERIFIED" {
		t.Fatalf("malformed result=%v err=%v", result, err)
	}
	// A second, independently malformed row still conflicts with the usable ID.
	payload += "\nadb-Another._adb-tls-connect._tcp offline transport_id:8"
	if result, err = selectADBDevice(payload, serial); result != nil || ErrorCode(err) != "ADB_IDENTITY_AMBIGUOUS" {
		t.Errorf("globally contradictory inventory returned %v %v", result, err)
	}
}

func TestADBInventoryFrameBoundAndConflictAtEnd(t *testing.T) {
	const serial = "adb-Fixture._adb-tls-connect._tcp"
	prefix := serial + " device transport_id:7\n"
	suffix := "USB-FIXTURE offline transport_id:7\n"
	payload := prefix + strings.Repeat(" ", 65535-len(prefix)-len(suffix)) + suffix
	wire := &adbWire{Reader: bytes.NewReader([]byte(fmt.Sprintf("OKAY%04x%s", len(payload), payload)))}
	result, err := adbInventory(wire, serial)
	if result != nil || ErrorCode(err) != "ADB_IDENTITY_AMBIGUOUS" {
		t.Fatalf("max frame result=%v err=%v", result, err)
	}
	if wire.sent.String() != "000ehost:devices-l" {
		t.Fatalf("invalid request %q", wire.sent.String())
	}
}
