package remote

import (
	"encoding/hex"
	"strconv"
	"strings"
	"unicode/utf8"
)

// A completed transport is not by itself evidence of the effective identity.
// Both the inventory and the focused privilege probe use the same frame and
// consistency checks before any secondary backend verification.
func verifiedFactsFrame(result CommandResult, windows bool) (map[string]string, bool) {
	if !result.OK() || result.StdoutTruncated {
		return nil, false
	}
	kv := make(map[string]string, 32)
	remaining := result.Stdout
	complete := false
	for remaining != "" {
		line, next, found := strings.Cut(remaining, "\n")
		if !found || complete {
			return nil, false
		}
		remaining = next
		line = strings.TrimSuffix(line, "\r")
		key, value, ok := strings.Cut(line, "=")
		if !ok || key == "" || strings.ContainsAny(key, " \t\r\x00") {
			return nil, false
		}
		if _, duplicate := kv[key]; duplicate {
			return nil, false
		}
		if strings.HasSuffix(key, "_b64") {
			decoded, err := decodeB64(value)
			if err != nil || !utf8.ValidString(decoded) || strings.ContainsRune(decoded, 0) {
				return nil, false
			}
		}
		kv[key] = value
		complete = key == "probe_complete" && value == "1"
	}
	if !complete || kv["probe_status"] != "ok" {
		return nil, false
	}
	for _, key := range []string{"boot_id_b64", "identity_user_b64", "uid", "euid", "current_level", "maximum_level", "backend", "backend_reason_b64", "independent_elevator"} {
		if _, present := kv[key]; !present {
			return nil, false
		}
	}
	for _, key := range []string{"backend_ready", "transport_already_elevated", "shell_can_elevate", "feature_sudo", "feature_termux", "feature_shizuku", "feature_magisk"} {
		if kv[key] != "0" && kv[key] != "1" {
			return nil, false
		}
	}
	if boot := factsString(kv, "boot_id_b64"); boot != "" && !validProbeBootID(boot, windows) {
		return nil, false
	}
	elevated := kv["transport_already_elevated"] == "1"
	current, maximum, backend, independent, shell, ready := "standard", "standard", "", "", "0", "0"
	if windows {
		if kv["uid"] != "" || kv["euid"] != "" || strings.TrimSpace(factsString(kv, "identity_user_b64")) == "" ||
			kv["feature_termux"] != "0" || kv["feature_shizuku"] != "0" || kv["feature_magisk"] != "0" {
			return nil, false
		}
		if elevated {
			current = "administrator"
		}
	} else {
		_, uidOK := probeUID(kv["uid"])
		euid, euidOK := probeUID(kv["euid"])
		if !uidOK || !euidOK || elevated != (euid == 0) {
			return nil, false
		}
		if elevated {
			current = "root"
		}
		if kv["feature_magisk"] == "1" && kv["feature_termux"] != "1" {
			return nil, false
		}
	}
	// Reconstruct the only valid producer combinations. In particular, a
	// reachable Magisk helper cannot be silently represented as standard.
	switch {
	case elevated:
		maximum, backend, ready = current, "direct", "1"
	case kv["feature_termux"] == "1" && kv["feature_magisk"] == "1":
		maximum, backend, independent, shell = "root", "magisk-su", "magisk-su", "1"
	case kv["feature_termux"] == "1" && kv["feature_shizuku"] == "1":
		maximum, backend, independent, shell = "elevated", "shizuku", "shizuku", "1"
	case kv["feature_sudo"] == "1":
		if windows {
			maximum, backend = "administrator", "windows-sudo"
		} else {
			maximum, backend = "root", "sudo"
			// The full inventory (not the focused probe) can observe this;
			// neither form treats arbitrary sudo as an admitted backend.
			if kv["shell_can_elevate"] == "1" {
				shell, independent = "1", "sudo-noninteractive"
			}
		}
	}
	if kv["current_level"] != current || kv["maximum_level"] != maximum || kv["backend"] != backend ||
		kv["independent_elevator"] != independent || kv["shell_can_elevate"] != shell || kv["backend_ready"] != ready {
		return nil, false
	}
	return kv, true
}

func probeUID(value string) (uint64, bool) {
	n, err := strconv.ParseUint(value, 10, 32)
	return n, err == nil && strconv.FormatUint(n, 10) == value
}

func validProbeBootID(value string, windows bool) bool {
	if windows {
		ticks, ok := strings.CutPrefix(value, "windows:")
		n, err := strconv.ParseUint(ticks, 10, 63)
		return ok && err == nil && n > 0 && strconv.FormatUint(n, 10) == ticks
	}
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	raw, err := hex.DecodeString(strings.ReplaceAll(value, "-", ""))
	return err == nil && len(raw) == 16
}
