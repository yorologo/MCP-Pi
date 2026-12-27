package discovery

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func generateTestHostKey(t *testing.T) (string, []byte, string) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	// OpenSSH wire format for ed25519 key:
	// string "ssh-ed25519" + string key_bytes
	wireKey := append([]byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"), pub...)
	keyB64 := base64.StdEncoding.EncodeToString(wireKey)
	fp := ComputeSHA256Fingerprint(wireKey)
	return keyB64, wireKey, fp
}

func TestFingerprintAndParsing(t *testing.T) {
	keyB64, rawKey, expectedFP := generateTestHostKey(t)
	fp := ComputeSHA256Fingerprint(rawKey)
	if fp != expectedFP {
		t.Fatalf("expected fingerprint %s, got %s", expectedFP, fp)
	}

	line := "termux-main,192.168.68.84 ssh-ed25519 " + keyB64
	parsed := ParseKnownHostsLine(line)
	if parsed == nil {
		t.Fatalf("failed to parse known_hosts line")
	}

	if len(parsed.Patterns) != 2 || parsed.Patterns[0] != "termux-main" || parsed.Patterns[1] != "192.168.68.84" {
		t.Errorf("unexpected patterns: %v", parsed.Patterns)
	}
	if parsed.KeyType != "ssh-ed25519" {
		t.Errorf("unexpected key type: %s", parsed.KeyType)
	}
	if parsed.Fingerprint != expectedFP {
		t.Errorf("fingerprint mismatch: got %s, want %s", parsed.Fingerprint, expectedFP)
	}
}

func TestKnownHostsRewriteAndCanonical(t *testing.T) {
	tmpDir := t.TempDir()
	khPath := filepath.Join(tmpDir, "known_hosts")

	disc := NewTargetDiscovery(khPath)

	key1B64, _, fp1 := generateTestHostKey(t)
	key2B64, _, fp2 := generateTestHostKey(t)

	// Add key1
	line1 := "target1 ssh-ed25519 " + key1B64
	if err := disc.RewriteKnownHosts("target1", "", line1); err != nil {
		t.Fatalf("RewriteKnownHosts failed: %v", err)
	}

	// Verify target1 has key1
	keys, err := disc.GetCanonicalKeys("target1", "")
	if err != nil {
		t.Fatalf("GetCanonicalKeys failed: %v", err)
	}
	if len(keys) != 1 || keys[0].Fingerprint != fp1 {
		t.Fatalf("expected 1 key with fp %s, got %v", fp1, keys)
	}

	// Add target2
	line2 := "target2 ssh-ed25519 " + key2B64
	if err := disc.RewriteKnownHosts("target2", "", line2); err != nil {
		t.Fatalf("RewriteKnownHosts failed: %v", err)
	}

	// Verify both exist
	k1, _ := disc.GetCanonicalKeys("target1", "")
	k2, _ := disc.GetCanonicalKeys("target2", "")
	if len(k1) != 1 || k1[0].Fingerprint != fp1 {
		t.Errorf("target1 key lost after adding target2")
	}
	if len(k2) != 1 || k2[0].Fingerprint != fp2 {
		t.Errorf("target2 key not found")
	}

	// Replace target1 key
	key3B64, _, fp3 := generateTestHostKey(t)
	line3 := "target1 ssh-ed25519 " + key3B64
	if err := disc.RewriteKnownHosts("target1", "", line3); err != nil {
		t.Fatalf("failed to replace key: %v", err)
	}
	k1After, _ := disc.GetCanonicalKeys("target1", "")
	if len(k1After) != 1 || k1After[0].Fingerprint != fp3 {
		t.Errorf("expected target1 replaced with %s, got %v", fp3, k1After)
	}

	// Remove target1
	if err := disc.RewriteKnownHosts("target1", "", ""); err != nil {
		t.Fatalf("failed to remove target1: %v", err)
	}
	k1Removed, _ := disc.GetCanonicalKeys("target1", "")
	if len(k1Removed) != 0 {
		t.Errorf("expected target1 removed, found: %v", k1Removed)
	}
	// Verify target2 still untouched
	k2Untouched, _ := disc.GetCanonicalKeys("target2", "")
	if len(k2Untouched) != 1 || k2Untouched[0].Fingerprint != fp2 {
		t.Errorf("target2 was affected by target1 deletion")
	}
}

func TestFindMovedTargetUsesPinnedIdentityAndFailsClosed(t *testing.T) {
	tmpDir := t.TempDir()
	disc := NewTargetDiscovery(filepath.Join(tmpDir, "known_hosts"))
	keyB64, _, fingerprint := generateTestHostKey(t)
	if err := disc.RewriteKnownHosts("phone", "", "phone ssh-ed25519 "+keyB64); err != nil {
		t.Fatal(err)
	}

	target := TargetConfig{ID: "phone", Host: "192.168.1.10", Port: 8022}
	probe := func(string, int, time.Duration) bool { return true }
	scan := func(host string, port int, timeout time.Duration) ([]*HostKeyEntry, error) {
		if host != "192.168.1.69" {
			return nil, nil
		}
		return []*HostKeyEntry{ParseKnownHostsLine("192.168.1.69 ssh-ed25519 " + keyB64)}, nil
	}

	got, err := disc.findMovedTarget(context.Background(), target, []string{"192.168.1.10", "192.168.1.50", "192.168.1.69"}, probe, scan)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "IDENTITY_MATCH" || got.NewHost != "192.168.1.69" || got.NewPort != 8022 || got.Fingerprint != fingerprint {
		t.Fatalf("unexpected rediscovery result: %+v", got)
	}

	ambiguousScan := func(host string, port int, timeout time.Duration) ([]*HostKeyEntry, error) {
		return []*HostKeyEntry{ParseKnownHostsLine(host + " ssh-ed25519 " + keyB64)}, nil
	}
	got, err = disc.findMovedTarget(context.Background(), target, []string{"192.168.1.68", "192.168.1.69"}, probe, ambiguousScan)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "AMBIGUOUS_TARGET_IDENTITY" || got.NewHost != "" {
		t.Fatalf("ambiguous identity must not choose a host: %+v", got)
	}
}

func TestFindMovedTargetRequiresPinnedIdentity(t *testing.T) {
	disc := NewTargetDiscovery(filepath.Join(t.TempDir(), "known_hosts"))
	_, err := disc.findMovedTarget(context.Background(),
		TargetConfig{ID: "phone", Host: "192.168.1.10", Port: 8022},
		[]string{"192.168.1.69"},
		func(string, int, time.Duration) bool { return true },
		func(string, int, time.Duration) ([]*HostKeyEntry, error) { return nil, nil },
	)
	if err == nil {
		t.Fatal("rediscovery without a pinned SSH identity must fail closed")
	}
}

func TestInspectTargetIdentityOffline(t *testing.T) {
	tmpDir := t.TempDir()
	khPath := filepath.Join(tmpDir, "known_hosts")
	disc := NewTargetDiscovery(khPath)

	keyB64, _, _ := generateTestHostKey(t)
	_ = disc.RewriteKnownHosts("offline-target", "", "offline-target ssh-ed25519 "+keyB64)

	res, err := disc.InspectTargetIdentity(TargetConfig{
		ID:   "offline-target",
		Host: "127.0.0.1",
		Port: 65432, // Non-listening port
	})
	if err != nil {
		t.Fatalf("InspectTargetIdentity returned error: %v", err)
	}
	if res.Status != "UNAVAILABLE" {
		t.Errorf("expected status UNAVAILABLE for offline port, got %s", res.Status)
	}
	if len(res.TrustedKeys) != 1 {
		t.Errorf("expected 1 trusted key, got %d", len(res.TrustedKeys))
	}
}

func TestFindMovedTargetSubnetFallbackUsesPinnedIdentity(t *testing.T) {
	disc := NewTargetDiscovery(filepath.Join(t.TempDir(), "known_hosts"))
	keyB64, _, fingerprint := generateTestHostKey(t)
	if err := disc.RewriteKnownHosts("pc", "", "pc ssh-ed25519 "+keyB64); err != nil {
		t.Fatal(err)
	}
	target := TargetConfig{ID: "pc", Host: "192.168.68.85", Port: 22}
	scan := func(scope string, port int, timeout time.Duration) ([]*HostKeyEntry, error) {
		if scope != "192.168.68.0/22" {
			t.Fatalf("scope=%q want 192.168.68.0/22", scope)
		}
		return []*HostKeyEntry{
			ParseKnownHostsLine("[192.168.68.123]:22 ssh-ed25519 " + keyB64),
		}, nil
	}
	got, err := disc.findMovedTargetSubnets(context.Background(), target, []string{"192.168.68.0/22"}, scan)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "IDENTITY_MATCH" || got.NewHost != "192.168.68.123" || got.Fingerprint != fingerprint {
		t.Fatalf("unexpected subnet rediscovery result: %+v", got)
	}
	if got.Method != "local-subnet+ssh-keyscan" {
		t.Fatalf("method=%q", got.Method)
	}
}

func TestFindMovedTargetSubnetFallbackFailsClosedOnAmbiguousIdentity(t *testing.T) {
	disc := NewTargetDiscovery(filepath.Join(t.TempDir(), "known_hosts"))
	keyB64, _, _ := generateTestHostKey(t)
	if err := disc.RewriteKnownHosts("pc", "", "pc ssh-ed25519 "+keyB64); err != nil {
		t.Fatal(err)
	}
	target := TargetConfig{ID: "pc", Host: "192.168.68.85", Port: 22}
	scan := func(string, int, time.Duration) ([]*HostKeyEntry, error) {
		return []*HostKeyEntry{
			ParseKnownHostsLine("192.168.68.123 ssh-ed25519 " + keyB64),
			ParseKnownHostsLine("192.168.68.124 ssh-ed25519 " + keyB64),
		}, nil
	}
	got, err := disc.findMovedTargetSubnets(context.Background(), target, []string{"192.168.68.0/22"}, scan)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "AMBIGUOUS_TARGET_IDENTITY" || got.NewHost != "" {
		t.Fatalf("ambiguous subnet identity must not choose a host: %+v", got)
	}
}

func TestHostFromKnownHostsPatternHandlesNonDefaultPort(t *testing.T) {
	if got := hostFromKnownHostsPattern("[192.168.68.123]:8022"); got != "192.168.68.123" {
		t.Fatalf("host=%q want 192.168.68.123", got)
	}
	if got := hostFromKnownHostsPattern("192.168.68.123"); got != "192.168.68.123" {
		t.Fatalf("host=%q want unchanged address", got)
	}
}

func TestDiscoveryCacheKeyIncludesEndpoint(t *testing.T) {
	first, err := discoveryCacheKey(TargetConfig{ID: "pc", Host: "192.168.68.85", Port: 22})
	if err != nil {
		t.Fatal(err)
	}
	second, err := discoveryCacheKey(TargetConfig{ID: "pc", Host: "192.168.68.123", Port: 22})
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatalf("cache key must change with endpoint: %q", first)
	}
	defaultPort, err := discoveryCacheKey(TargetConfig{ID: "pc", Host: "192.168.68.85"})
	if err != nil {
		t.Fatal(err)
	}
	if defaultPort != first {
		t.Fatalf("default port cache key=%q want %q", defaultPort, first)
	}
}

func TestRewriteKnownHostsPreservesOtherNamesOnSharedLine(t *testing.T) {
	for _, operation := range []string{"remove", "replace"} {
		t.Run(operation, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "known_hosts")
			disc := NewTargetDiscovery(path)
			oldKey, _, oldFP := generateTestHostKey(t)
			newKey, _, newFP := generateTestHostKey(t)
			original := "# untouched comment\nother,target,alias,third ssh-ed25519 " + oldKey + " shared key comment\n"
			if err := os.WriteFile(path, []byte(original), 0600); err != nil {
				t.Fatal(err)
			}
			newLine := ""
			if operation == "replace" {
				newLine = "target ssh-ed25519 " + newKey
			}
			if err := disc.RewriteKnownHosts("target", "alias", newLine); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"other", "third"} {
				keys, err := disc.GetCanonicalKeys(name, "")
				if err != nil || len(keys) != 1 || keys[0].Fingerprint != oldFP {
					t.Fatalf("untouched %s lost its key: %v %v", name, keys, err)
				}
			}
			keys, err := disc.GetCanonicalKeys("target", "alias")
			if err != nil {
				t.Fatal(err)
			}
			if operation == "remove" && len(keys) != 0 || operation == "replace" && (len(keys) != 1 || keys[0].Fingerprint != newFP) {
				t.Fatalf("unexpected target keys %v", keys)
			}
			content, err := os.ReadFile(path)
			if err != nil || !strings.Contains(string(content), "other,third ssh-ed25519 "+oldKey+" shared key comment") || !strings.HasPrefix(string(content), "# untouched comment\n") {
				t.Fatalf("shared line or comment not preserved: %q (%v)", content, err)
			}
		})
	}
}

func TestRewriteKnownHostsReadFailureLeavesOriginalUntouched(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known_hosts")
	disc := NewTargetDiscovery(path)
	key, _, _ := generateTestHostKey(t)
	original := "# " + strings.Repeat("x", 70*1024) + "\nother ssh-ed25519 " + key + "\n"
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	if err := disc.RewriteKnownHosts("target", "", "target ssh-ed25519 "+key); err == nil {
		t.Error("rewrite accepted incomplete read")
	}
	content, err := os.ReadFile(path)
	if err != nil || string(content) != original {
		t.Fatal("rewrite changed original after read failure")
	}
}

func TestTrustPresentedKeyRejectsIncompleteCanonicalRead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "known_hosts")
	disc := NewTargetDiscovery(path)
	key, _, fp := generateTestHostKey(t)
	original := "# " + strings.Repeat("x", 70*1024) + "\nother ssh-ed25519 " + key + "\n"
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	shim := "#!/bin/sh\nprintf '%s\\n' 'example.test ssh-ed25519 " + key + "'\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh-keyscan"), []byte(shim), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	if _, err := trustCurrentPinForTest(disc, TargetConfig{ID: "target", Host: "example.test", Port: 22}, fp, false); err == nil {
		t.Error("trust proceeded despite unreadable canonical state")
	}
	content, err := os.ReadFile(path)
	if err != nil || string(content) != original {
		t.Fatal("trust changed original after incomplete read")
	}
}

func TestCanonicalIdentityRefusesMarkedEntries(t *testing.T) {
	for _, marker := range []string{"@revoked", "@cert-authority", "@unknown"} {
		t.Run(marker, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "known_hosts")
			disc := NewTargetDiscovery(path)
			key, _, fp := generateTestHostKey(t)
			// A direct pin before a conflicting marker must not hide that marker.
			original := "target ssh-ed25519 " + key + "\n" + marker + " other,alias ssh-ed25519 " + key + "\n"
			if err := os.WriteFile(path, []byte(original), 0600); err != nil {
				t.Fatal(err)
			}
			if keys, err := disc.GetCanonicalKeys("target", "alias"); err == nil || len(keys) != 0 {
				t.Errorf("special rule treated as ordinary proof: keys=%v err=%v", keys, err)
			}
			shim := "#!/bin/sh\nprintf '%s\\n' 'example.test ssh-ed25519 " + key + "'\n"
			if err := os.WriteFile(filepath.Join(dir, "ssh-keyscan"), []byte(shim), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir)
			target := TargetConfig{ID: "target", SSHAlias: "alias", Host: "example.test", Port: 22}
			if result, err := disc.InspectTargetIdentity(target); err == nil || result != nil {
				t.Errorf("identity inspection accepted special rule: %+v err=%v", result, err)
			}
			if result, err := trustCurrentPinForTest(disc, target, fp, true); err == nil || result != nil {
				t.Errorf("trust accepted special rule: %+v err=%v", result, err)
			}
			probed := false
			if result, err := disc.findMovedTarget(context.Background(), target, []string{"192.0.2.3"}, func(string, int, time.Duration) bool { probed = true; return true }, func(string, int, time.Duration) ([]*HostKeyEntry, error) {
				return []*HostKeyEntry{ParseKnownHostsLine("192.0.2.3 ssh-ed25519 " + key)}, nil
			}); err == nil || result != nil || probed {
				t.Errorf("rediscovery ignored special rule: %+v %v probed=%v", result, err, probed)
			}
			if err := disc.RewriteKnownHosts("target", "alias", ""); err == nil {
				t.Error("untrust removed special rule")
			}
			if content, err := os.ReadFile(path); err != nil || string(content) != original {
				t.Fatal("special rule or direct pin modified")
			}
		})
	}
}

func TestRewriteKnownHostsPreservesUnrelatedMarkerAndComment(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known_hosts")
	disc := NewTargetDiscovery(path)
	key, _, _ := generateTestHostKey(t)
	marked := "  @revoked\tother,third\tssh-ed25519 " + key + "  preserve  spaces\n"
	before := marked + "target ssh-ed25519 " + key + "\n"
	if err := os.WriteFile(path, []byte(before), 0600); err != nil {
		t.Fatal(err)
	}
	if keys, err := disc.GetCanonicalKeys("target", ""); err != nil || len(keys) != 1 {
		t.Fatalf("unrelated rule prevented direct pin: %v %v", keys, err)
	}
	if err := disc.RewriteKnownHosts("target", "", ""); err != nil {
		t.Fatal(err)
	}
	actual, err := os.ReadFile(path)
	if err != nil || string(actual) != marked {
		t.Fatalf("expected preserved marker and comment: %q (%v)", actual, err)
	}
}

func TestCachedDiscoveryCannotOverrideMarkedIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known_hosts")
	disc := NewTargetDiscovery(path)
	key, _, fp := generateTestHostKey(t)
	target := TargetConfig{ID: "target", Host: "192.0.2.1", Port: 22}
	cacheKey, err := discoveryCacheKey(target)
	if err != nil {
		t.Fatal(err)
	}
	disc.lastAttempt[cacheKey] = time.Now()
	disc.lastResult[cacheKey] = DiscoveryResult{Status: "IDENTITY_MATCH", NewHost: "192.0.2.2", NewPort: 22, Fingerprint: fp, Method: "fixture"}
	if err := os.WriteFile(path, []byte("target ssh-ed25519 "+key+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cached, err := disc.FindMovedTarget(context.Background(), target)
	if err != nil || cached.Status != "IDENTITY_MATCH" || cached.Method != "cached:fixture" {
		t.Fatalf("valid cached result: %+v %v", cached, err)
	}
	if err := os.WriteFile(path, []byte("@revoked target ssh-ed25519 "+key+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if cached, err := disc.FindMovedTarget(context.Background(), target); err == nil || cached != nil {
		t.Fatalf("cached success contradicted current special rule: %+v %v", cached, err)
	}
	if err := os.WriteFile(path, []byte("# pin removed\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if cached, err := disc.FindMovedTarget(context.Background(), target); err == nil || cached != nil {
		t.Fatalf("cached success after pin removal: %+v %v", cached, err)
	}
}

func TestTrustPresentedKeyRejectsInvalidEndpointBeforeProbe(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "known_hosts")
	disc := NewTargetDiscovery(path)
	key, _, fp := generateTestHostKey(t)
	original := "other ssh-ed25519 " + key + "\n"
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	probe := filepath.Join(dir, "probed")
	shim := "#!/bin/sh\n: > '" + probe + "'\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh-keyscan"), []byte(shim), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	for _, target := range []TargetConfig{
		{ID: "target", Host: " ", Port: 22},
		{ID: "target", Host: "fixture.test", Port: 65536},
		{ID: "target", Host: "fixture.test", SSHAlias: "invalid alias", Port: 22},
	} {
		if result, err := trustCurrentPinForTest(disc, target, fp, true); err == nil || result != nil {
			t.Errorf("invalid target accepted: %+v %v", result, err)
		}
	}
	if _, err := os.Stat(probe); !os.IsNotExist(err) {
		t.Fatal("invalid endpoint dispatched remote scan")
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != original {
		t.Fatal("invalid endpoint changed pins")
	}
}
