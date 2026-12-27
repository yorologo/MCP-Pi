package discovery

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestKeyscanRejectsIncompleteResults(t *testing.T) {
	key, _, fingerprint := generateTestHostKey(t)
	for _, tc := range []struct {
		name, tail string
		partial    bool
	}{
		{"successful", "exit 0\n", false},
		{"failed-after-key", "exit 2\n", true},
		{"no-result-exit-after-key", "exit 1\n", true},
		{"oversized-line", "printf '%s\\n' '" + strings.Repeat("x", 70*1024) + "'\n", true},
		{"malformed-line", "printf '%s\\n' 'invalid key data!'\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "known_hosts")
			disc := NewTargetDiscovery(path)
			target := TargetConfig{ID: "target", Host: "fixture.test", Port: 22}
			original := "other ssh-ed25519 " + key + "\n"
			if err := os.WriteFile(path, []byte(original), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "ssh-keyscan"), []byte("#!/bin/sh\nprintf '%s\\n' 'fixture.test ssh-ed25519 "+key+"'\n"+tc.tail), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir)
			keys, err := disc.GetRemoteHostKeys(target.Host, target.Port, time.Second)
			if tc.partial {
				if err == nil || len(keys) != 0 {
					t.Errorf("partial scan returned %d keys and err=%v", len(keys), err)
				}
				if result, err := disc.InspectTargetIdentity(target); err == nil || result != nil {
					t.Errorf("identity inspection accepted incomplete scan: %+v %v", result, err)
				}
				if result, err := trustCurrentPinForTest(disc, target, fingerprint, false); err == nil || result != nil {
					t.Errorf("trust accepted incomplete scan: %+v %v", result, err)
				}
				if b, err := os.ReadFile(path); err != nil || string(b) != original {
					t.Error("pin changed after incomplete scan")
				}
			} else {
				if err != nil || len(keys) != 1 || keys[0].Fingerprint != fingerprint {
					t.Fatalf("complete keyscan: %v %v", keys, err)
				}
				if result, err := trustCurrentPinForTest(disc, target, fingerprint, false); err != nil || result == nil || !result.Written {
					t.Fatalf("complete pin failed: %+v %v", result, err)
				}
			}
		})
	}
}

func TestRediscoveryRejectsPartialCandidateCoverage(t *testing.T) {
	d := NewTargetDiscovery(filepath.Join(t.TempDir(), "known_hosts"))
	key, _, _ := generateTestHostKey(t)
	if err := d.RewriteKnownHosts("target", "", "target ssh-ed25519 "+key); err != nil {
		t.Fatal(err)
	}
	target := TargetConfig{ID: "target", Host: "192.0.2.1", Port: 22}
	for _, withPartialKey := range []bool{false, true} {
		scan := func(host string, _ int, _ time.Duration) ([]*HostKeyEntry, error) {
			if host == "192.0.2.2" {
				return []*HostKeyEntry{ParseKnownHostsLine("192.0.2.2 ssh-ed25519 " + key)}, nil
			}
			if withPartialKey {
				return []*HostKeyEntry{ParseKnownHostsLine("192.0.2.3 ssh-ed25519 " + key)}, errors.New("scan incomplete")
			}
			return nil, errors.New("scan incomplete")
		}
		probe := func(string, int, time.Duration) bool { return true }
		if got, err := d.findMovedTarget(context.Background(), target, []string{"192.0.2.2", "192.0.2.3"}, probe, scan); err == nil || got != nil {
			t.Errorf("neighbor with incomplete coverage: %+v %v", got, err)
		}
		if got, err := d.findMovedTargetSubnets(context.Background(), target, []string{"192.0.2.2", "192.0.2.3"}, scan); err == nil || got != nil {
			t.Errorf("subnet with incomplete coverage: %+v %v", got, err)
		}
	}
}

func TestFailedRediscoveryDoesNotRefreshOldCache(t *testing.T) {
	d := NewTargetDiscovery(filepath.Join(t.TempDir(), "known_hosts"))
	key, _, fp := generateTestHostKey(t)
	target := TargetConfig{ID: "target", Host: "192.0.2.1", Port: 22}
	cacheKey, err := discoveryCacheKey(target)
	if err != nil {
		t.Fatal(err)
	}
	d.lastAttempt[cacheKey] = time.Now().Add(-time.Hour)
	d.lastResult[cacheKey] = DiscoveryResult{Status: "IDENTITY_MATCH", NewHost: "192.0.2.2", Fingerprint: fp}
	if err := os.WriteFile(d.KnownHostsPath, []byte("@revoked target ssh-ed25519 "+key+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := d.FindMovedTarget(context.Background(), target); err == nil || got != nil {
		t.Fatalf("marked rule: %+v %v", got, err)
	}
	if _, ok := d.lastResult[cacheKey]; ok {
		t.Error("expired successful cache remained after failed fresh scan")
	}
}

func TestKeyscanNoKeysAndOperationalFailure(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		noKeys     bool
	}{
		{"empty-success", "exit 0\n", true},
		{"empty-exit-one", "exit 1\n", true},
		{"empty-error", "exit 2\n", false},
		{"comments-only", "printf '# fixture comment\\n'\nexit 0\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "ssh-keyscan"), []byte("#!/bin/sh\n"+tc.body), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir)
			d := NewTargetDiscovery(filepath.Join(dir, "known_hosts"))
			if keys, err := d.GetRemoteHostKeys("fixture.test", 22, time.Second); len(keys) != 0 || err == nil || errors.Is(err, errNoHostKeys) != tc.noKeys {
				t.Fatalf("keys=%v err=%v", keys, err)
			}
			got, err := d.InspectTargetIdentity(TargetConfig{ID: "target", Host: "fixture.test", Port: 22})
			if tc.noKeys && (err != nil || got == nil || got.Status != "UNAVAILABLE") || !tc.noKeys && (err == nil || got != nil) {
				t.Fatalf("inspection=%+v %v", got, err)
			}
		})
	}
}

func TestKeyscanTimeoutCannotReturnPartialKey(t *testing.T) {
	dir := t.TempDir()
	key, _, _ := generateTestHostKey(t)
	if err := os.WriteFile(filepath.Join(dir, "ssh-keyscan"), []byte("#!/bin/sh\nprintf '%s\\n' 'fixture.test ssh-ed25519 "+key+"'\nexec /bin/sleep 3\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	d := NewTargetDiscovery(filepath.Join(dir, "known_hosts"))
	start := time.Now()
	keys, err := d.GetRemoteHostKeys("fixture.test", 22, 10*time.Millisecond)
	if len(keys) != 0 || err == nil || errors.Is(err, errNoHostKeys) || time.Since(start) > 2500*time.Millisecond {
		t.Fatalf("partial scan timeout: %d keys err=%v elapsed=%s", len(keys), err, time.Since(start))
	}
}

func TestRediscoverySkipsOnlyNoKeyResults(t *testing.T) {
	d := NewTargetDiscovery(filepath.Join(t.TempDir(), "known_hosts"))
	key, _, fp := generateTestHostKey(t)
	if err := d.RewriteKnownHosts("target", "", "target ssh-ed25519 "+key); err != nil {
		t.Fatal(err)
	}
	target := TargetConfig{ID: "target", Host: "192.0.2.1", Port: 22}
	scan := func(host string, _ int, _ time.Duration) ([]*HostKeyEntry, error) {
		if host == "192.0.2.2" {
			return []*HostKeyEntry{ParseKnownHostsLine("192.0.2.2 ssh-ed25519 " + key)}, nil
		}
		return nil, errNoHostKeys
	}
	probe := func(string, int, time.Duration) bool { return true }
	for _, subnet := range []bool{false, true} {
		var got *DiscoveryResult
		var err error
		if subnet {
			got, err = d.findMovedTargetSubnets(context.Background(), target, []string{"192.0.2.2", "192.0.2.3"}, scan)
		} else {
			got, err = d.findMovedTarget(context.Background(), target, []string{"192.0.2.2", "192.0.2.3"}, probe, scan)
		}
		if err != nil || got == nil || got.Status != "IDENTITY_MATCH" || got.Fingerprint != fp {
			t.Fatalf("no keys must not prevent completed match: %+v %v", got, err)
		}
	}
}

func TestRediscoveryContextRejectsPartialCoverage(t *testing.T) {
	d := NewTargetDiscovery(filepath.Join(t.TempDir(), "known_hosts"))
	key, _, _ := generateTestHostKey(t)
	if err := d.RewriteKnownHosts("target", "", "target ssh-ed25519 "+key); err != nil {
		t.Fatal(err)
	}
	target := TargetConfig{ID: "target", Host: "192.0.2.1", Port: 22}
	for _, subnet := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		calls := 0
		scan := func(host string, _ int, _ time.Duration) ([]*HostKeyEntry, error) {
			calls++
			if calls == 2 {
				cancel()
				return nil, errNoHostKeys
			}
			return []*HostKeyEntry{ParseKnownHostsLine(host + " ssh-ed25519 " + key)}, nil
		}
		var result *DiscoveryResult
		var err error
		candidates := []string{"192.0.2.2", "192.0.2.3", "192.0.2.4"}
		if subnet {
			result, err = d.findMovedTargetSubnets(ctx, target, candidates, scan)
		} else {
			result, err = d.findMovedTarget(ctx, target, candidates, func(string, int, time.Duration) bool { return true }, scan)
		}
		cancel()
		if !errors.Is(err, context.Canceled) || result != nil || calls != 2 {
			t.Fatalf("subnet=%v result=%+v err=%v calls=%d", subnet, result, err, calls)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result, err := d.findMovedTarget(ctx, target, []string{"192.0.2.2"}, func(string, int, time.Duration) bool { cancel(); return false }, func(string, int, time.Duration) ([]*HostKeyEntry, error) {
		t.Fatal("cancelled probe triggered scan")
		return nil, nil
	})
	if !errors.Is(err, context.Canceled) || result != nil {
		t.Fatalf("cancelled probe result=%+v err=%v", result, err)
	}
}

func TestRediscoveryContextBlocksCacheAndBusyScan(t *testing.T) {
	d := NewTargetDiscovery(filepath.Join(t.TempDir(), "known_hosts"))
	key, _, fp := generateTestHostKey(t)
	if err := d.RewriteKnownHosts("target", "", "target ssh-ed25519 "+key); err != nil {
		t.Fatal(err)
	}
	target := TargetConfig{ID: "target", Host: "192.0.2.1", Port: 22}
	cacheKey, err := discoveryCacheKey(target)
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Now()
	d.lastAttempt[cacheKey] = ts
	d.lastResult[cacheKey] = DiscoveryResult{Status: "IDENTITY_MATCH", NewHost: "192.0.2.2", Fingerprint: fp, Method: "fixture"}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got, err := d.FindMovedTarget(ctx, target); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled cache returned %+v %v", got, err)
	}
	d.mu.Lock()
	done := make(chan error, 1)
	go func() {
		got, err := d.FindMovedTarget(context.Background(), target)
		if got != nil || err == nil || !strings.Contains(err.Error(), "in progress") {
			done <- errors.New("busy scan returned result or wrong error")
			return
		}
		done <- nil
	}()
	select {
	case err := <-done:
		d.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(750 * time.Millisecond):
		d.mu.Unlock()
		<-done
		t.Fatal("busy scan queued")
	}
	if !d.lastAttempt[cacheKey].Equal(ts) || d.lastResult[cacheKey].Fingerprint != fp {
		t.Fatal("rejected requests changed cache")
	}
	if got, err := d.FindMovedTarget(context.Background(), target); err != nil || got == nil || got.Method != "cached:fixture" {
		t.Fatalf("valid cache after rejection: %+v %v", got, err)
	}
}

func TestKeyscanInheritsRediscoveryDeadline(t *testing.T) {
	dir := t.TempDir()
	key, _, _ := generateTestHostKey(t)
	if err := os.WriteFile(filepath.Join(dir, "ssh-keyscan"), []byte("#!/bin/sh\nprintf '%s\\n' 'fixture.test ssh-ed25519 "+key+"'\nexec /bin/sleep 2\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	d := NewTargetDiscovery(filepath.Join(dir, "known_hosts"))
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	keys, err := d.getRemoteHostKeys(ctx, "fixture.test", 22, 5*time.Second)
	if len(keys) != 0 || !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 750*time.Millisecond {
		t.Fatalf("result=%v err=%v elapsed=%s", keys, err, time.Since(start))
	}
}
