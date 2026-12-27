package discovery

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func trustCurrentPinForTest(d *TargetDiscovery, target TargetConfig, fp string, replace bool) (*TrustPinResult, error) {
	revision := strings.Repeat("0", 64)
	if local, err := d.InspectPinnedIdentity(target); err == nil {
		revision = local.PinRevision
	}
	return d.TrustPresentedKey(context.Background(), target, fp, replace, revision, func() error { return nil })
}

func TestPinRevisionTracksOnlyRelevantRules(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "known_hosts")
	d := NewTargetDiscovery(path)
	k1, _, _ := generateTestHostKey(t)
	k2, _, _ := generateTestHostKey(t)
	target := TargetConfig{ID: "target", SSHAlias: "alias", Host: "fixture.test", Port: 22}
	initial := "target,other ssh-ed25519 " + k1 + "\n"
	if err := os.WriteFile(path, []byte(initial), 0600); err != nil {
		t.Fatal(err)
	}
	a, err := d.InspectPinnedIdentity(target)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(initial+"unrelated ssh-ed25519 "+k2+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	b, err := d.InspectPinnedIdentity(target)
	if err != nil || b.PinRevision != a.PinRevision {
		t.Fatalf("unrelated change disturbed review %+v %v", b, err)
	}
	if err := os.WriteFile(path, []byte("target,another ssh-ed25519 "+k1+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := d.InspectPinnedIdentity(target)
	if err != nil || c.PinRevision == a.PinRevision {
		t.Fatalf("relevant shared rule was not bound %+v %v", c, err)
	}
}

func TestConcurrentTrustReplacementCannotOverwriteNewPin(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "known_hosts")
	probe := filepath.Join(dir, "probes")
	d := NewTargetDiscovery(path)
	a, _, _ := generateTestHostKey(t)
	b, _, fpB := generateTestHostKey(t)
	c, _, fpC := generateTestHostKey(t)
	if err := os.WriteFile(path, []byte("target ssh-ed25519 "+a+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	shim := "#!/bin/sh\nprintf x >> '" + probe + "'\nwhile [ \"$(wc -c < '" + probe + "')\" -lt 2 ]; do sleep 0.02; done\nprintf '%s\\n' 'fixture.test ssh-ed25519 " + b + "' 'fixture.test ssh-ed25519 " + c + "'\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh-keyscan"), []byte(shim), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	target := TargetConfig{ID: "target", Host: "fixture.test", Port: 22}
	initial, err := d.InspectPinnedIdentity(target)
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for _, fp := range []string{fpB, fpC} {
		wg.Add(1)
		go func(fp string) {
			defer wg.Done()
			<-start
			_, err := d.TrustPresentedKey(context.Background(), target, fp, true, initial.PinRevision, func() error { return nil })
			results <- err
		}(fp)
	}
	close(start)
	wg.Wait()
	close(results)
	success, conflict := 0, 0
	for err := range results {
		if err == nil {
			success++
		} else if errors.Is(err, ErrPinRevisionChanged) {
			conflict++
		} else {
			t.Fatalf("unexpected confirmation result %v", err)
		}
	}
	keys, err := d.GetCanonicalKeys("target", "")
	if err != nil || len(keys) != 1 || (keys[0].Fingerprint != fpB && keys[0].Fingerprint != fpC) || success != 1 || conflict != 1 {
		t.Fatalf("pin race: success=%d conflict=%d keys=%+v err=%v", success, conflict, keys, err)
	}
}

func TestTrustTargetCheckBeforeAndAfterPublication(t *testing.T) {
	for _, when := range []int{3, 4} {
		t.Run(map[int]string{3: "before rename", 4: "after rename"}[when], func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "known_hosts")
			d := NewTargetDiscovery(path)
			key, _, fp := generateTestHostKey(t)
			old, _, _ := generateTestHostKey(t)
			original := "target ssh-ed25519 " + old + "\n"
			if err := os.WriteFile(path, []byte(original), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "ssh-keyscan"), []byte("#!/bin/sh\nprintf '%s\\n' 'fixture.test ssh-ed25519 "+key+"'\n"), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir)
			target := TargetConfig{ID: "target", Host: "fixture.test", Port: 22}
			initial, err := d.InspectPinnedIdentity(target)
			if err != nil {
				t.Fatal(err)
			}
			changed := errors.New("synthetic target changed")
			calls := 0
			res, err := d.TrustPresentedKey(context.Background(), target, fp, true, initial.PinRevision, func() error {
				calls++
				if calls == when {
					return changed
				}
				return nil
			})
			got, readErr := os.ReadFile(path)
			if !errors.Is(err, changed) || readErr != nil {
				t.Fatalf("target check %d err=%v read=%v", calls, err, readErr)
			}
			if when == 3 && (res != nil || string(got) != original) {
				t.Fatal("changed Target published pin")
			}
			if when == 4 && (res == nil || !res.Written || string(got) != "target ssh-ed25519 "+key+"\n") {
				t.Fatal("publication uncertainty misrepresented")
			}
		})
	}
}

func TestSSHInspectionRejectsPinsChangedWhileScanning(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "known_hosts")
	started := filepath.Join(dir, "started")
	release := filepath.Join(dir, "release")
	d := NewTargetDiscovery(path)
	key1, _, _ := generateTestHostKey(t)
	key2, _, _ := generateTestHostKey(t)
	if err := os.WriteFile(path, []byte("target ssh-ed25519 "+key1+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	shim := "#!/bin/sh\nprintf x > '" + started + "'\nwhile [ ! -f '" + release + "' ]; do sleep 0.02; done\nprintf '%s\\n' 'fixture.test ssh-ed25519 " + key1 + "'\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh-keyscan"), []byte(shim), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	target := TargetConfig{ID: "target", Host: "fixture.test", Port: 22}
	type outcome struct {
		result *TargetIdentityResult
		err    error
	}
	done := make(chan outcome, 1)
	go func() { r, e := d.InspectTargetIdentityContext(context.Background(), target); done <- outcome{r, e} }()
	defer os.WriteFile(release, []byte("x"), 0600)
	found := false
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(started); err == nil {
			found = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !found {
		t.Fatal("scan did not start")
	}
	if err := d.RewriteKnownHosts("target", "", "target ssh-ed25519 "+key2); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(release, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-done:
		if got.result != nil || !errors.Is(got.err, ErrPinRevisionChanged) {
			t.Fatalf("stale observed identity escaped %+v %v", got.result, got.err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("scan did not finish")
	}
}

func TestValidSHA256FingerprintRequiresCanonicalEncoding(t *testing.T) {
	valid := ComputeSHA256Fingerprint([]byte("synthetic public key"))
	if !ValidSHA256Fingerprint(valid) {
		t.Fatal("canonical fingerprint rejected")
	}
	for _, bad := range []string{"SHA256:fixture", valid + "=", valid + "x", "sha256:" + strings.TrimPrefix(valid, "SHA256:"), strings.Repeat("A", 10000), strings.Replace(valid, ":", ":\n", 1)} {
		if ValidSHA256Fingerprint(bad) {
			t.Fatalf("malformed fingerprint accepted (length=%d)", len(bad))
		}
	}
}
