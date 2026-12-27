package discovery

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Use synthetic complete lines so the existing scanner's per-line limit cannot
// masquerade as a cap on aggregate output.
func TestKeyscanAggregateOutputLimits(t *testing.T) {
	key, _, fp := generateTestHostKey(t)
	line := "fixture.test ssh-ed25519 " + key + "\n"
	const stdoutLimit = 64 * 1024
	const stderrLimit = 16 * 1024
	for _, tc := range []struct {
		name           string
		stdout, stderr int
		exit           int
		wantLimit      bool
	}{
		{"stdout-exact", stdoutLimit, 0, 0, false},
		{"stdout-over", stdoutLimit + 1, 0, 0, true},
		{"stdout-large", 1024 * 1024, 0, 0, true},
		{"stderr-exact", len(line), stderrLimit, 0, false},
		{"stderr-over", len(line), stderrLimit + 1, 0, true},
		{"stderr-over-no-keys", 0, stderrLimit + 1, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			padded := func(n int, prefix string) string {
				s := prefix
				for n-len(s) >= 2 {
					k := min(n-len(s), 64)
					s += "#" + strings.Repeat("x", k-2) + "\n"
				}
				if n-len(s) == 1 {
					s += "\n"
				}
				return s
			}
			// Keep test generation cheap: build with a repeated fixed line.
			exact := func(n int, prefix string) string {
				rem := n - len(prefix)
				if rem < 0 {
					t.Fatal("bad fixture")
				}
				return prefix + strings.Repeat("#"+strings.Repeat("x", 62)+"\n", rem/64) + padded(rem%64, "")
			}
			content := ""
			if tc.stdout > 0 {
				content = exact(tc.stdout, line)
			}
			if err := os.WriteFile(filepath.Join(dir, "out"), []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "err"), []byte(exact(tc.stderr, "")), 0600); err != nil {
				t.Fatal(err)
			}
			shim := fmt.Sprintf("#!/bin/sh\n/bin/cat '%s'\n/bin/cat '%s' >&2\nexit %d\n", filepath.Join(dir, "out"), filepath.Join(dir, "err"), tc.exit)
			if err := os.WriteFile(filepath.Join(dir, "ssh-keyscan"), []byte(shim), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir)
			path := filepath.Join(dir, "known_hosts")
			original := "other ssh-ed25519 " + key + "\n"
			if err := os.WriteFile(path, []byte(original), 0600); err != nil {
				t.Fatal(err)
			}
			d := NewTargetDiscovery(path)
			target := TargetConfig{ID: "fixture", Host: "fixture.test", Port: 22}
			keys, err := d.GetRemoteHostKeys(target.Host, target.Port, time.Second)
			if tc.wantLimit {
				if len(keys) != 0 || err == nil || errors.Is(err, errNoHostKeys) || !strings.Contains(err.Error(), "output limit") {
					t.Errorf("over-limit: keys=%d err=%v", len(keys), err)
				}
				if r, e := d.InspectTargetIdentity(target); r != nil || e == nil {
					t.Errorf("inspection accepted truncated scan: %+v %v", r, e)
				}
				if r, e := trustCurrentPinForTest(d, target, fp, false); r != nil || e == nil {
					t.Errorf("trust accepted truncated scan: %+v %v", r, e)
				}
				if b, e := os.ReadFile(path); e != nil || string(b) != original {
					t.Error("pin changed")
				}
			} else if err != nil || len(keys) != 1 || keys[0].Fingerprint != fp {
				t.Fatalf("exact cap: %d %v", len(keys), err)
			}
		})
	}
}

func TestKeyscanInheritedPipesHonorParentDeadline(t *testing.T) {
	key, _, _ := generateTestHostKey(t)
	for _, stream := range []string{"stdout", "stderr"} {
		t.Run(stream, func(t *testing.T) {
			dir := t.TempDir()
			redir := "2>/dev/null"
			if stream == "stderr" {
				redir = ">/dev/null"
			}
			shim := "#!/bin/sh\nprintf '%s\\n' 'fixture.test ssh-ed25519 " + key + "'\n/bin/sleep 2 " + redir + " &\nexit 0\n"
			if err := os.WriteFile(filepath.Join(dir, "ssh-keyscan"), []byte(shim), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir)
			ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
			defer cancel()
			started := time.Now()
			d := NewTargetDiscovery(filepath.Join(dir, "known_hosts"))
			keys, err := d.getRemoteHostKeys(ctx, "fixture.test", 22, time.Second)
			if len(keys) != 0 || !errors.Is(err, context.DeadlineExceeded) || time.Since(started) > time.Second {
				t.Fatalf("inherited %s: %d keys, err=%v, elapsed=%v", stream, len(keys), err, time.Since(started))
			}
		})
	}
}

func TestKeyscanAbortsFloodWithoutWaitingForDeadline(t *testing.T) {
	dir := t.TempDir()
	flood := filepath.Join(dir, "flood")
	if err := os.WriteFile(flood, []byte(strings.Repeat("# synthetic-line\n", 5000)), 0600); err != nil {
		t.Fatal(err)
	}
	shim := "#!/bin/sh\n/bin/cat '" + flood + "'\nexec /bin/sleep 3\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh-keyscan"), []byte(shim), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	d := NewTargetDiscovery(filepath.Join(dir, "known_hosts"))
	start := time.Now()
	keys, err := d.GetRemoteHostKeys("fixture.test", 22, 5*time.Second)
	if len(keys) != 0 || err == nil || !strings.Contains(err.Error(), "output limit") || time.Since(start) > time.Second {
		t.Fatalf("flood: keys=%d err=%v elapsed=%v", len(keys), err, time.Since(start))
	}
}

func TestSubnetKeyscanAggregateLimitPreservesCompleteLANCoverage(t *testing.T) {
	key, _, fp := generateTestHostKey(t)
	for _, tc := range []struct{ overStdout, overStderr bool }{{false, false}, {true, false}, {false, true}} {
		dir := t.TempDir()
		// A complete transcript above the single-endpoint cap is legitimate for
		// the internal subnet fallback. All records are synthetic.
		exact := strings.Repeat("#"+strings.Repeat("x", 62)+"\n", (maxSubnetKeyscanStdout-128)/64)
		line := "192.0.2.2 ssh-ed25519 " + key + "\n"
		out := line + exact
		out += strings.Repeat("\n", maxSubnetKeyscanStdout-len(out))
		if tc.overStdout {
			out += "\n"
		}
		path := filepath.Join(dir, "out")
		if err := os.WriteFile(path, []byte(out), 0600); err != nil {
			t.Fatal(err)
		}
		stderrPath := filepath.Join(dir, "stderr")
		stderrLen := maxSubnetKeyscanStderr
		if tc.overStderr {
			stderrLen++
		}
		if err := os.WriteFile(stderrPath, []byte(strings.Repeat("x", stderrLen)), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "ssh-keyscan"), []byte("#!/bin/sh\n/bin/cat '"+path+"'\nexec /bin/cat '"+stderrPath+"' >&2\n"), 0700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", dir)
		d := NewTargetDiscovery(filepath.Join(dir, "known_hosts"))
		target := TargetConfig{ID: "fixture", Host: "192.0.2.1", Port: 22}
		if err := d.RewriteKnownHosts(target.ID, "", target.ID+" ssh-ed25519 "+key); err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		scan := func(subnet string, port int, timeout time.Duration) ([]*HostKeyEntry, error) {
			return d.scanHostKeys(ctx, subnet, port, timeout, maxSubnetKeyscanStdout, maxSubnetKeyscanStderr)
		}
		result, err := d.findMovedTargetSubnets(ctx, target, []string{"192.0.2.0/24"}, scan)
		if tc.overStdout || tc.overStderr {
			if result != nil || err == nil || !strings.Contains(err.Error(), "output limit") {
				t.Fatalf("partial subnet result %+v %v", result, err)
			}
		} else if err != nil || result == nil || result.Status != "IDENTITY_MATCH" || result.NewHost != "192.0.2.2" || result.Fingerprint != fp {
			t.Fatalf("complete subnet result %+v %v", result, err)
		}
	}
}
