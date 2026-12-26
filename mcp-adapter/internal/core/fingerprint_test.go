package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestCloudflaredFingerprintRejectsUnusableEvidence(t *testing.T) {
	for _, name := range []string{"cancelled", "missing token", "broad token", "empty executable"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			binary, token := filepath.Join(dir, "fixture-binary"), filepath.Join(dir, "fixture-token")
			payload := []byte("synthetic executable")
			if name == "empty executable" {
				payload = nil
			}
			if err := os.WriteFile(binary, payload, 0700); err != nil {
				t.Fatal(err)
			}
			if name != "missing token" {
				if err := os.WriteFile(token, []byte("synthetic private token"), 0600); err != nil {
					t.Fatal(err)
				}
				if name == "broad token" {
					if err := os.Chmod(token, 0644); err != nil {
						t.Fatal(err)
					}
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if name == "cancelled" {
				cancel()
			}
			got := inspectCloudflaredDependency(ctx, binary, token)
			if got.Passed || got.SHA256 != "" || strings.Contains(got.Message, "synthetic private token") {
				t.Errorf("unusable evidence accepted or fingerprint published: %+v", got)
			}
		})
	}
}

func deploymentFingerprintFixture(t *testing.T, payload []byte) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("MCP_GATEWAY_HOME", home)
	dir := filepath.Join(home, "mcp-gateway")
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0700); err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(payload)
	record := fmt.Sprintf(`{"commit":"0123456789abcdef0123456789abcdef01234567","adapter_sha256":%q,"runtime":"go-only","verified":true}`, hex.EncodeToString(hash[:]))
	for name, contents := range map[string][]byte{".deployment.json": []byte(record), ".deployed-git-sha": []byte("0123456789abcdef0123456789abcdef01234567\n")} {
		if err := os.WriteFile(filepath.Join(dir, name), contents, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, "bin", "mcp-gateway-adapter")
}

func TestDeploymentFingerprintRejectsEmptyAndFIFO(t *testing.T) {
	t.Run("empty", func(t *testing.T) {
		path := deploymentFingerprintFixture(t, nil)
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
		got := loadDeploymentProvenance(context.Background())
		if got["verified"] != false || got["live_adapter_sha256"] != nil {
			t.Errorf("empty adapter accepted: %#v", got)
		}
	})
	t.Run("fifo", func(t *testing.T) {
		path := deploymentFingerprintFixture(t, []byte("fixture"))
		if err := syscall.Mkfifo(path, 0600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		done := make(chan map[string]any, 1)
		go func() { done <- loadDeploymentProvenance(ctx) }()
		select {
		case got := <-done:
			if got["verified"] != false || got["live_adapter_sha256"] != nil {
				t.Errorf("FIFO accepted: %#v", got)
			}
		case <-time.After(500 * time.Millisecond):
			// Release the vulnerable baseline's blocked open without leaving a goroutine.
			fd, err := syscall.Open(path, syscall.O_WRONLY|syscall.O_NONBLOCK, 0)
			if err == nil {
				_ = syscall.Close(fd)
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("could not release blocked fixture")
			}
			t.Error("deployment fingerprint blocked on FIFO past its deadline")
		}
	})
}

func BenchmarkCloudflaredInvalidToken(b *testing.B) {
	dir := b.TempDir()
	path := filepath.Join(dir, "fixture-binary")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0700)
	if err != nil {
		b.Fatal(err)
	}
	if err := f.Truncate(16 * 1024 * 1024); err != nil {
		b.Fatal(err)
	}
	if err := f.Close(); err != nil {
		b.Fatal(err)
	}
	token := filepath.Join(dir, "absent-token")
	b.ReportAllocs()
	for b.Loop() {
		if got := inspectCloudflaredDependency(context.Background(), path, token); got.Passed {
			b.Fatal("unexpected PASS")
		}
	}
}

func TestFingerprintObservedRegularFileIdentity(t *testing.T) {
	for _, tc := range []string{"normal", "regular symlink", "replaced before open", "fifo before open", "directory before open", "truncated before open", "changed after open", "path replaced after open", "mode changed after open", "cancelled"} {
		t.Run(tc, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "binary")
			payload := []byte("synthetic hash fixture")
			if err := os.WriteFile(path, payload, 0600); err != nil {
				t.Fatal(err)
			}
			if tc == "regular symlink" {
				link := filepath.Join(dir, "link")
				if err := os.Symlink(path, link); err != nil {
					t.Fatal(err)
				}
				path = link
			}
			before, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch tc {
			case "normal", "regular symlink":
				got, err := fingerprintObservedFile(ctx, path, before)
				want := sha256.Sum256(payload)
				if err != nil || got != hex.EncodeToString(want[:]) {
					t.Fatalf("fingerprint %q %v", got, err)
				}
				return
			case "replaced before open", "fifo before open", "directory before open":
				if err := os.Rename(path, path+".old"); err != nil {
					t.Fatal(err)
				}
				switch tc {
				case "replaced before open":
					if err := os.WriteFile(path, payload, 0600); err != nil {
						t.Fatal(err)
					}
					if err := os.Chtimes(path, before.ModTime(), before.ModTime()); err != nil {
						t.Fatal(err)
					}
				case "fifo before open":
					if err := syscall.Mkfifo(path, 0600); err != nil {
						t.Fatal(err)
					}
				case "directory before open":
					if err := os.Mkdir(path, 0700); err != nil {
						t.Fatal(err)
					}
				}
			case "truncated before open":
				if err := os.Truncate(path, 1); err != nil {
					t.Fatal(err)
				}
			case "cancelled":
				cancel()
			case "changed after open", "path replaced after open", "mode changed after open":
				f, err := openObservedRegularFile(path, before)
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				switch tc {
				case "changed after open":
					if err := os.Truncate(path, before.Size()+1); err != nil {
						t.Fatal(err)
					}
				case "path replaced after open":
					if err := os.Rename(path, path+".old"); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, payload, 0600); err != nil {
						t.Fatal(err)
					}
				case "mode changed after open":
					if err := os.Chmod(path, 0644); err != nil {
						t.Fatal(err)
					}
				}
				if err := verifyObservedRegularFile(path, f, before); err == nil {
					t.Fatal("changed file accepted")
				}
				return
			}
			start := time.Now()
			digest, err := fingerprintObservedFile(ctx, path, before)
			if err == nil || digest != "" || time.Since(start) > time.Second {
				t.Fatalf("bad snapshot: digest=%q err=%v duration=%v", digest, err, time.Since(start))
			}
		})
	}
}

func TestCloudflaredFingerprintTokenAndSymlinkBoundaries(t *testing.T) {
	for _, tc := range []string{"valid binary symlink", "symlink token", "FIFO token", "empty token", "non-executable", "directory binary"} {
		t.Run(tc, func(t *testing.T) {
			dir := t.TempDir()
			binary := filepath.Join(dir, "binary")
			token := filepath.Join(dir, "token")
			payload := []byte("synthetic binary")
			if err := os.WriteFile(binary, payload, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(token, []byte("private fixture"), 0600); err != nil {
				t.Fatal(err)
			}
			switch tc {
			case "valid binary symlink":
				link := filepath.Join(dir, "link")
				if err := os.Symlink(binary, link); err != nil {
					t.Fatal(err)
				}
				binary = link
			case "symlink token":
				if err := os.Rename(token, token+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(token+".old", token); err != nil {
					t.Fatal(err)
				}
			case "FIFO token":
				if err := os.Remove(token); err != nil {
					t.Fatal(err)
				}
				if err := syscall.Mkfifo(token, 0600); err != nil {
					t.Fatal(err)
				}
			case "empty token":
				if err := os.Truncate(token, 0); err != nil {
					t.Fatal(err)
				}
			case "non-executable":
				if err := os.Chmod(binary, 0600); err != nil {
					t.Fatal(err)
				}
			case "directory binary":
				if err := os.Remove(binary); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(binary, 0700); err != nil {
					t.Fatal(err)
				}
			}
			got := inspectCloudflaredDependency(context.Background(), binary, token)
			if tc == "valid binary symlink" {
				want := sha256.Sum256(payload)
				if !got.Passed || got.SHA256 != hex.EncodeToString(want[:]) || got.ResolvedPath != filepath.Join(dir, "binary") {
					t.Fatalf("valid symlink rejected: %+v", got)
				}
			} else if got.Passed || got.SHA256 != "" {
				t.Fatalf("invalid prerequisite accepted: %+v", got)
			}
			if strings.Contains(got.Message, "private fixture") {
				t.Fatal("token leaked")
			}
		})
	}
}

func TestGatewayStatusPreservesOtherObservationsWhenAdapterIsEmpty(t *testing.T) {
	c, ctx, _, _ := seededApplianceCore(t)
	path := deploymentFingerprintFixture(t, nil)
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	resp := c.GatewayStatus(ctx, "fixture-status")
	if !resp.OK {
		t.Fatalf("status failed: %+v", resp)
	}
	result := resp.Result.(map[string]any)
	deployment := result["deployment"].(map[string]any)
	if deployment["available"] != true || deployment["recorded_verified"] != true ||
		deployment["verified"] != false || deployment["live_adapter_sha256"] != nil ||
		result["gateway_status"] != "ok" || result["memory"] == nil || result["services"] == nil {
		t.Fatalf("incomplete or false status evidence: %#v", result)
	}
}
