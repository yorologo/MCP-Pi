package core

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Trigger a mutation at the second read, after the small payload has already
// been read into the digest. The actual observer still performs its normal
// descriptor/path verification. No real runtime file is involved.
type observationMutationContext struct {
	context.Context
	calls int
	at    int
	hook  func()
}

func (c *observationMutationContext) Err() error {
	c.calls++
	if c.calls == c.at {
		c.hook()
	}
	return c.Context.Err()
}

func fixtureRestoreMtime(t *testing.T, path string, data []byte, before os.FileInfo) {
	t.Helper()
	if err := os.WriteFile(path, data, before.Mode().Perm()); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, before.ModTime(), before.ModTime()); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(path)
	if err != nil || !os.SameFile(before, after) || before.Size() != after.Size() || before.Mode() != after.Mode() || !before.ModTime().Equal(after.ModTime()) {
		t.Fatalf("fixture must preserve inode, size, mode and mtime: %v", err)
	}
	if before.Sys().(*syscall.Stat_t).Ctim == after.Sys().(*syscall.Stat_t).Ctim {
		t.Fatal("fixture did not change ctime")
	}
}

func TestDeploymentRejectsMutationAfterDigestReadWithMtimeRestored(t *testing.T) {
	path := deploymentFingerprintFixture(t, []byte("original"))
	if err := os.WriteFile(path, []byte("original"), 0700); err != nil {
		t.Fatal(err)
	}
	past := time.Unix(1600000000, 0)
	if err := os.Chtimes(path, past, past); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	mutated := false
	ctx := &observationMutationContext{Context: context.Background(), at: 4, hook: func() {
		fixtureRestoreMtime(t, path, []byte("changed!"), info)
		mutated = true
	}}
	got := loadDeploymentProvenance(ctx)
	if !mutated {
		t.Fatal("did not exercise read boundary")
	}
	if got["verified"] != false || got["live_adapter_sha256"] != nil {
		t.Errorf("reported the old digest as live after content changed: %#v", got)
	}
}

func TestCloudflaredRejectsMutationAfterDigestReadWithMtimeRestored(t *testing.T) {
	dir := t.TempDir()
	binary, token := filepath.Join(dir, "fixture-binary"), filepath.Join(dir, "fixture-token")
	if err := os.WriteFile(binary, []byte("original"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(token, []byte("fixture private"), 0600); err != nil {
		t.Fatal(err)
	}
	past := time.Unix(1600000000, 0)
	if err := os.Chtimes(binary, past, past); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(binary)
	if err != nil {
		t.Fatal(err)
	}
	mutated := false
	ctx := &observationMutationContext{Context: context.Background(), at: 4, hook: func() {
		fixtureRestoreMtime(t, binary, []byte("changed!"), info)
		mutated = true
	}}
	got := inspectCloudflaredDependency(ctx, binary, token)
	if !mutated {
		t.Fatal("did not exercise read boundary")
	}
	if got.Passed || got.SHA256 != "" {
		t.Errorf("reported old external binary fingerprint after mutation: %+v", got)
	}
}

func TestObservedFileRejectsChangeWithMtimeRestoredBeforeOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "metadata")
	if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	past := time.Unix(1600000000, 0)
	if err := os.Chtimes(path, past, past); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	fixtureRestoreMtime(t, path, []byte("changed!"), info)
	f, err := openObservedRegularFile(path, info)
	if err == nil {
		f.Close()
		t.Fatal("stale metadata observation accepted")
	}
}

func TestRollbackDirectoryRejectsChangeWithMtimeRestored(t *testing.T) {
	dir := t.TempDir()
	past := time.Unix(1600000000, 0)
	if err := os.Chtimes(dir, past, past); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "registry.absent"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(dir, past, past); err != nil {
		t.Fatal(err)
	}
	after, err := os.Lstat(dir)
	if err != nil || !os.SameFile(info, after) || !info.ModTime().Equal(after.ModTime()) || info.Sys().(*syscall.Stat_t).Ctim == after.Sys().(*syscall.Stat_t).Ctim {
		t.Fatalf("directory fixture identity/ctime not established: %v", err)
	}
	if unchangedRollbackDirectory(dir, info) {
		t.Fatal("changed rollback directory accepted as unchanged")
	}
}

func TestBackupRotationRetainsCandidateChangedWithMtimeRestored(t *testing.T) {
	dir := t.TempDir()
	older, newer := filepath.Join(dir, "old.db"), filepath.Join(dir, "new.db")
	for _, file := range []string{older, newer} {
		if err := os.WriteFile(file, []byte("original"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	past := time.Unix(1600000000, 0)
	if err := os.Chtimes(older, past, past); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(older)
	if err != nil {
		t.Fatal(err)
	}
	mutated := false
	ctx := &observationMutationContext{Context: context.Background(), at: 4, hook: func() {
		fixtureRestoreMtime(t, older, []byte("changed!"), info)
		mutated = true
	}}
	pruned, err := pruneManagedBackups(ctx, []string{older, newer}, 1, "")
	if !mutated {
		t.Fatal("did not exercise pre-removal boundary")
	}
	if err == nil || pruned != 0 {
		t.Errorf("rotation removed changed backup: pruned=%d err=%v", pruned, err)
	}
	data, readErr := os.ReadFile(older)
	if readErr != nil || string(data) != "changed!" {
		t.Errorf("changed backup was not preserved: %v", readErr)
	}
}

func TestDeploymentRejectsChangedEvidenceSetAfterVerification(t *testing.T) {
	for _, tc := range []string{"commit-marker", "record", "preferred-record-appears", "adapter-after-fingerprint"} {
		t.Run(tc, func(t *testing.T) {
			path := deploymentFingerprintFixture(t, []byte("original"))
			if err := os.WriteFile(path, []byte("original"), 0700); err != nil {
				t.Fatal(err)
			}
			runtimeDir := filepath.Dir(filepath.Dir(path))
			if tc == "preferred-record-appears" {
				fallback := filepath.Join(filepath.Dir(runtimeDir), ".config", "mcp-gateway")
				if err := os.MkdirAll(fallback, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(filepath.Join(runtimeDir, ".deployment.json"), filepath.Join(fallback, "deployment.json")); err != nil {
					t.Fatal(err)
				}
			}
			mutated := false
			at := 4 // Between hashing the payload and completing the evidence set.
			if tc == "adapter-after-fingerprint" {
				at = 5 // After final fingerprint descriptor/path check.
			}
			ctx := &observationMutationContext{Context: context.Background(), at: at, hook: func() {
				var err error
				switch tc {
				case "commit-marker":
					err = os.WriteFile(filepath.Join(runtimeDir, ".deployed-git-sha"), []byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"), 0600)
				case "record", "preferred-record-appears":
					err = os.WriteFile(filepath.Join(runtimeDir, ".deployment.json"), []byte(`{"verified":false}`), 0600)
				case "adapter-after-fingerprint":
					err = os.WriteFile(path, []byte("changed!"), 0700)
				}
				if err != nil {
					t.Fatal(err)
				}
				mutated = true
			}}
			got := loadDeploymentProvenance(ctx)
			if !mutated {
				t.Fatal("did not exercise evidence-set boundary")
			}
			if got["verified"] != false || got["live_adapter_sha256"] != nil {
				t.Errorf("reported a superseded deployment observation as current: %#v", got)
			}
		})
	}
}
