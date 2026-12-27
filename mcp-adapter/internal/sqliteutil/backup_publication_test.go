package sqliteutil

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// Exercise the actual Backup implementation at its pre-publication boundary.
// The writer changes only a temporary test database after inspection.
type backupPublicationContext struct {
	context.Context
	calls int
	at    int
	hook  func()
}

func (c *backupPublicationContext) Err() error {
	pc, _, _, _ := runtime.Caller(1)
	fn := runtime.FuncForPC(pc)
	if fn != nil && (strings.HasSuffix(fn.Name(), "/sqliteutil.Backup") || strings.HasSuffix(fn.Name(), "/sqliteutil.BackupWithReceipt")) {
		c.calls++
		at := c.at
		if at == 0 {
			at = 3
		}
		if c.calls == at {
			c.hook()
		}
	}
	return c.Context.Err()
}

func TestBackupRejectsFIFOReplacementBeforeSyncWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	db, err := OpenRaw(context.Background(), filepath.Join(dir, "live.db"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("CREATE TABLE sample(v TEXT); INSERT INTO sample VALUES ('fixture')"); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "backup.db")
	replaced := make(chan string, 1)
	setupErr := make(chan error, 1)
	ctx := &backupPublicationContext{Context: context.Background(), at: 2, hook: func() {
		files, err := filepath.Glob(filepath.Join(dir, ".mcp-backup-*.partial"))
		if err != nil || len(files) != 1 {
			setupErr <- errors.New("fixture partial not found")
			return
		}
		path := files[0]
		if err := os.Rename(path, path+".original"); err != nil {
			setupErr <- err
			return
		}
		if err := syscall.Mkfifo(path, 0600); err != nil {
			setupErr <- err
			return
		}
		replaced <- path
	}}
	done := make(chan error, 1)
	go func() { _, err := Backup(ctx, db, dest); done <- err }()
	var fifo string
	select {
	case fifo = <-replaced:
	case err := <-setupErr:
		t.Fatal(err)
	case err := <-done:
		t.Fatalf("fixture not exercised: %v", err)
	case <-time.After(time.Second):
		t.Fatal("fixture replacement timeout")
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO replacement accepted")
		}
	case <-time.After(200 * time.Millisecond):
		// Release the vulnerable baseline before failing the test.
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			fd, err := syscall.Open(fifo, syscall.O_WRONLY|syscall.O_NONBLOCK, 0)
			if err == nil {
				_ = syscall.Close(fd)
				break
			}
			time.Sleep(time.Millisecond)
		}
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("fixture could not release blocked sync")
		}
		t.Error("FIFO replacement blocked backup synchronization")
	}
	if _, err := os.Lstat(dest); !os.IsNotExist(err) {
		t.Errorf("FIFO published as backup: %v", err)
	}
}

func TestBackupDoesNotPublishChangedVerifiedTemporaryFile(t *testing.T) {
	for _, tc := range []string{"same-inode-rewrite", "replacement", "sidecar"} {
		t.Run(tc, func(t *testing.T) {
			dir := t.TempDir()
			db, err := OpenRaw(context.Background(), filepath.Join(dir, "live.db"), true)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if _, err := db.Exec("PRAGMA user_version=7; CREATE TABLE test(v TEXT); INSERT INTO test VALUES ('fixture')"); err != nil {
				t.Fatal(err)
			}
			dest := filepath.Join(dir, "backup.db")
			mutated := false
			ctx := &backupPublicationContext{Context: context.Background(), hook: func() {
				files, err := filepath.Glob(filepath.Join(dir, ".mcp-backup-*.partial"))
				if err != nil || len(files) != 1 {
					t.Fatalf("private fixture: %v %v", files, err)
				}
				path := files[0]
				info, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				b, err := os.ReadFile(path)
				if err != nil || len(b) == 0 {
					t.Fatalf("fixture: %v", err)
				}
				b[0] ^= 0xff
				switch tc {
				case "same-inode-rewrite":
					if err := os.WriteFile(path, b, 0600); err != nil {
						t.Fatal(err)
					}
					if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
						t.Fatal(err)
					}
				case "replacement":
					if err := os.Rename(path, path+".original"); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, b, 0600); err != nil {
						t.Fatal(err)
					}
				case "sidecar":
					if err := os.WriteFile(path+"-wal", []byte("unverified fixture"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				mutated = true
			}}
			info, err := Backup(ctx, db, dest)
			if !mutated {
				t.Fatalf("pre-publication fixture not exercised; calls=%d", ctx.calls)
			}
			if err == nil {
				data, readErr := os.ReadFile(dest)
				sum := sha256.Sum256(data)
				t.Errorf("changed temporary backup reported verified: info=%+v actualSHA=%s readErr=%v", info, hex.EncodeToString(sum[:]), readErr)
			}
			if _, err := os.Lstat(dest); !os.IsNotExist(err) {
				t.Errorf("unverified temporary file published: %v", err)
			}
			if matches, err := filepath.Glob(filepath.Join(dir, ".mcp-backup-*.partial")); err != nil || len(matches) != 1 {
				t.Errorf("changed partial evidence was not preserved: %v %v", matches, err)
			}
		})
	}
}

type publishedMutationContext struct {
	context.Context
	path string
	hook func()
	mu   sync.Mutex
	done bool
}

func (c *publishedMutationContext) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.done {
		if _, err := os.Lstat(c.path); err == nil {
			c.done = true
			c.hook()
		}
	}
	return c.Context.Err()
}

func (c *publishedMutationContext) mutated() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.done
}

func TestBackupRejectsMutationDuringPublishedReceiptVerification(t *testing.T) {
	dir := t.TempDir()
	db, err := OpenRaw(context.Background(), filepath.Join(dir, "live.db"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("CREATE TABLE sample(v TEXT); INSERT INTO sample VALUES ('fixture')"); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "backup.db")
	ctx := &publishedMutationContext{Context: context.Background(), path: dest, hook: func() {
		data, err := os.ReadFile(dest)
		if err != nil || len(data) == 0 {
			t.Fatalf("published fixture: %v", err)
		}
		data[0] ^= 0xff
		if err := os.WriteFile(dest, data, 0600); err != nil {
			t.Fatal(err)
		}
	}}
	info, guard, err := BackupWithReceipt(ctx, db, dest)
	if !ctx.mutated() || err == nil || guard != nil || info.SHA256 != "" {
		t.Fatalf("changed published backup reported success: done=%v info=%+v guard=%v err=%v", ctx.mutated(), info, guard, err)
	}
	if _, err := os.Lstat(dest); err != nil {
		t.Fatalf("uncertain published evidence removed: %v", err)
	}
}

func TestBackupReceiptIsBoundToPublishedFile(t *testing.T) {
	dir := t.TempDir()
	db, err := OpenRaw(context.Background(), filepath.Join(dir, "live.db"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("CREATE TABLE sample(v TEXT); INSERT INTO sample VALUES ('fixture')"); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "backup.db")
	info, guard, err := BackupWithReceipt(context.Background(), db, dest)
	if err != nil || guard == nil || guard.Recheck(context.Background()) != nil || info.Integrity != "ok" {
		t.Fatalf("published receipt not usable: %+v %v", info, err)
	}
	if err := os.Truncate(dest, 1); err != nil {
		t.Fatal(err)
	}
	if err := guard.Recheck(context.Background()); err == nil {
		t.Fatal("published receipt accepted a changed file")
	}
}

type inspectMutationContext struct {
	context.Context
	hook func()
	done atomic.Bool
}

func (c *inspectMutationContext) Err() error {
	pc, _, _, _ := runtime.Caller(1)
	fn := runtime.FuncForPC(pc)
	if fn != nil && strings.HasSuffix(fn.Name(), "/sqliteutil.inspect") && c.done.CompareAndSwap(false, true) {
		c.hook()
	}
	return c.Context.Err()
}

func TestBackupRejectsDifferentValidDatabaseSubstitutedBeforeInspection(t *testing.T) {
	dir := t.TempDir()
	live, err := OpenRaw(context.Background(), filepath.Join(dir, "live.db"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	wrongPath := filepath.Join(dir, "different.db")
	wrong, err := OpenRaw(context.Background(), wrongPath, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := live.Exec("CREATE TABLE sample(v TEXT); INSERT INTO sample VALUES ('correct')"); err != nil {
		t.Fatal(err)
	}
	if _, err := wrong.Exec("CREATE TABLE sample(v TEXT); INSERT INTO sample VALUES ('wrong')"); err != nil {
		wrong.Close()
		t.Fatal(err)
	}
	if err := wrong.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(wrongPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx := &inspectMutationContext{Context: context.Background(), hook: func() {
		files, err := filepath.Glob(filepath.Join(dir, ".mcp-backup-*.partial"))
		if err != nil || len(files) != 1 {
			t.Fatalf("fixture: %v %v", files, err)
		}
		if err := os.Rename(files[0], files[0]+".original"); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(files[0], data, 0600); err != nil {
			t.Fatal(err)
		}
	}}
	dest := filepath.Join(dir, "backup.db")
	info, guard, err := BackupWithReceipt(ctx, live, dest)
	if !ctx.done.Load() || err == nil || guard != nil || info.SHA256 != "" {
		t.Fatalf("different valid database accepted: done=%v info=%+v guard=%v err=%v", ctx.done.Load(), info, guard, err)
	}
	if _, err := os.Lstat(dest); !os.IsNotExist(err) {
		t.Errorf("different database was published: %v", err)
	}
}
