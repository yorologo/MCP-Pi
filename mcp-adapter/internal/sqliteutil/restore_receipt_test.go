package sqliteutil

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

func restoreReceiptFixture(t *testing.T) (string, string, *BackupReceiptGuard, func() string) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	source, target := filepath.Join(dir, "source.db"), filepath.Join(dir, "target.db")
	for _, v := range []struct{ path, value string }{{source, "intended"}, {target, "original"}} {
		db, err := OpenRaw(ctx, v.path, true)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec("CREATE TABLE sample(v TEXT); INSERT INTO sample VALUES (?)", v.value); err != nil {
			db.Close()
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(v.path, 0600); err != nil {
			t.Fatal(err)
		}
	}
	info, guard, err := InspectBackupWithReceipt(ctx, source)
	if err != nil || info.Integrity != "ok" || guard == nil {
		t.Fatalf("fixture receipt: %+v %v", info, err)
	}
	readTarget := func() string {
		db, err := OpenRaw(ctx, target, false)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		var got string
		if err := db.QueryRow("SELECT v FROM sample").Scan(&got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	return source, target, guard, readTarget
}

func TestRestoreRequiresIntegrityCheckedReceipt(t *testing.T) {
	source, target, _, readTarget := restoreReceiptFixture(t)
	ctx := context.Background()
	info, err := InspectBackup(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	// A caller-provided digest match alone is not SQLite integrity evidence.
	digestOnly, err := VerifyBackupReceipt(ctx, source, info.SHA256, info.SizeBytes)
	if err != nil {
		t.Fatal(err)
	}
	db, err := OpenRaw(ctx, target, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := RestoreWithReceipt(ctx, db, digestOnly); err == nil {
		db.Close()
		t.Fatal("digest-only receipt authorized restore")
	}
	db.Close()
	if got := readTarget(); got != "original" {
		t.Fatalf("target changed: %q", got)
	}
}

func TestRestoreWithReceiptLeavesSourceStandaloneAndUnchanged(t *testing.T) {
	source, target, guard, readTarget := restoreReceiptFixture(t)
	ctx := context.Background()
	before, err := InspectBackup(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	db, err := OpenRaw(ctx, target, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := RestoreWithReceipt(ctx, db, guard); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	after, err := InspectBackup(ctx, source)
	if err != nil || before != after || guard.Recheck(ctx) != nil {
		t.Fatalf("readonly source changed: %+v %v", after, err)
	}
	if got := readTarget(); got != "intended" {
		t.Fatalf("target value %q", got)
	}
}

func TestRestoreReceiptRejectsSourceDriftAndSidecars(t *testing.T) {
	for _, tc := range []string{"different-source", "sidecar"} {
		t.Run(tc, func(t *testing.T) {
			source, target, guard, readTarget := restoreReceiptFixture(t)
			if tc == "different-source" {
				if err := os.Rename(source, source+".original"); err != nil {
					t.Fatal(err)
				}
				db, err := OpenRaw(context.Background(), source, true)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := db.Exec("CREATE TABLE sample(v TEXT); INSERT INTO sample VALUES ('wrong')"); err != nil {
					db.Close()
					t.Fatal(err)
				}
				db.Close()
			} else if err := os.WriteFile(source+"-wal", []byte("unexpected"), 0600); err != nil {
				t.Fatal(err)
			}
			db, err := OpenRaw(context.Background(), target, false)
			if err != nil {
				t.Fatal(err)
			}
			if err := RestoreWithReceipt(context.Background(), db, guard); err == nil {
				db.Close()
				t.Fatal("stale restore receipt accepted")
			}
			db.Close()
			if got := readTarget(); got != "original" {
				t.Fatalf("target changed: %q", got)
			}
		})
	}
}

// The actual newRestore connection is already open before the fourth
// Recheck call. Simulate a change then; no SQLite copy step may be entered.
type restoreStepMutationContext struct {
	context.Context
	calls atomic.Int32
	hook  func()
}

func (c *restoreStepMutationContext) Err() error {
	pc, _, _, _ := runtime.Caller(1)
	fn := runtime.FuncForPC(pc)
	if fn != nil && strings.HasSuffix(fn.Name(), "/sqliteutil.(*BackupReceiptGuard).Recheck") && c.calls.Add(1) == 4 {
		c.hook()
	}
	return c.Context.Err()
}

func TestRestoreRejectsSourceChangeAfterConnectionBeforeFirstStep(t *testing.T) {
	source, target, guard, readTarget := restoreReceiptFixture(t)
	ctx := &restoreStepMutationContext{Context: context.Background(), hook: func() {
		if err := os.Rename(source, source+".moved"); err != nil {
			t.Fatal(err)
		}
	}}
	db, err := OpenRaw(ctx, target, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := RestoreWithReceipt(ctx, db, guard); err == nil {
		db.Close()
		t.Fatal("changed source accepted")
	}
	db.Close()
	if ctx.calls.Load() < 4 {
		t.Fatal("source-open boundary not exercised")
	}
	if got := readTarget(); got != "original" {
		t.Fatalf("target changed despite denial: %q", got)
	}
}
