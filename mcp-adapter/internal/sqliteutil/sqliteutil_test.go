package sqliteutil

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBackupAndRestoreRoundTrip(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "live.db")
	backupPath := filepath.Join(dir, "backup.db")

	db, err := OpenRaw(ctx, dbPath, true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, "PRAGMA user_version = 5; CREATE TABLE sample(v TEXT); INSERT INTO sample(v) VALUES ('before');"); err != nil {
		t.Fatal(err)
	}

	info, err := Backup(ctx, db, backupPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Integrity != "ok" || info.SchemaVersion != 5 || len(info.SHA256) != 64 {
		t.Fatalf("unexpected backup info: %+v", info)
	}
	if _, err := Backup(ctx, db, backupPath); err == nil {
		t.Fatal("expected existing destination to be rejected")
	}

	if _, err := db.ExecContext(ctx, "DELETE FROM sample; INSERT INTO sample(v) VALUES ('after');"); err != nil {
		t.Fatal(err)
	}
	if err := Restore(ctx, db, backupPath); err != nil {
		t.Fatal(err)
	}
	var got string
	if err := db.QueryRowContext(ctx, "SELECT v FROM sample").Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "before" {
		t.Fatalf("restored value=%q want before", got)
	}
}

func TestInspectRejectsNonSQLite(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "broken.db")
	if err := os.WriteFile(path, []byte("not sqlite"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Inspect(ctx, path); err == nil {
		t.Fatal("expected invalid SQLite input to fail inspection")
	}
}

func TestInspectWaitsForTransientSQLiteLock(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "locked.db")
	db, err := OpenRaw(ctx, path, true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, "PRAGMA user_version = 6; CREATE TABLE sample(v TEXT);"); err != nil {
		t.Fatal(err)
	}

	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN EXCLUSIVE"); err != nil {
		t.Fatal(err)
	}
	released := make(chan error, 1)
	go func() {
		time.Sleep(150 * time.Millisecond)
		_, err := conn.ExecContext(context.Background(), "COMMIT")
		released <- err
	}()

	started := time.Now()
	inspectCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	info, err := Inspect(inspectCtx, path)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-released; err != nil {
		t.Fatal(err)
	}
	if info.Integrity != "ok" || info.SchemaVersion != 6 {
		t.Fatalf("unexpected inspection after lock release: %+v", info)
	}
	if elapsed := time.Since(started); elapsed < 100*time.Millisecond {
		t.Fatalf("inspection did not wait for transient SQLite lock: %s", elapsed)
	}
}

type fakeBackupOperation struct {
	steps       []int32
	finishCalls int
	cancel      context.CancelFunc
}

func (op *fakeBackupOperation) Step(n int32) (bool, error) {
	op.steps = append(op.steps, n)
	if op.cancel != nil {
		op.cancel()
	}
	return true, nil
}
func (op *fakeBackupOperation) Finish() error { op.finishCalls++; return nil }

func TestBackupStepCancellationFinishesExactlyOnce(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	op := &fakeBackupOperation{cancel: cancel}
	err := finishBackup(ctx, op, backupStepPages)
	if !errors.Is(err, context.Canceled) || len(op.steps) != 1 || op.steps[0] != 128 || op.finishCalls != 1 {
		t.Fatalf("err=%v steps=%v finish=%d", err, op.steps, op.finishCalls)
	}
}

func TestCanceledBackupDoesNotPublishDestination(t *testing.T) {
	ctx := context.Background()
	db, err := OpenRaw(ctx, filepath.Join(t.TempDir(), "live.db"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, "CREATE TABLE sample(v TEXT); INSERT INTO sample VALUES ('original')"); err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	path := filepath.Join(t.TempDir(), "backup.db")
	if _, err := Backup(canceled, db, path); !errors.Is(err, context.Canceled) {
		t.Fatalf("backup err=%v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("incomplete destination exists: %v", err)
	}
	var value string
	if err := db.QueryRowContext(ctx, "SELECT v FROM sample").Scan(&value); err != nil || value != "original" {
		t.Fatalf("source=%q err=%v", value, err)
	}
}

func TestBackupDoesNotReplaceDanglingSymlink(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := OpenRaw(ctx, filepath.Join(dir, "live.db"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, "CREATE TABLE sample(v TEXT); INSERT INTO sample VALUES ('original')"); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(dir, "backup.db")
	missing := filepath.Join(dir, "missing.db")
	if err := os.Symlink(missing, destination); err != nil {
		t.Fatal(err)
	}
	if _, err := Backup(ctx, db, destination); err == nil {
		t.Fatal("backup replaced dangling symlink")
	}
	if actual, err := os.Readlink(destination); err != nil || actual != missing {
		t.Fatalf("link=%q err=%v", actual, err)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("symlink destination changed: %v", err)
	}
}

func TestVerifiedBackupIsPrivateAndNoPartialRemains(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := OpenRaw(ctx, filepath.Join(dir, "live.db"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, "CREATE TABLE sample(v TEXT); INSERT INTO sample VALUES ('original')"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "backup.db")
	info, err := Backup(ctx, db, path)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("backup mode=%v err=%v", st, err)
	}
	actual, err := Inspect(ctx, path)
	if err != nil || actual != info {
		t.Fatalf("backup=%+v err=%v", actual, err)
	}
	if matches, err := filepath.Glob(filepath.Join(dir, ".mcp-backup-*.partial")); err != nil || len(matches) != 0 {
		t.Fatalf("partials=%v err=%v", matches, err)
	}
}

func TestConcurrentBackupsNeverReplaceVerifiedDestination(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	type result struct {
		info FileInfo
		err  error
	}
	results := make(chan result, 2)
	path := filepath.Join(dir, "same.db")
	for i, name := range []string{"one.db", "two.db"} {
		db, err := OpenRaw(ctx, filepath.Join(dir, name), true)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.ExecContext(ctx, "CREATE TABLE sample(v INTEGER); INSERT INTO sample VALUES (?)", i); err != nil {
			t.Fatal(err)
		}
		go func() { info, err := Backup(ctx, db, path); results <- result{info, err} }()
	}
	first, second := <-results, <-results
	if (first.err == nil) == (second.err == nil) {
		t.Fatalf("expected exactly one success: %v / %v", first.err, second.err)
	}
	winner := first
	if winner.err != nil {
		winner = second
	}
	actual, err := Inspect(ctx, path)
	if err != nil || actual != winner.info {
		t.Fatalf("winner replaced: %+v err=%v", actual, err)
	}
}
