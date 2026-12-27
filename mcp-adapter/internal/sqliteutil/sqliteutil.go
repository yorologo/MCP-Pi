package sqliteutil

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
	msqlite "modernc.org/sqlite"
)

var ErrBackupIntegrity = errors.New("backup integrity check failed")

type backuper interface {
	NewBackup(string) (*msqlite.Backup, error)
	NewRestore(string) (*msqlite.Backup, error)
}

func OpenRaw(ctx context.Context, path string, create bool) (*sql.DB, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve database path: %w", err)
	}
	if create {
		if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
			return nil, fmt.Errorf("create database directory: %w", err)
		}
	}
	u := &url.URL{Scheme: "file", Path: filepath.ToSlash(abs)}
	q := u.Query()
	if !create {
		q.Set("mode", "rw")
	}
	q.Set("_busy_timeout", "5000")
	u.RawQuery = q.Encode()
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}
	return db, nil
}

type FileInfo struct {
	Integrity     string
	SchemaVersion int
	SizeBytes     int64
	SHA256        string
	observation   *BackupReceiptGuard
}

const backupStepPages int32 = 128

type backupOperation interface {
	Step(int32) (bool, error)
	Finish() error
}

// Complete or finish exactly once, including on cancellation. A completed
// restore must not be reported as rolled back if the deadline expires later.
func finishBackup(ctx context.Context, op backupOperation, pages int32) (err error) {
	defer func() { err = errors.Join(err, op.Finish()) }()
	for {
		if err = ctx.Err(); err != nil {
			return err
		}
		more, stepErr := op.Step(pages)
		if stepErr != nil {
			return stepErr
		}
		if !more {
			return nil
		}
	}
}

func runBackup(ctx context.Context, db *sql.DB, path string, restore bool, sourceGuard *BackupReceiptGuard) error {
	if restore {
		if err := sourceGuard.Recheck(ctx); err != nil {
			return err
		}
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	return conn.Raw(func(driverConn any) error {
		b, ok := driverConn.(backuper)
		if !ok {
			return fmt.Errorf("sqlite driver does not expose backup API")
		}
		var op *msqlite.Backup
		if restore {
			if err := sourceGuard.Recheck(ctx); err != nil {
				return err
			}
			op, err = b.NewRestore(path)
		} else {
			op, err = b.NewBackup(path)
		}
		if err != nil {
			return err
		}
		pages := backupStepPages
		if restore {
			// Opening a SQLite connection by path is separate from the
			// inspection. Reject drift before the first destructive step.
			if err := sourceGuard.Recheck(ctx); err != nil {
				return errors.Join(err, op.Finish())
			}
			pages = -1
		}
		err = finishBackup(ctx, op, pages)
		if restore && err == nil {
			if guardErr := sourceGuard.Recheck(ctx); guardErr != nil {
				return fmt.Errorf("restore completed but source observation changed; verify destination before retrying: %w", guardErr)
			}
		}
		return err
	})
}

func Backup(ctx context.Context, db *sql.DB, destination string) (FileInfo, error) {
	info, _, err := BackupWithReceipt(ctx, db, destination)
	return info, err
}

// BackupWithReceipt returns evidence bound to the published standalone file.
// The guard is request-local: maintenance can recheck it without hashing the
// same verified bytes a third time. It is not a lock or a persistent receipt.
func BackupWithReceipt(ctx context.Context, db *sql.DB, destination string) (FileInfo, *BackupReceiptGuard, error) {
	if db == nil {
		return FileInfo{}, nil, fmt.Errorf("database is nil")
	}
	destination = filepath.Clean(strings.TrimSpace(destination))
	if destination == "." || destination == "" {
		return FileInfo{}, nil, fmt.Errorf("backup destination is required")
	}
	if _, err := os.Lstat(destination); err == nil {
		return FileInfo{}, nil, fmt.Errorf("backup destination already exists: %s", destination)
	} else if !os.IsNotExist(err) {
		return FileInfo{}, nil, err
	}
	if err := ctx.Err(); err != nil {
		return FileInfo{}, nil, err
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0o750); err != nil {
		return FileInfo{}, nil, err
	}
	// A private temporary file cannot be mistaken for a managed backup after
	// interruption. Publish the verified inode without replacing any existing
	// destination, including one created concurrently.
	file, err := os.CreateTemp(filepath.Dir(destination), ".mcp-backup-*.partial")
	if err != nil {
		return FileInfo{}, nil, err
	}
	temporary := file.Name()
	created, statErr := file.Stat()
	if statErr != nil {
		_ = file.Close()
		return FileInfo{}, nil, statErr
	}
	cleanupTemporary := true
	defer func() {
		if !cleanupTemporary {
			return
		}
		// Never remove a substituted path while cleaning up our own partial.
		if current, err := os.Lstat(temporary); err == nil && current.Mode().IsRegular() && os.SameFile(created, current) {
			_ = os.Remove(temporary)
		}
	}()
	if err := file.Close(); err != nil {
		return FileInfo{}, nil, err
	}
	current, err := os.Lstat(temporary)
	if err != nil || !sameBackupFile(created, current) {
		cleanupTemporary = false
		return FileInfo{}, nil, fmt.Errorf("temporary backup changed before copy; partial retained")
	}
	if err := runBackup(ctx, db, temporary, false, nil); err != nil {
		return FileInfo{}, nil, fmt.Errorf("copy backup pages: %w", err)
	}
	info, err := inspect(ctx, temporary, true, nil)
	if err != nil {
		return FileInfo{}, nil, fmt.Errorf("inspect copied backup: %w", err)
	}
	// SQLite legitimately changes the temporary file's contents and times,
	// but a different valid database substituted at that path is not a copy
	// of the source. Preserve it rather than accepting or deleting it.
	if info.observation == nil || !os.SameFile(created, info.observation.observed) {
		cleanupTemporary = false
		return FileInfo{}, nil, fmt.Errorf("temporary backup inode changed during copy; partial retained")
	}
	if info.Integrity != "ok" {
		return FileInfo{}, nil, fmt.Errorf("%w: %s", ErrBackupIntegrity, info.Integrity)
	}
	if err := ctx.Err(); err != nil {
		return FileInfo{}, nil, err
	}
	if err := syncVerifiedBackup(ctx, info.observation); err != nil {
		cleanupTemporary = false
		return FileInfo{}, nil, fmt.Errorf("sync verified backup; partial retained: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return FileInfo{}, nil, err
	}
	// Inspection and synchronization took place under a temporary name.
	// Recheck the exact observed inode and sidecar absence before publishing,
	// and retain suspicious partial evidence rather than removing it.
	if err := info.observation.Recheck(ctx); err != nil {
		cleanupTemporary = false
		return FileInfo{}, nil, fmt.Errorf("verified temporary backup changed; partial retained: %w", err)
	}
	if err := unix.Renameat2(unix.AT_FDCWD, temporary, unix.AT_FDCWD, destination, unix.RENAME_NOREPLACE); err != nil {
		if os.IsExist(err) {
			return FileInfo{}, nil, fmt.Errorf("backup destination already exists: %s", destination)
		}
		return FileInfo{}, nil, fmt.Errorf("publish verified backup: %w", err)
	}
	cleanupTemporary = false
	// fsync of the file alone does not make the renamed directory entry
	// durable. Fail closed if synchronization fails; preserve the file for
	// investigation, but do not let callers use it as successful evidence.
	if err := syncDirectory(filepath.Dir(destination)); err != nil {
		return FileInfo{}, nil, fmt.Errorf("verified backup published but directory sync failed: %w", err)
	}
	// Rename changes ctime. Match the published bytes to the digest of the
	// previously integrity-checked file and bind the final observation to its
	// new path. Preserve an uncertain published file for investigation.
	guard, err := VerifyBackupReceipt(ctx, destination, info.SHA256, info.SizeBytes)
	if err != nil {
		return FileInfo{}, nil, fmt.Errorf("published backup could not be verified; file retained: %w", err)
	}
	if !os.SameFile(info.observation.observed, guard.observed) {
		return FileInfo{}, nil, fmt.Errorf("published backup inode changed; file retained")
	}
	guard.integrityVerified = true
	info.observation = nil
	return info, guard, nil
}

func syncVerifiedBackup(ctx context.Context, guard *BackupReceiptGuard) error {
	if err := guard.Recheck(ctx); err != nil {
		return err
	}
	// A substituted FIFO must not trap the synchronization outside the
	// request deadline. Sync only the inode that was actually verified.
	f, err := os.OpenFile(guard.resolved, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	opened, err := f.Stat()
	if err != nil || !sameBackupFile(guard.observed, opened) {
		return errors.Join(fmt.Errorf("verified temporary backup changed before sync"), f.Close())
	}
	return errors.Join(f.Sync(), f.Close())
}

func syncDirectory(path string) error {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

func Restore(ctx context.Context, db *sql.DB, source string) error {
	if db == nil {
		return fmt.Errorf("database is nil")
	}
	info, guard, err := InspectBackupWithReceipt(ctx, source)
	if err != nil {
		return err
	}
	if info.Integrity != "ok" {
		return fmt.Errorf("source integrity check failed: %s", info.Integrity)
	}
	return RestoreWithReceipt(ctx, db, guard)
}

// RestoreWithReceipt uses the previously integrity-checked standalone
// snapshot, not a fresh inspection of whatever may now occupy its name.
// Recheck before opening the source, after opening it and after completing
// the restore. This is not a transaction with a concurrent privileged writer.
func RestoreWithReceipt(ctx context.Context, db *sql.DB, guard *BackupReceiptGuard) error {
	if db == nil {
		return fmt.Errorf("database is nil")
	}
	if guard == nil || !guard.integrityVerified {
		return fmt.Errorf("integrity-verified restore receipt is required")
	}
	if err := guard.Recheck(ctx); err != nil {
		return err
	}
	// A standalone verified snapshot must not acquire journals, be created
	// if absent or be opened for writes by the restore connection.
	u := &url.URL{Scheme: "file", Path: filepath.ToSlash(guard.resolved)}
	q := u.Query()
	q.Set("mode", "ro")
	q.Set("immutable", "1")
	u.RawQuery = q.Encode()
	return runBackup(ctx, db, u.String(), true, guard)
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// Inspect observes a potentially live Registry. Its main-file digest does not
// describe uncheckpointed WAL contents; use InspectBackup for standalone files.
func Inspect(ctx context.Context, path string) (FileInfo, error) {
	return inspect(ctx, path, false, nil)
}

// InspectBackup verifies the exact standalone file whose digest is reported.
// A WAL or rollback journal may contain pages not represented by that digest.
// Never interpret or recover such sidecars as part of a managed backup.
func InspectBackup(ctx context.Context, path string) (FileInfo, error) {
	info, _, err := InspectBackupWithReceipt(ctx, path)
	return info, err
}

// InspectBackupWithReceipt retains the verified file identity for a later
// restore within the same operation; public FileInfo remains unchanged.
func InspectBackupWithReceipt(ctx context.Context, path string) (FileInfo, *BackupReceiptGuard, error) {
	info, err := inspect(ctx, path, true, nil)
	guard := info.observation
	info.observation = nil
	if err != nil || info.Integrity != "ok" {
		guard = nil
	}
	return info, guard, err
}

func rejectBackupSidecars(path string) error {
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, err := os.Lstat(path + suffix); err == nil {
			return fmt.Errorf("backup is not standalone: %s sidecar exists", suffix)
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("inspect backup %s sidecar: %w", suffix, err)
		}
	}
	return nil
}

// A hard link can hide the live database's sidecars under another filename.
// Compare ctime as well as mtime to detect ordinary metadata/content changes.
func sameBackupFile(before, after os.FileInfo) bool {
	a, aOK := before.Sys().(*syscall.Stat_t)
	b, bOK := after.Sys().(*syscall.Stat_t)
	return aOK && bOK && a.Nlink == 1 && b.Nlink == 1 && a.Ctim == b.Ctim &&
		os.SameFile(before, after) && before.Size() == after.Size() &&
		before.Mode() == after.Mode() && before.ModTime().Equal(after.ModTime())
}

// BackupReceiptGuard binds the exact observed standalone file to its path.
// Rechecking metadata and sidecar absence is cheap enough at each batch.
// This is observation, not an atomic transaction with the filesystem.
type BackupReceiptGuard struct {
	original, resolved string
	observed           os.FileInfo
	integrityVerified  bool
}

func (g *BackupReceiptGuard) Recheck(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if g == nil || g.observed == nil {
		return fmt.Errorf("backup receipt guard unavailable")
	}
	current, err := os.Lstat(g.original)
	resolved, resolveErr := filepath.EvalSymlinks(g.original)
	if err != nil || resolveErr != nil || resolved != g.resolved || !sameBackupFile(g.observed, current) {
		return fmt.Errorf("verified backup changed or disappeared")
	}
	return rejectBackupSidecars(g.resolved)
}

// VerifyBackupReceipt matches a previously integrity-verified backup's exact
// SHA-256 and length. Equal bytes do not need a second integrity_check; the
// returned guard does not independently claim SQLite integrity.
func VerifyBackupReceipt(ctx context.Context, path, digest string, size int64) (*BackupReceiptGuard, error) {
	if _, err := hex.DecodeString(digest); err != nil || len(digest) != 64 || size <= 0 || size == math.MaxInt64 {
		return nil, fmt.Errorf("invalid backup receipt")
	}
	info, err := inspect(ctx, path, true, &FileInfo{SHA256: digest, SizeBytes: size})
	if err != nil {
		return nil, err
	}
	return info.observation, nil
}

func inspect(ctx context.Context, path string, standalone bool, receipt *FileInfo) (FileInfo, error) {
	path = filepath.Clean(strings.TrimSpace(path))
	if path == "." || path == "" {
		return FileInfo{}, fmt.Errorf("database path is required")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return FileInfo{}, fmt.Errorf("resolve database path: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return FileInfo{}, err
	}
	original := abs
	var selected os.FileInfo
	if standalone {
		// Resolve directory aliases before checking sidecars, but do not
		// accept a linked backup in place of the selected file.
		entry, err := os.Lstat(abs)
		if err != nil {
			return FileInfo{}, err
		}
		entryStat, ok := entry.Sys().(*syscall.Stat_t)
		if !entry.Mode().IsRegular() || !ok || entryStat.Nlink != 1 {
			return FileInfo{}, fmt.Errorf("backup must be a regular file without additional links")
		}
		resolved, err := filepath.EvalSymlinks(abs)
		if err != nil {
			return FileInfo{}, err
		}
		selected = entry
		abs = resolved
		if err := rejectBackupSidecars(abs); err != nil {
			return FileInfo{}, err
		}
	}
	before, err := os.Stat(abs)
	if err != nil {
		return FileInfo{}, err
	}
	if !before.Mode().IsRegular() {
		return FileInfo{}, fmt.Errorf("database path is not a regular file")
	}
	// A FIFO substituted between stat and open must not block outside the
	// context deadline. Check the opened descriptor before reading any bytes.
	f, err := os.OpenFile(abs, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return FileInfo{}, err
	}
	opened, err := f.Stat()
	if err != nil {
		return FileInfo{}, errors.Join(err, f.Close())
	}
	if !opened.Mode().IsRegular() || !os.SameFile(before, opened) || (standalone && !sameBackupFile(selected, opened)) {
		return FileInfo{}, errors.Join(fmt.Errorf("database path changed or is not a regular file"), f.Close())
	}
	h := sha256.New()
	var reader io.Reader = contextReader{ctx: ctx, r: f}
	if receipt != nil {
		if opened.Size() != receipt.SizeBytes || opened.Mode().Perm()&0077 != 0 {
			return FileInfo{}, errors.Join(fmt.Errorf("backup size differs from verified receipt or backup is not private"), f.Close())
		}
		reader = io.LimitReader(reader, receipt.SizeBytes+1)
	}
	size, err := io.Copy(h, reader)
	closeErr := f.Close()
	if err != nil {
		return FileInfo{}, err
	}
	if closeErr != nil {
		return FileInfo{}, closeErr
	}

	digest := hex.EncodeToString(h.Sum(nil))
	var integrity string
	var schemaVersion int
	if receipt != nil {
		if size != receipt.SizeBytes || digest != receipt.SHA256 {
			return FileInfo{}, fmt.Errorf("backup content differs from verified receipt")
		}
	} else {
		u := &url.URL{Scheme: "file", Path: filepath.ToSlash(abs)}
		q := u.Query()
		q.Set("mode", "ro")
		if standalone {
			// No locks or sidecar creation: a backup must already be stable.
			q.Set("immutable", "1")
		}
		q.Set("_busy_timeout", "5000")
		u.RawQuery = q.Encode()
		db, err := sql.Open("sqlite", u.String())
		if err != nil {
			return FileInfo{}, err
		}
		db.SetMaxOpenConns(1)
		db.SetMaxIdleConns(1)
		defer db.Close()
		if err := db.QueryRowContext(ctx, "PRAGMA integrity_check;").Scan(&integrity); err != nil {
			return FileInfo{}, err
		}
		if err := db.QueryRowContext(ctx, "PRAGMA user_version;").Scan(&schemaVersion); err != nil {
			return FileInfo{}, err
		}
	}
	var observation *BackupReceiptGuard
	if standalone {
		guard := &BackupReceiptGuard{original: original, resolved: abs, observed: opened, integrityVerified: receipt == nil && integrity == "ok"}
		if opened.Size() != size {
			return FileInfo{}, fmt.Errorf("backup changed during inspection")
		}
		if err := guard.Recheck(ctx); err != nil {
			return FileInfo{}, err
		}
		observation = guard
	}
	if err := ctx.Err(); err != nil {
		return FileInfo{}, err
	}
	return FileInfo{
		Integrity:     integrity,
		SchemaVersion: schemaVersion,
		SizeBytes:     size,
		SHA256:        digest,
		observation:   observation,
	}, nil
}
