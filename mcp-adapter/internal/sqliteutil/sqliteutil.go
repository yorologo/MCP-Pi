package sqliteutil

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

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

func runBackup(ctx context.Context, db *sql.DB, path string, restore bool) error {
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
			op, err = b.NewRestore(path)
		} else {
			op, err = b.NewBackup(path)
		}
		if err != nil {
			return err
		}
		pages := backupStepPages
		if restore {
			pages = -1
		}
		return finishBackup(ctx, op, pages)
	})
}

func Backup(ctx context.Context, db *sql.DB, destination string) (FileInfo, error) {
	if db == nil {
		return FileInfo{}, fmt.Errorf("database is nil")
	}
	destination = filepath.Clean(strings.TrimSpace(destination))
	if destination == "." || destination == "" {
		return FileInfo{}, fmt.Errorf("backup destination is required")
	}
	if _, err := os.Lstat(destination); err == nil {
		return FileInfo{}, fmt.Errorf("backup destination already exists: %s", destination)
	} else if !os.IsNotExist(err) {
		return FileInfo{}, err
	}
	if err := ctx.Err(); err != nil {
		return FileInfo{}, err
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0o750); err != nil {
		return FileInfo{}, err
	}
	// A private temporary file cannot be mistaken for a managed backup after
	// interruption. Publish the verified inode without replacing any existing
	// destination, including one created concurrently.
	file, err := os.CreateTemp(filepath.Dir(destination), ".mcp-backup-*.partial")
	if err != nil {
		return FileInfo{}, err
	}
	temporary := file.Name()
	defer os.Remove(temporary)
	if err := file.Close(); err != nil {
		return FileInfo{}, err
	}
	if err := runBackup(ctx, db, temporary, false); err != nil {
		return FileInfo{}, fmt.Errorf("copy backup pages: %w", err)
	}
	info, err := Inspect(ctx, temporary)
	if err != nil {
		return FileInfo{}, fmt.Errorf("inspect copied backup: %w", err)
	}
	if info.Integrity != "ok" {
		return FileInfo{}, fmt.Errorf("%w: %s", ErrBackupIntegrity, info.Integrity)
	}
	if err := ctx.Err(); err != nil {
		return FileInfo{}, err
	}
	if err := syncPath(temporary); err != nil {
		return FileInfo{}, fmt.Errorf("sync verified backup: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return FileInfo{}, err
	}
	if err := unix.Renameat2(unix.AT_FDCWD, temporary, unix.AT_FDCWD, destination, unix.RENAME_NOREPLACE); err != nil {
		if os.IsExist(err) {
			return FileInfo{}, fmt.Errorf("backup destination already exists: %s", destination)
		}
		return FileInfo{}, fmt.Errorf("publish verified backup: %w", err)
	}
	// fsync of the file alone does not make the renamed directory entry
	// durable. Fail closed if synchronization fails; preserve the file for
	// investigation, but do not let callers use it as successful evidence.
	if err := syncPath(filepath.Dir(destination)); err != nil {
		return FileInfo{}, fmt.Errorf("verified backup published but directory sync failed: %w", err)
	}
	return info, nil
}

func syncPath(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

func Restore(ctx context.Context, db *sql.DB, source string) error {
	if db == nil {
		return fmt.Errorf("database is nil")
	}
	info, err := Inspect(ctx, source)
	if err != nil {
		return err
	}
	if info.Integrity != "ok" {
		return fmt.Errorf("source integrity check failed: %s", info.Integrity)
	}
	return runBackup(ctx, db, source, true)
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

func Inspect(ctx context.Context, path string) (FileInfo, error) {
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
	if !opened.Mode().IsRegular() || !os.SameFile(before, opened) {
		return FileInfo{}, errors.Join(fmt.Errorf("database path changed or is not a regular file"), f.Close())
	}
	h := sha256.New()
	size, err := io.Copy(h, contextReader{ctx: ctx, r: f})
	closeErr := f.Close()
	if err != nil {
		return FileInfo{}, err
	}
	if closeErr != nil {
		return FileInfo{}, closeErr
	}

	u := &url.URL{Scheme: "file", Path: filepath.ToSlash(abs)}
	q := u.Query()
	q.Set("mode", "ro")
	q.Set("_busy_timeout", "5000")
	u.RawQuery = q.Encode()
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return FileInfo{}, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	defer db.Close()
	var integrity string
	if err := db.QueryRowContext(ctx, "PRAGMA integrity_check;").Scan(&integrity); err != nil {
		return FileInfo{}, err
	}
	var schemaVersion int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version;").Scan(&schemaVersion); err != nil {
		return FileInfo{}, err
	}
	return FileInfo{
		Integrity:     integrity,
		SchemaVersion: schemaVersion,
		SizeBytes:     size,
		SHA256:        hex.EncodeToString(h.Sum(nil)),
	}, nil
}
