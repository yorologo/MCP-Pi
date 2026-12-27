package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"os"
	"syscall"
)

// Preserve the observed identity and metadata even when a writer restores
// mtime after changing contents or directory entries. Linux ctime is not a
// caller-settable file timestamp. This is evidence of an unchanged observation,
// not an atomic lock against a concurrent privileged writer.
func sameObservedMetadata(before, after os.FileInfo) bool {
	if before == nil || after == nil || !os.SameFile(before, after) ||
		before.Mode() != after.Mode() || before.Size() != after.Size() ||
		!before.ModTime().Equal(after.ModTime()) {
		return false
	}
	a, aOK := before.Sys().(*syscall.Stat_t)
	b, bOK := after.Sys().(*syscall.Stat_t)
	return aOK && bOK && a.Ctim == b.Ctim &&
		a.Uid == b.Uid && a.Gid == b.Gid && a.Nlink == b.Nlink
}

// An observation must refer to the same regular file from the initial stat
// through the final path check.
func sameObservedFile(before, after os.FileInfo) bool {
	return before != nil && after != nil && before.Mode().IsRegular() &&
		after.Mode().IsRegular() && sameObservedMetadata(before, after)
}

func openObservedRegularFile(path string, before os.FileInfo) (*os.File, error) {
	if before == nil || !before.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	// A FIFO substituted after stat must not block the observation at open.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	opened, err := f.Stat()
	if err != nil || !sameObservedFile(before, opened) {
		_ = f.Close()
		return nil, errors.New("file changed before observation")
	}
	return f, nil
}

func verifyObservedRegularFile(path string, f *os.File, before os.FileInfo) error {
	opened, err := f.Stat()
	if err != nil || !sameObservedFile(before, opened) {
		return errors.New("file changed during observation")
	}
	current, err := os.Stat(path)
	if err != nil || !sameObservedFile(before, current) {
		return errors.New("path changed during observation")
	}
	return nil
}

// Fingerprinting is read-only and cooperative with the caller's deadline.
// Limit the stream to the observed size plus a sentinel byte to reject
// growth, and never report a partial digest or follow a substituted FIFO.
func fingerprintObservedFile(ctx context.Context, path string, before os.FileInfo) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if before == nil || !before.Mode().IsRegular() || before.Size() <= 0 || before.Size() == math.MaxInt64 {
		return "", errors.New("fingerprint requires a non-empty regular file")
	}
	f, err := openObservedRegularFile(path, before)
	if err != nil {
		return "", err
	}
	hash := sha256.New()
	n, readErr := io.Copy(hash, io.LimitReader(deploymentContextReader{ctx: ctx, reader: f}, before.Size()+1))
	stateErr := verifyObservedRegularFile(path, f, before)
	closeErr := f.Close()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if readErr != nil || n != before.Size() || stateErr != nil || closeErr != nil {
		return "", errors.New("file changed or fingerprint could not be completed")
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
