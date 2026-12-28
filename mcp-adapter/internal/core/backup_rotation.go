package core

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const installerBackupPrefix = "gateway-pre-install-"
const rollbackPointerLimit = 4096

// An unreadable, malformed or transitional rollback set is not evidence that
// no snapshot needs protection. The caller only prunes installer snapshots
// after this check, and retains the rest of routine maintenance on failure.
func currentRollbackBackup(ctx context.Context, backupsDir, dataDir string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		return "", errors.New("cannot inspect installer rollback state directory")
	}
	const stateName = "install-unit-backup"
	present := false
	for _, entry := range entries {
		name := entry.Name()
		if name == stateName+".previous" || strings.HasPrefix(name, stateName+".next.") {
			return "", errors.New("installer rollback state is staged or interrupted")
		}
		if name == stateName {
			if !entry.IsDir() {
				return "", errors.New("installer rollback state is not a regular directory")
			}
			present = true
		}
	}
	if !present {
		// No active or transitional installer set exists.
		return "", nil
	}
	state := filepath.Join(dataDir, stateName)
	beforeState, err := os.Lstat(state)
	if err != nil || !beforeState.IsDir() {
		return "", errors.New("installer rollback state changed during observation")
	}
	absent, absentErr := os.Lstat(filepath.Join(state, "registry.absent"))
	pointer := filepath.Join(state, "registry-backup.path")
	before, pointerErr := os.Lstat(pointer)
	if (absentErr != nil && !os.IsNotExist(absentErr)) || (pointerErr != nil && !os.IsNotExist(pointerErr)) {
		return "", errors.New("cannot read installer Registry rollback metadata")
	}
	if absentErr == nil {
		if pointerErr == nil || !absent.Mode().IsRegular() || absent.Size() != 0 {
			return "", errors.New("installer Registry rollback metadata is conflicting or malformed")
		}
		if !unchangedRollbackDirectory(state, beforeState) {
			return "", errors.New("installer rollback state changed during observation")
		}
		return "", nil
	}
	if pointerErr != nil || !before.Mode().IsRegular() || before.Size() <= 0 || before.Size() > rollbackPointerLimit {
		return "", errors.New("installer Registry rollback pointer is missing or malformed")
	}
	f, err := openObservedRegularFile(pointer, before)
	if err != nil {
		return "", errors.New("cannot open installer Registry rollback pointer")
	}
	data, readErr := io.ReadAll(io.LimitReader(deploymentContextReader{ctx: ctx, reader: f}, rollbackPointerLimit+1))
	verifyErr := verifyObservedRegularFile(pointer, f, before)
	closeErr := f.Close()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	current, statErr := os.Lstat(pointer)
	if readErr != nil || verifyErr != nil || closeErr != nil || statErr != nil || !sameObservedFile(before, current) ||
		int64(len(data)) != before.Size() || !unchangedRollbackDirectory(state, beforeState) {
		return "", errors.New("installer Registry rollback pointer changed or could not be read")
	}
	// Installer writes one absolute snapshot path followed by a newline.
	candidate := strings.TrimSuffix(string(data), "\n")
	backupRoot, err := filepath.Abs(backupsDir)
	if err != nil || strings.ContainsAny(candidate, "\r\n\x00") || !filepath.IsAbs(candidate) ||
		candidate != filepath.Clean(candidate) || filepath.Dir(candidate) != backupRoot ||
		!strings.HasPrefix(filepath.Base(candidate), installerBackupPrefix) ||
		!strings.HasSuffix(candidate, ".db") {
		return "", errors.New("installer Registry rollback pointer is outside the managed snapshot class")
	}
	info, err := os.Lstat(candidate)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 {
		return "", errors.New("referenced installer Registry snapshot is missing or not a regular file")
	}
	return candidate, nil
}

func unchangedRollbackDirectory(path string, before os.FileInfo) bool {
	after, err := os.Lstat(path)
	return err == nil && before != nil && before.IsDir() && after.IsDir() &&
		sameObservedMetadata(before, after)
}

// Observe regular files once before sorting, and confirm their identity before
// removal. Sorting must not follow symlinks or silently use failed stat data.
func pruneManagedBackups(ctx context.Context, files []string, keep int, protected string, extraProtected ...string) (int, error) {
	return pruneManagedBackupsChecked(ctx, files, keep, protected, nil, extraProtected...)
}

func pruneManagedBackupsChecked(ctx context.Context, files []string, keep int, protected string, checkCurrent func(context.Context) error, extraProtected ...string) (int, error) {
	if len(files) <= keep {
		return 0, ctx.Err()
	}
	type candidate struct {
		path string
		info os.FileInfo
	}
	observed := make([]candidate, 0, len(files))
	for _, path := range files {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		path, err := filepath.Abs(path)
		if err != nil {
			return 0, err
		}
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			return 0, errors.New("managed backup is missing or not a regular file")
		}
		observed = append(observed, candidate{path, info})
	}
	extra := make(map[string]bool, len(extraProtected))
	for _, path := range extraProtected {
		abs, err := filepath.Abs(path)
		if err != nil {
			return 0, err
		}
		extra[abs] = true
	}
	sort.Slice(observed, func(i, j int) bool {
		a, b := observed[i], observed[j]
		if a.info.ModTime().Equal(b.info.ModTime()) {
			return a.path < b.path
		}
		return a.info.ModTime().After(b.info.ModTime())
	})

	kept, pruned := 0, 0
	for _, item := range observed {
		if err := ctx.Err(); err != nil {
			return pruned, err
		}
		if item.path == protected {
			continue
		}
		if kept < keep {
			kept++
			continue
		}
		if extra[item.path] {
			continue
		}
		if checkCurrent != nil {
			if err := checkCurrent(ctx); err != nil {
				return pruned, err
			}
		}
		current, err := os.Lstat(item.path)
		if err != nil || !sameObservedFile(item.info, current) {
			return pruned, errors.New("managed backup changed during rotation")
		}
		if err := os.Remove(item.path); err != nil {
			return pruned, err
		}
		pruned++
	}
	return pruned, nil
}
