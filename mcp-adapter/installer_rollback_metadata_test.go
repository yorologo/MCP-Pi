package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func installerExcerpt(t *testing.T, start, end string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(data), start)
	if !ok {
		t.Fatalf("installer section missing: %q", start)
	}
	piece, _, ok := strings.Cut(rest, end)
	if !ok {
		t.Fatalf("installer section not terminated: %q", end)
	}
	return start + piece
}

func installerOwnershipShim(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "chown.log")
	shim := filepath.Join(dir, "chown")
	if err := os.WriteFile(shim, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" >> \"$OWNERSHIP_LOG\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	return dir + string(os.PathListSeparator) + os.Getenv("PATH"), log
}

func TestInstallerPublishesOnlyReadOnlyRegistryRollbackMetadata(t *testing.T) {
	function := installerExcerpt(t, "publish_rollback_registry_metadata() {", "\npromote_rollback_set()")
	for _, metadata := range []string{"registry-backup.path", "registry.absent"} {
		t.Run(metadata, func(t *testing.T) {
			path, log := installerOwnershipShim(t)
			state := filepath.Join(t.TempDir(), "rollback")
			if err := os.Mkdir(state, 0700); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(state, metadata)
			other := filepath.Join(state, "unit.conf")
			for _, name := range []string{file, other} {
				if err := os.WriteFile(name, []byte("fixture"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("sh", "-eu", "-c", function+"\nSERVICE_GROUP=fixture-group\npublish_rollback_registry_metadata \"$1\" \"$2\"", "fixture", state, metadata)
			cmd.Env = append(os.Environ(), "PATH="+path, "OWNERSHIP_LOG="+log)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("metadata permission helper: %v %s", err, out)
			}
			for name, mode := range map[string]os.FileMode{state: 0710, file: 0640, other: 0600} {
				info, err := os.Stat(name)
				if err != nil || info.Mode().Perm() != mode {
					t.Errorf("mode for %s is %v, expected %o (%v)", name, info, mode, err)
				}
			}
			data, err := os.ReadFile(log)
			if err != nil || string(data) != "root:fixture-group\n"+state+"\n"+file+"\n" {
				t.Errorf("ownership command must target only root-owned rollback state and registry metadata: %q %v", data, err)
			}
		})
	}
}

func TestInstallerServiceOwnershipExcludesRollbackSets(t *testing.T) {
	block := installerExcerpt(t, "# Do not make existing installer-owned rollback metadata writable by", "\nSTAGE=")
	path, log := installerOwnershipShim(t)
	root := t.TempDir()
	data := filepath.Join(root, "data")
	config := filepath.Join(root, "config")
	for _, name := range []string{config, filepath.Join(data, "backups"), filepath.Join(data, "install-unit-backup"), filepath.Join(data, "install-unit-backup.previous"), filepath.Join(data, "install-unit-backup.next.fixture")} {
		if err := os.MkdirAll(name, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(name, "fixture"), []byte("test"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("sh", "-eu", "-c", block)
	cmd.Env = append(os.Environ(), "PATH="+path, "OWNERSHIP_LOG="+log, "DATA_DIR="+data, "CONFIG_DIR="+config, "UNIT_BACKUP="+filepath.Join(data, "install-unit-backup"), "UNIT_BACKUP_OLD="+filepath.Join(data, "install-unit-backup.previous"), "SERVICE_USER=fixture-user", "SERVICE_GROUP=fixture-group")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ownership traversal: %v %s", err, out)
	}
	logged, err := os.ReadFile(log)
	if err != nil || strings.Contains(string(logged), "install-unit-backup") || !strings.Contains(string(logged), filepath.Join(data, "backups", "fixture")) || !strings.Contains(string(logged), config) {
		t.Errorf("ownership traversal affected rollback state or missed service data: %q %v", logged, err)
	}
}
