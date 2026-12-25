package core

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestExistingWriteRejectsInconsistentSnapshot(t *testing.T) {
	for _, dry := range []bool{false, true} {
		for _, mode := range []string{"different bytes", "different size"} {
			t.Run(fmt.Sprintf("%v/%s", dry, mode), func(t *testing.T) {
				home := t.TempDir()
				t.Setenv("HOME", home)
				c, f, db := seededMutationCore(t)
				if mode == "different bytes" {
					value := "hello changed!\n"
					f.readOverride = &value
				} else {
					size := int64(999)
					f.probeSizeOverride = &size
				}
				expected := fmt.Sprintf("%x", sha256.Sum256([]byte("hello existing\n")))
				result := c.WriteFile(context.Background(), "fixture", "client", "mock-target", "mock-proj", writeRequest{Path: "existing.txt", Content: "replacement", ExpectedSHA256: expected, DryRun: dry})
				if result.OK || result.Error == nil || result.Error.Code != "WRITE_CONFLICT" || f.writeCalls != 0 {
					t.Errorf("result=%+v writeCalls=%d", result, f.writeCalls)
				}
				if _, err := os.Stat(filepath.Join(home, ".local", "share", "mcp-gateway", "backups")); !os.IsNotExist(err) {
					t.Errorf("inconsistent snapshot created backup dir: %v", err)
				}
				var count int
				if err := db.QueryRow("SELECT COUNT(*) FROM activity WHERE action='WRITE_ATTEMPT' OR action='WRITE'").Scan(&count); err != nil || count != 0 {
					t.Errorf("write audit=%d err=%v", count, err)
				}
			})
		}
	}
}

func TestMutationBackupPublicationAndRetention(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	c, _, _ := seededMutationCore(t)
	dir := filepath.Join(home, ".local", "share", "mcp-gateway", "backups", "mock-target", "mock-proj", "existing.txt")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	manual := filepath.Join(dir, "000-manual.bak")
	if err := os.WriteFile(manual, []byte("operator backup"), 0600); err != nil {
		t.Fatal(err)
	}
	content := "hello existing\n"
	sha := fmt.Sprintf("%x", sha256.Sum256([]byte(content)))
	seen := map[string]bool{}
	var last string
	for i := 0; i < 7; i++ {
		path, err := c.backupExistingMutation(context.Background(), "mock-target", "mock-proj", "existing.txt", sha, content)
		if err != nil {
			t.Fatal(err)
		}
		if seen[path] {
			t.Errorf("backup path reused: %s", filepath.Base(path))
		}
		seen[path] = true
		last = path
		data, err := os.ReadFile(path)
		if err != nil || string(data) != content {
			t.Fatalf("backup bytes=%q err=%v", data, err)
		}
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			t.Fatalf("backup not private regular: %v %v", info, err)
		}
	}
	if data, err := os.ReadFile(manual); err != nil || string(data) != "operator backup" {
		t.Errorf("manual backup changed: %q %v", data, err)
	}
	if _, err := os.Stat(last); err != nil {
		t.Error("newest backup missing", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 6 {
		t.Errorf("expected five managed backups and manual, entries=%v err=%v", entries, err)
	}
}

func TestMutationBackupRefusesUnsafeDirectoryBeforeWrite(t *testing.T) {
	for _, mode := range []string{"linked leaf", "linked ancestor", "public leaf", "file leaf"} {
		t.Run(mode, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			c, f, db := seededMutationCore(t)
			parent := filepath.Join(home, ".local", "share", "mcp-gateway", "backups", "mock-target", "mock-proj")
			leaf := filepath.Join(parent, "existing.txt")
			outside := t.TempDir()
			switch mode {
			case "linked ancestor":
				if err := os.MkdirAll(filepath.Dir(parent), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(outside, parent); err != nil {
					t.Fatal(err)
				}
			default:
				if err := os.MkdirAll(parent, 0700); err != nil {
					t.Fatal(err)
				}
				switch mode {
				case "linked leaf":
					if err := os.Symlink(outside, leaf); err != nil {
						t.Fatal(err)
					}
				case "public leaf":
					if err := os.Mkdir(leaf, 0700); err != nil {
						t.Fatal(err)
					}
					// Create the deliberately unsafe fixture regardless of the runner's umask.
					if err := os.Chmod(leaf, 0755); err != nil {
						t.Fatal(err)
					}
				case "file leaf":
					if err := os.WriteFile(leaf, []byte("untouched"), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			expected := fmt.Sprintf("%x", sha256.Sum256([]byte("hello existing\n")))
			result := c.WriteFile(context.Background(), "fixture", "client", "mock-target", "mock-proj", writeRequest{Path: "existing.txt", Content: "replacement", ExpectedSHA256: expected})
			if result.OK || result.Error == nil || result.Error.Code != "BACKUP_FAILED" || f.writeCalls != 0 {
				t.Fatalf("result=%+v calls=%d", result, f.writeCalls)
			}
			entries, err := os.ReadDir(outside)
			if err != nil || len(entries) != 0 {
				t.Fatalf("outside changed: %v %v", entries, err)
			}
			var count int
			if err := db.QueryRow("SELECT COUNT(*) FROM activity WHERE action='WRITE_ATTEMPT' OR action='WRITE'").Scan(&count); err != nil || count != 0 {
				t.Errorf("write audit=%d err=%v", count, err)
			}
		})
	}
}

func TestExistingWritePublishesVerifiableBackup(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	c, f, db := seededMutationCore(t)
	content := "hello existing\n"
	expected := fmt.Sprintf("%x", sha256.Sum256([]byte(content)))
	preview := c.WriteFile(context.Background(), "preview", "client", "mock-target", "mock-proj", writeRequest{Path: "existing.txt", Content: "replacement", ExpectedSHA256: expected, DryRun: true})
	if !preview.OK || f.writeCalls != 0 || preview.Result.(map[string]any)["current_sha256"] != expected {
		t.Fatalf("preview=%+v calls=%d", preview, f.writeCalls)
	}
	if _, err := os.Stat(filepath.Join(home, ".local")); !os.IsNotExist(err) {
		t.Fatal("dry run wrote local backup")
	}
	result := c.WriteFile(context.Background(), "fixture", "client", "mock-target", "mock-proj", writeRequest{Path: "existing.txt", Content: "replacement", ExpectedSHA256: expected})
	if !result.OK || f.writeCalls != 1 {
		t.Fatalf("result=%+v calls=%d", result, f.writeCalls)
	}
	backup := result.Result.(map[string]any)["backup_path"].(string)
	bytes, err := os.ReadFile(backup)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(bytes)) != expected {
		t.Fatalf("backup mismatch: %v", err)
	}
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM activity WHERE action='WRITE' AND success=1 AND json_extract(detail,'$.backup_path')=?", backup).Scan(&count); err != nil || count != 1 {
		t.Errorf("write audit=%d err=%v", count, err)
	}
}

func TestMutationBackupConcurrentPublicationAndCancellation(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	c, _, _ := seededMutationCore(t)
	content := "fixture"
	expected := fmt.Sprintf("%x", sha256.Sum256([]byte(content)))
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if path, err := c.backupExistingMutation(cancelled, "mock-target", "mock-proj", "existing.txt", expected, content); err == nil || path != "" {
		t.Fatalf("cancelled backup=%s err=%v", path, err)
	}
	if _, err := os.Stat(filepath.Join(home, ".local")); !os.IsNotExist(err) {
		t.Fatal("cancelled backup mutated directory")
	}
	type outcome struct {
		path string
		err  error
	}
	done := make(chan outcome, 4)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			path, err := c.backupExistingMutation(context.Background(), "mock-target", "mock-proj", "existing.txt", expected, content)
			done <- outcome{path, err}
		}()
	}
	wg.Wait()
	close(done)
	seen := map[string]bool{}
	for r := range done {
		if r.err != nil || seen[r.path] {
			t.Fatalf("concurrent backup=%+v", r)
		}
		seen[r.path] = true
		data, err := os.ReadFile(r.path)
		if err != nil || string(data) != content {
			t.Fatalf("concurrent bytes=%q err=%v", data, err)
		}
	}
	if len(seen) != 4 {
		t.Fatalf("published count=%d", len(seen))
	}
}
