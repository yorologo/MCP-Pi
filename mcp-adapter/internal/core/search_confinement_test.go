package core

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"mcp-gateway-adapter/internal/remote"
)

func TestInvokeSearchConfinesActualFilesystem(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX local SSH fixture")
	}
	c, _, db := seededRemoteCore(t)
	root := filepath.Join(t.TempDir(), "project")
	outside := filepath.Join(filepath.Dir(root), "outside")
	for _, dir := range []string{root, outside, filepath.Join(root, "sub")} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for path, text := range map[string]string{filepath.Join(root, "sub", "valid.txt"): "fixture needle allowed\n", filepath.Join(outside, "secret.txt"): "fixture needle outside\n"} {
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for name, dest := range map[string]string{"escape": outside, "file-link": filepath.Join(outside, "secret.txt"), "internal": filepath.Join(root, "sub")} {
		if err := os.Symlink(dest, filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec("UPDATE projects SET root=? WHERE target_id='t' AND id='p'; UPDATE targets SET host='127.0.0.1',user='fixture',platform='linux' WHERE id='t'", root); err != nil {
		t.Fatal(err)
	}
	shim := filepath.Join(t.TempDir(), "ssh")
	if err := os.WriteFile(shim, []byte("#!/bin/sh\nfor last; do :; done\nexec sh -c \"$last\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	c = NewWithRemote(c.store, c.config, &remote.SSHTransport{SSHBinary: shim, IdentityFile: "/tmp/fixture-key", DefaultTimeout: time.Second, MaxOutputBytes: 262144})
	for _, tc := range []struct {
		rel, code string
		count     int
	}{{".", "", 1}, {"sub", "", 1}, {"internal", "", 1}, {"escape", "PATH_OUTSIDE_ALLOWED_ROOT", 0}, {"escape/secret.txt", "PATH_OUTSIDE_ALLOWED_ROOT", 0}} {
		t.Run(tc.rel, func(t *testing.T) {
			got := c.Invoke(context.Background(), Invocation{ClientID: "client", RequestID: "fixture-search"}, "search", map[string]any{"target": "t", "project": "p", "pattern": "needle", "relative_path": tc.rel})
			if tc.code != "" {
				if got["ok"] == true {
					t.Errorf("escaped search accepted: %#v", got)
				} else if code, message := invokeError(t, got); code != tc.code || strings.Contains(message, outside) ||
					got["error"].(map[string]any)["recovery"].(map[string]any)["operation_state"] != "not_started" {
					t.Errorf("incorrect denial code=%s want=%s message=%s", code, tc.code, message)
				}
				return
			}
			if got["ok"] != true {
				t.Fatalf("search failed: %#v", got)
			}
			result := got["result"].(map[string]any)
			matches := result["matches"].([]map[string]any)
			if len(matches) != tc.count || strings.Contains(strings.TrimSpace(matches[0]["text"].(string)), "outside") || matches[0]["file"] != "sub/valid.txt" {
				t.Errorf("unexpected matches: %#v", matches)
			}
		})
	}
	// A failed regex must not look like a successful empty search or a successful audit.
	invalid := c.Invoke(context.Background(), Invocation{ClientID: "client", RequestID: "fixture-invalid-regex"}, "search", map[string]any{"target": "t", "project": "p", "pattern": "[fixture-secret", "is_regex": true})
	if invalid["ok"] == true {
		t.Errorf("failed search accepted: %#v", invalid)
	} else if code, _ := invokeError(t, invalid); code != "SSH_FAILED" {
		t.Errorf("invalid regex code=%s", code)
	}
	var good, denied, failed, private int
	if err := db.QueryRow("SELECT count(CASE WHEN success=1 THEN 1 END),count(CASE WHEN success=0 AND error_code='PATH_OUTSIDE_ALLOWED_ROOT' THEN 1 END),count(CASE WHEN success=0 AND error_code='SSH_FAILED' AND detail LIKE '%fixture-invalid-regex%' THEN 1 END),count(CASE WHEN detail LIKE '%needle%' OR detail LIKE '%secret.txt%' OR detail LIKE '%outside%' OR detail LIKE '%fixture-secret%' THEN 1 END) FROM activity WHERE action='SEARCH'").Scan(&good, &denied, &failed, &private); err != nil || good != 3 || denied != 2 || failed != 1 || private != 0 {
		t.Errorf("audit success=%d deny=%d failed=%d private=%d err=%v", good, denied, failed, private, err)
	}
}
