package admin

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConnectionPrerequisitesDoNotReadOrExposeCredentials(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tunnel-mcp.token")
	if privateConfigState(path) != "Missing" {
		t.Fatal("missing file not detected")
	}
	if err := os.WriteFile(path, []byte("fixture-private-content"), 0600); err != nil {
		t.Fatal(err)
	}
	if privateConfigState(path) != "Present; contents not verified" {
		t.Fatal("valid file metadata not detected")
	}
	if err := os.Symlink(path, filepath.Join(dir, "cloudflared.token")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "gemini-mcp.token"), []byte(""), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tunnel.env"), []byte("fixture-private-env"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "tunnel.env"), 0644); err != nil {
		t.Fatal(err)
	}
	rows := connectionPrerequisites(context.Background(), dir)
	raw, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "fixture-private-content") || strings.Contains(string(raw), "fixture-private-env") {
		t.Fatal("credential contents exposed")
	}
	for _, row := range rows[1:4] {
		if row.State != "Invalid private file metadata" {
			t.Fatalf("unsafe metadata accepted %+v", row)
		}
	}
}
