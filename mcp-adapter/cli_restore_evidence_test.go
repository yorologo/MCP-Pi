package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"mcp-gateway-adapter/internal/registry"
	"mcp-gateway-adapter/internal/sqliteutil"
)

func TestCLIRestoreRejectsSourceChangedAfterPreflight(t *testing.T) {
	for _, when := range []int{1, 2} {
		t.Run(map[int]string{1: "first-quiescence", 2: "after-pre-restore-backup"}[when], func(t *testing.T) {
			dir := t.TempDir()
			ctx := context.Background()
			source, other, target := filepath.Join(dir, "source.db"), filepath.Join(dir, "other.db"), filepath.Join(dir, "target.db")
			for _, v := range []struct{ path, value string }{{source, "intended"}, {other, "wrong"}, {target, "original"}} {
				if err := registry.MigratePath(ctx, v.path); err != nil {
					t.Fatal(err)
				}
				db, err := sqliteutil.OpenRaw(ctx, v.path, false)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := db.Exec("CREATE TABLE restore_fixture(v TEXT); INSERT INTO restore_fixture VALUES (?)", v.value); err != nil {
					db.Close()
					t.Fatal(err)
				}
				if err := db.Close(); err != nil {
					t.Fatal(err)
				}
			}
			calls := 0
			rc := cmdRestoreWithQuiescence([]string{"-db", target, source}, func(context.Context) error {
				calls++
				if calls == when {
					if err := os.Rename(source, source+".original"); err != nil {
						t.Fatal(err)
					}
					if err := os.Rename(other, source); err != nil {
						t.Fatal(err)
					}
				}
				return nil
			})
			if calls < when {
				t.Fatalf("did not exercise source change: calls=%d", calls)
			}
			if rc == 0 {
				t.Error("restore accepted a different valid source after preflight")
			}
			db, err := sqliteutil.OpenRaw(ctx, target, false)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			var got string
			if err := db.QueryRow("SELECT v FROM restore_fixture").Scan(&got); err != nil || got != "original" {
				t.Errorf("target changed despite mismatched source: value=%q err=%v", got, err)
			}
		})
	}
}
