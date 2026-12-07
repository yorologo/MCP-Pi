package registry

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRetentionCutoffAndAuditAtomicity(t *testing.T) {
	store, ctx := seededStore(t)
	if err := store.SetSetting(ctx, "activity_retention", "100"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().ExecContext(ctx, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<150) INSERT INTO activity(action) SELECT 'test' FROM n`); err != nil {
		t.Fatal(err)
	}
	cutoff, err := store.ActivityHighWatermark(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().ExecContext(ctx, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<120) INSERT INTO activity(action) SELECT 'new' FROM n`); err != nil {
		t.Fatal(err)
	}
	hash := strings.Repeat("a", 64)
	if _, err := store.DB().ExecContext(ctx, `CREATE TRIGGER reject_prune BEFORE INSERT ON activity WHEN NEW.action='ACTIVITY_PRUNE' BEGIN SELECT RAISE(ABORT,'audit unavailable'); END;`); err != nil {
		t.Fatal(err)
	}
	if n, err := store.PruneBackedUpActivity(ctx, cutoff, "test", hash); err == nil || n != 0 {
		t.Fatalf("audit failure n=%d err=%v", n, err)
	}
	if n, err := store.GetActivityCount(ctx); err != nil || n != 270 {
		t.Fatalf("rollback count=%d err=%v", n, err)
	}
	if _, err := store.DB().ExecContext(ctx, "DROP TRIGGER reject_prune"); err != nil {
		t.Fatal(err)
	}
	if err := store.SetSetting(ctx, "activity_retention", "bad"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PruneBackedUpActivity(ctx, cutoff, "test", hash); err == nil {
		t.Fatal("invalid retention accepted")
	}
	if err := store.SetSetting(ctx, "activity_retention", "100"); err != nil {
		t.Fatal(err)
	}
	if n, err := store.PruneBackedUpActivity(ctx, cutoff, "test", hash); err != nil || n != 150 {
		t.Fatalf("prune count=%d err=%v", n, err)
	}
	var fresh, audits int
	if err := store.DB().QueryRowContext(ctx, "SELECT COUNT(*) FROM activity WHERE action='new'").Scan(&fresh); err != nil || fresh != 120 {
		t.Fatalf("fresh=%d err=%v", fresh, err)
	}
	if err := store.DB().QueryRowContext(ctx, "SELECT COUNT(*) FROM activity WHERE action='ACTIVITY_PRUNE'").Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("audit=%d err=%v", audits, err)
	}
}

func TestListTargetsPreservesEmptyAndDisabled(t *testing.T) {
	store, ctx := seededStore(t)
	if _, err := store.DB().ExecContext(ctx, `INSERT INTO targets(id,display_name,platform,host,port,user,privilege_policy,enabled) VALUES ('a','Empty','linux','127.0.0.1',22,'user','never',0)`); err != nil {
		t.Fatal(err)
	}
	out, err := store.ListTargets(ctx)
	if err != nil || len(out) != 2 || out[0].ID != "a" || out[0].Enabled || out[0].ProjectCount != 0 || out[1].ProjectCount != 2 {
		t.Fatalf("list=%+v err=%v", out, err)
	}
}

func BenchmarkHealthSnapshot(b *testing.B) {
	ctx := context.Background()
	path := filepath.Join(b.TempDir(), "bench.db")
	if err := MigratePath(ctx, path); err != nil {
		b.Fatal(err)
	}
	store, err := OpenStore(ctx, path)
	if err != nil {
		b.Fatal(err)
	}
	defer store.Close()
	for _, mode := range []string{"four_queries", "snapshot"} {
		b.Run(mode, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if mode == "snapshot" {
					if _, _, _, _, err := store.HealthSnapshot(ctx); err != nil {
						b.Fatal(err)
					}
				} else {
					if _, err := store.GetRequiredBoolSetting(ctx, "gateway_enabled"); err != nil {
						b.Fatal(err)
					}
					if _, err := store.GetSetting(ctx, "writes_enabled", "false"); err != nil {
						b.Fatal(err)
					}
					if _, err := store.GetSetting(ctx, "shell_enabled", "false"); err != nil {
						b.Fatal(err)
					}
					if _, err := store.TargetCount(ctx); err != nil {
						b.Fatal(err)
					}
				}
			}
		})
	}
}

func BenchmarkListTargets(b *testing.B) {
	ctx := context.Background()
	path := filepath.Join(b.TempDir(), "bench.db")
	if err := MigratePath(ctx, path); err != nil {
		b.Fatal(err)
	}
	store, err := OpenStore(ctx, path)
	if err != nil {
		b.Fatal(err)
	}
	defer store.Close()
	for i := 0; i < 6; i++ {
		id := fmt.Sprintf("target-%d", i)
		if _, err := store.DB().ExecContext(ctx, "INSERT INTO targets(id,display_name,platform,host,port,user,privilege_policy,enabled) VALUES (?,?,'linux','127.0.0.1',22,'user','never',1)", id, id); err != nil {
			b.Fatal(err)
		}
		for j := 0; j < 5; j++ {
			if _, err := store.DB().ExecContext(ctx, "INSERT INTO projects(id,target_id,display_name,root,read_enabled,write_enabled,enabled) VALUES (?,?,?,'/srv/project',1,0,1)", fmt.Sprint(j), id, fmt.Sprint(j)); err != nil {
				b.Fatal(err)
			}
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if out, err := store.ListTargets(ctx); err != nil || len(out) != 6 {
			b.Fatalf("targets=%d err=%v", len(out), err)
		}
	}
}

func TestConcurrentRegistryConnections(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	path := filepath.Join(t.TempDir(), "concurrent.db")
	if err := MigratePath(ctx, path); err != nil {
		t.Fatal(err)
	}
	const workers = 4
	const operations = 40
	var wg sync.WaitGroup
	errors := make(chan error, workers)
	for n := 0; n < workers; n++ {
		store, err := OpenStore(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func(n int, store *Store) {
			defer wg.Done()
			defer store.Close()
			for i := 0; i < operations; i++ {
				if n < 2 {
					if err := store.RecordActivity(ctx, Activity{Actor: "test", Action: "CONTENTION_TEST", Success: true}); err != nil {
						errors <- err
						return
					}
				} else {
					if _, _, _, _, err := store.HealthSnapshot(ctx); err != nil {
						errors <- err
						return
					}
					if _, err := store.ListTargets(ctx); err != nil {
						errors <- err
						return
					}
				}
			}
		}(n, store)
	}
	wg.Wait()
	close(errors)
	for err := range errors {
		t.Error(err)
	}
	store, err := OpenStore(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if n, err := store.GetActivityCount(ctx); err != nil || n != 2*operations {
		t.Fatalf("audit count=%d err=%v", n, err)
	}
}
