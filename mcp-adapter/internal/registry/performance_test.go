package registry

import (
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"mcp-gateway-adapter/internal/sqliteutil"
)

// SQL-only fixtures isolate batch semantics from filesystem verification.
func allowFixturePrune(context.Context) error { return nil }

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
	if n, err := store.PruneBackedUpActivity(ctx, cutoff, "test", hash, allowFixturePrune); err == nil || n != 0 {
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
	if _, err := store.PruneBackedUpActivity(ctx, cutoff, "test", hash, allowFixturePrune); err == nil {
		t.Fatal("invalid retention accepted")
	}
	if err := store.SetSetting(ctx, "activity_retention", "100"); err != nil {
		t.Fatal(err)
	}
	if n, err := store.PruneBackedUpActivity(ctx, cutoff, "test", hash, allowFixturePrune); err != nil || n != 150 {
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

// A reserved writer can coexist with readers in DELETE journal mode.
// Retention must wait before taking its own read snapshot, not deadlock
// while upgrading a shared read lock to a reserved write lock.
func TestRetentionWaitsForReservedWriter(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	path := filepath.Join(t.TempDir(), "retention.db")
	if err := MigratePath(ctx, path); err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	other, err := OpenStore(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := store.SetSetting(ctx, "activity_retention", "100"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().ExecContext(ctx, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<150) INSERT INTO activity(action) SELECT 'seed' FROM n`); err != nil {
		t.Fatal(err)
	}
	cutoff, err := store.ActivityHighWatermark(ctx)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := other.DB().Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	defer conn.ExecContext(context.Background(), "ROLLBACK")
	if _, err := conn.ExecContext(ctx, "INSERT INTO activity(action) VALUES ('concurrent')"); err != nil {
		t.Fatal(err)
	}
	released := make(chan error, 1)
	go func() { time.Sleep(200 * time.Millisecond); _, err := conn.ExecContext(ctx, "COMMIT"); released <- err }()
	n, pruneErr := store.PruneBackedUpActivity(ctx, cutoff, "test", strings.Repeat("a", 64), allowFixturePrune)
	if err := <-released; err != nil {
		t.Fatal(err)
	}
	if pruneErr != nil || n != 51 {
		t.Fatalf("prune=%d err=%v; expected wait and 51 backed-up rows removed", n, pruneErr)
	}
	var fresh, audits int
	if err := store.DB().QueryRowContext(ctx, "SELECT COUNT(*) FROM activity WHERE action='concurrent'").Scan(&fresh); err != nil || fresh != 1 {
		t.Fatalf("fresh=%d err=%v", fresh, err)
	}
	if err := store.DB().QueryRowContext(ctx, "SELECT COUNT(*) FROM activity WHERE action='ACTIVITY_PRUNE'").Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("audit=%d err=%v", audits, err)
	}
}

// Match the observed backlog without copying or modifying production data.
func TestLargeBackedUpRetention(t *testing.T) {
	testBackedUpRetentionAtScale(t, 50440, 5000)
}

func TestModerateBackedUpRetention(t *testing.T) {
	testBackedUpRetentionAtScale(t, 10000, 5000)
}

func testBackedUpRetentionAtScale(t *testing.T, rows, keep int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	setupStarted := time.Now()
	path := filepath.Join(t.TempDir(), "registry.db")
	if err := MigratePath(ctx, path); err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.SetSetting(ctx, "activity_retention", fmt.Sprint(keep)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().ExecContext(ctx, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?) INSERT INTO activity(action,detail) SELECT 'seed', hex(zeroblob(200)) FROM n`, rows); err != nil {
		t.Fatal(err)
	}
	cutoff, err := store.ActivityHighWatermark(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("fixture_ms=%d", time.Since(setupStarted).Milliseconds())
	// Fixture creation is not part of the maintenance budget.
	ctx, stopOperation := context.WithTimeout(context.Background(), 60*time.Second)
	defer stopOperation()
	started := time.Now()
	backupPath := filepath.Join(t.TempDir(), "verified.db")
	info, err := sqliteutil.Backup(ctx, store.DB(), backupPath)
	if err != nil || info.Integrity != "ok" {
		t.Fatalf("backup integrity=%s err=%v", info.Integrity, err)
	}
	t.Logf("backup_ms=%d", time.Since(started).Milliseconds())
	verifiedAt := time.Now()
	snapshot, err := OpenReadOnlyStore(ctx, backupPath)
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()
	var preserved int
	if err := snapshot.DB().QueryRowContext(ctx, "SELECT COUNT(*) FROM activity WHERE action='seed'").Scan(&preserved); err != nil || preserved != rows {
		t.Fatalf("backup rows=%d err=%v", preserved, err)
	}
	if _, err := snapshot.DB().ExecContext(ctx, "DELETE FROM activity"); err == nil {
		t.Fatal("read-only backup permitted write")
	}
	t.Logf("snapshot_validation_ms=%d", time.Since(verifiedAt).Milliseconds())
	pruneAt := time.Now()
	n, err := store.PruneBackedUpActivity(ctx, cutoff, "lab", info.SHA256, allowFixturePrune)
	t.Logf("prune_ms=%d", time.Since(pruneAt).Milliseconds())
	if err != nil || n < int64(rows-keep) {
		t.Fatalf("pruned=%d err=%v", n, err)
	}
	live, err := store.GetActivityCount(ctx)
	var audits int
	if err := store.DB().QueryRowContext(ctx, "SELECT COUNT(*) FROM activity WHERE action='ACTIVITY_PRUNE'").Scan(&audits); err != nil || audits < 2 {
		t.Fatalf("batch audits=%d err=%v", audits, err)
	}
	if err != nil || int64(live) != int64(rows)-n+int64(audits) || live != keep+1 {
		t.Fatalf("live=%d err=%v", live, err)
	}
	var free int
	if err := store.DB().QueryRowContext(ctx, "PRAGMA freelist_count").Scan(&free); err != nil || free == 0 {
		t.Fatalf("reusable pages=%d err=%v", free, err)
	}
	t.Logf("backup_seed=%d pruned=%d live=%d reusable_pages=%d elapsed_ms=%d", preserved, n, live, free, time.Since(started).Milliseconds())
}

func TestRetentionUsesRowCountNotConsecutiveIDs(t *testing.T) {
	store, ctx := seededStore(t)
	if err := store.SetSetting(ctx, "activity_retention", "100"); err != nil {
		t.Fatal(err)
	}
	hash := strings.Repeat("a", 64)
	if _, err := store.DB().ExecContext(ctx, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<99) INSERT INTO activity(id,action) SELECT i*10,'seed' FROM n`); err != nil {
		t.Fatal(err)
	}
	if n, err := store.PruneBackedUpActivity(ctx, 990, "test", hash, allowFixturePrune); err != nil || n != 0 {
		t.Fatalf("below retention pruned=%d err=%v", n, err)
	}
	if _, err := store.DB().ExecContext(ctx, `INSERT INTO activity(id,action) VALUES (1000,'seed'),(2000,'new'),(3000,'new')`); err != nil {
		t.Fatal(err)
	}
	if n, err := store.PruneBackedUpActivity(ctx, 1000, "test", hash, allowFixturePrune); err != nil || n != 2 {
		t.Fatalf("sparse IDs pruned=%d err=%v", n, err)
	}
	var low, fresh int
	if err := store.DB().QueryRowContext(ctx, "SELECT MIN(id) FROM activity").Scan(&low); err != nil || low != 30 {
		t.Fatalf("oldest kept=%d err=%v", low, err)
	}
	if err := store.DB().QueryRowContext(ctx, "SELECT COUNT(*) FROM activity WHERE action='new'").Scan(&fresh); err != nil || fresh != 2 {
		t.Fatalf("new rows=%d err=%v", fresh, err)
	}
}

func TestRetentionPartialProgressIsAudited(t *testing.T) {
	store, ctx := seededStore(t)
	if err := store.SetSetting(ctx, "activity_retention", "100"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().ExecContext(ctx, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<2500) INSERT INTO activity(action) SELECT 'seed' FROM n`); err != nil {
		t.Fatal(err)
	}
	cutoff, err := store.ActivityHighWatermark(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().ExecContext(ctx, `CREATE TRIGGER reject_second_prune BEFORE INSERT ON activity WHEN NEW.action='ACTIVITY_PRUNE' AND EXISTS (SELECT 1 FROM activity WHERE action='ACTIVITY_PRUNE') BEGIN SELECT RAISE(ABORT,'audit unavailable'); END;`); err != nil {
		t.Fatal(err)
	}
	hash := strings.Repeat("a", 64)
	n, err := store.PruneBackedUpActivity(ctx, cutoff, "test", hash, allowFixturePrune)
	if err == nil || n != activityPruneBatchSize {
		t.Fatalf("partial count=%d err=%v", n, err)
	}
	var seeds, audits int
	if err := store.DB().QueryRowContext(ctx, "SELECT COUNT(*) FROM activity WHERE action='seed'").Scan(&seeds); err != nil || seeds != 1500 {
		t.Fatalf("seed count=%d err=%v", seeds, err)
	}
	if err := store.DB().QueryRowContext(ctx, "SELECT COUNT(*) FROM activity WHERE action='ACTIVITY_PRUNE'").Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("audit count=%d err=%v", audits, err)
	}
	if _, err := store.DB().ExecContext(ctx, "DROP TRIGGER reject_second_prune"); err != nil {
		t.Fatal(err)
	}
	n, err = store.PruneBackedUpActivity(ctx, cutoff, "test", hash, allowFixturePrune)
	if err != nil || n < 1400 {
		t.Fatalf("resume count=%d err=%v", n, err)
	}
	if live, err := store.GetActivityCount(ctx); err != nil || live > 101 {
		t.Fatalf("live=%d err=%v", live, err)
	}
}

func TestRetentionRechecksPolicyBetweenBatches(t *testing.T) {
	store, ctx := seededStore(t)
	if err := store.SetSetting(ctx, "activity_retention", "100"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().ExecContext(ctx, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<2500) INSERT INTO activity(action) SELECT 'seed' FROM n`); err != nil {
		t.Fatal(err)
	}
	cutoff, err := store.ActivityHighWatermark(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().ExecContext(ctx, `CREATE TRIGGER retention_change AFTER INSERT ON activity WHEN NEW.action='ACTIVITY_PRUNE' BEGIN UPDATE settings SET value='2500' WHERE key='activity_retention'; END;`); err != nil {
		t.Fatal(err)
	}
	n, err := store.PruneBackedUpActivity(ctx, cutoff, "test", strings.Repeat("a", 64), allowFixturePrune)
	if err != nil || n != activityPruneBatchSize {
		t.Fatalf("pruned=%d err=%v", n, err)
	}
	if live, err := store.GetActivityCount(ctx); err != nil || live != 1501 {
		t.Fatalf("live=%d err=%v", live, err)
	}
}

func TestClientCountsPreserveEnrollmentAndRejectInvalidFlags(t *testing.T) {
	store, ctx := seededStore(t)
	if _, err := store.DB().ExecContext(ctx, `INSERT INTO ai_clients(id,display_name,enabled) VALUES ('off','Off',0),('nonzero','Nonzero',2)`); err != nil {
		t.Fatal(err)
	}
	if total, enabled, err := store.ClientCounts(ctx); err != nil || total != 3 || enabled != 2 {
		t.Fatalf("counts=%d/%d err=%v", total, enabled, err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if total, enabled, err := store.ClientCounts(cancelled); err == nil || total != 0 || enabled != 0 {
		t.Fatalf("cancelled counts=%d/%d err=%v", total, enabled, err)
	}
	for _, value := range []any{"bad", 1.5} {
		if _, err := store.DB().ExecContext(ctx, "UPDATE ai_clients SET enabled=? WHERE id='off'", value); err != nil {
			t.Fatal(err)
		}
		if total, enabled, err := store.ClientCounts(ctx); err == nil || total != 0 || enabled != 0 {
			t.Errorf("invalid flag %v: counts=%d/%d err=%v", value, total, enabled, err)
		}
	}
	if _, err := store.DB().ExecContext(ctx, "UPDATE ai_clients SET enabled=? WHERE id='off'", int64(math.MaxInt64)); err != nil {
		t.Fatal(err)
	}
	total, enabled, err := store.ClientCounts(ctx)
	if int64(math.MaxInt) < int64(math.MaxInt64) {
		if err == nil || total != 0 || enabled != 0 {
			t.Errorf("architecture overflow accepted: %d/%d %v", total, enabled, err)
		}
	} else if err != nil || total != 3 || enabled != 3 {
		t.Errorf("representable nonzero flag rejected: %d/%d %v", total, enabled, err)
	}
	if _, err := store.DB().ExecContext(ctx, "UPDATE ai_clients SET enabled=0 WHERE id='off'"); err != nil {
		t.Fatal(err)
	}
	if total, enabled, err := store.ClientCounts(ctx); err != nil || total != 3 || enabled != 2 {
		t.Fatalf("corrected counts=%d/%d err=%v", total, enabled, err)
	}
}

func BenchmarkDoctorClientInventory(b *testing.B) {
	store, ctx := seededStore(b)
	notes := strings.Repeat("fixture ", 1024)
	for i := 0; i < 128; i++ {
		id := fmt.Sprintf("fixture-%03d", i)
		if _, err := store.DB().ExecContext(ctx, "INSERT INTO ai_clients(id,display_name,enabled,notes) VALUES (?,?,?,?)", id, id, i%2, notes); err != nil {
			b.Fatal(err)
		}
	}
	b.Run("full_list", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			clients, err := store.ListClients(ctx)
			if err != nil || len(clients) != 129 {
				b.Fatalf("clients=%d err=%v", len(clients), err)
			}
		}
	})
	b.Run("counts", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			total, enabled, err := store.ClientCounts(ctx)
			if err != nil || total != 129 || enabled != 65 {
				b.Fatalf("counts=%d/%d err=%v", total, enabled, err)
			}
		}
	})
}

func TestRetentionBackupReceiptLossRollsBackBatch(t *testing.T) {
	for _, failCheck := range []int{1, 2, 3, 4} {
		t.Run(fmt.Sprint(failCheck), func(t *testing.T) {
			store, ctx := seededStore(t)
			if err := store.SetSetting(ctx, "activity_retention", "100"); err != nil {
				t.Fatal(err)
			}
			if _, err := store.DB().Exec("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<2500) INSERT INTO activity(action) SELECT 'seed' FROM n"); err != nil {
				t.Fatal(err)
			}
			cutoff, err := store.ActivityHighWatermark(ctx)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "verified.db")
			info, err := sqliteutil.Backup(ctx, store.DB(), path)
			if err != nil {
				t.Fatal(err)
			}
			guard, err := sqliteutil.VerifyBackupReceipt(ctx, path, info.SHA256, info.SizeBytes)
			if err != nil {
				t.Fatal(err)
			}
			checks := 0
			verify := func(ctx context.Context) error {
				checks++
				if checks == failCheck {
					// Synthetic disappearance by creating an unverified sidecar.
					if err := os.WriteFile(path+"-wal", []byte("fixture"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				return guard.Recheck(ctx)
			}
			count, err := store.PruneBackedUpActivity(ctx, cutoff, "test", info.SHA256, verify)
			want := int64(0)
			wantAudit := 0
			if failCheck > 2 {
				want = 1000
				wantAudit = 1
			}
			if err == nil || count != want {
				t.Fatalf("pruned=%d error=%v want=%d", count, err, want)
			}
			var remaining, audit int
			if err = store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='seed'").Scan(&remaining); err != nil || remaining != 2500-int(want) {
				t.Fatalf("remaining=%d err=%v", remaining, err)
			}
			if err = store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='ACTIVITY_PRUNE'").Scan(&audit); err != nil || audit != wantAudit {
				t.Fatalf("audit count=%d err=%v", audit, err)
			}
		})
	}
}
