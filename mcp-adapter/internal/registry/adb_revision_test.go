package registry

import (
	"context"
	"sync"
	"testing"
)

func TestADBConfigurationRevisionConcurrentStores(t *testing.T) {
	store := newSecurityTestStore(t)
	ctx := context.Background()
	var seq int
	var name, path string
	if err := store.DB().QueryRow("PRAGMA database_list").Scan(&seq, &name, &path); err != nil {
		t.Fatal(err)
	}
	other, err := OpenStore(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	target := Target{ID: "phone", Platform: AndroidADBPlatform, User: "shell", PrivilegePolicy: "never", Enabled: true}
	if err := store.AddTarget(ctx, target); err != nil {
		t.Fatal(err)
	}
	rev := adbTestRevision(t, store, ctx, target.ID)
	const a = "adb-FixtureA._adb-tls-connect._tcp"
	const b = "adb-FixtureB._adb-tls-connect._tcp"
	start := make(chan struct{})
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for i, s := range []*Store{store, other} {
		wg.Add(1)
		go func(i int, s *Store) {
			defer wg.Done()
			<-start
			results <- s.ConfigureADBAudited(ctx, target.ID, []string{a, b}[i], false, rev, Activity{Actor: "operator", Action: "fixture_adb_revision", Success: true})
		}(i, s)
	}
	close(start)
	wg.Wait()
	close(results)
	success, conflict := 0, 0
	for err := range results {
		switch {
		case err == nil:
			success++
		case ErrorCode(err) == "TARGET_CONFIG_CONFLICT":
			conflict++
		default:
			t.Fatalf("unexpected result: %v", err)
		}
	}
	current, err := store.GetTargetRecord(ctx, target.ID, true)
	if err != nil || current.ADBEnabled || (current.ADBSerial != a && current.ADBSerial != b) {
		t.Fatalf("unexpected registration: %+v %v", current, err)
	}
	var n int
	if err := store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='fixture_adb_revision'").Scan(&n); err != nil || n != 1 || success != 1 || conflict != 1 {
		t.Fatalf("audit=%d success=%d conflict=%d err=%v", n, success, conflict, err)
	}
	if err := other.ConfigureADBAudited(ctx, target.ID, current.ADBSerial, true, rev, Activity{Actor: "operator", Action: "fixture_adb_revision", Success: true}); ErrorCode(err) != "TARGET_CONFIG_CONFLICT" {
		t.Fatalf("stale enable: %v", err)
	}
}
