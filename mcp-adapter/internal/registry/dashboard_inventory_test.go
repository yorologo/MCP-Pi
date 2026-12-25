package registry

import (
	"context"
	"fmt"
	"math"
	"strings"
	"testing"
)

func BenchmarkDashboardInventory(b *testing.B) {
	store, ctx := seededStore(b)
	notes := strings.Repeat("fixture ", 1024)
	detail := strings.Repeat("fixture ", 16*1024)
	for i := 0; i < 4; i++ {
		tid := fmt.Sprintf("fixture-%d", i)
		if _, err := store.DB().ExecContext(ctx, "INSERT INTO targets(id,display_name,platform,host,port,user,privilege_policy,enabled) VALUES (?,?,'linux','127.0.0.1',22,'fixture','never',1)", tid, tid); err != nil {
			b.Fatal(err)
		}
		for j := 0; j < 6; j++ {
			pid := fmt.Sprintf("project-%d", j)
			if _, err := store.DB().ExecContext(ctx, "INSERT INTO projects(id,target_id,display_name,root) VALUES (?,?,?,'/srv/fixture')", pid, tid, pid); err != nil {
				b.Fatal(err)
			}
			for k := 0; k < 8; k++ {
				name := fmt.Sprintf("task-%d", k)
				if _, err := store.DB().ExecContext(ctx, "INSERT INTO project_tasks(target_id,project_id,task_name,argv_json) VALUES (?,?,?,'[\"fixture\",\"check\"]')", tid, pid, name); err != nil {
					b.Fatal(err)
				}
			}
		}
	}
	for i := 0; i < 32; i++ {
		id := fmt.Sprintf("fixture-%03d", i)
		if _, err := store.DB().ExecContext(ctx, "INSERT INTO ai_clients(id,display_name,notes) VALUES (?,?,?)", id, id, notes); err != nil {
			b.Fatal(err)
		}
	}
	for i := 0; i < 8; i++ {
		if _, err := store.DB().ExecContext(ctx, "INSERT INTO activity(action,detail) VALUES ('fixture',?)", detail); err != nil {
			b.Fatal(err)
		}
	}
	b.Run("hydrated", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			targets, err := store.ListTargets(ctx)
			if err != nil || len(targets) != 5 {
				b.Fatal(err)
			}
			projects, err := store.ListProjects(ctx, "")
			if err != nil || len(projects) != 26 {
				b.Fatal(err)
			}
			clients, err := store.ListClients(ctx)
			if err != nil || len(clients) != 33 {
				b.Fatal(err)
			}
			events, err := store.ListActivity(ctx, 8, 0, ActivityFilter{})
			if err != nil || len(events) != 8 {
				b.Fatal(err)
			}
		}
	})
	b.Run("inventory_metadata", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			total, enabled, err := store.TargetCounts(ctx)
			if err != nil || total != 5 || enabled != 5 {
				b.Fatalf("target counts=%d/%d err=%v", total, enabled, err)
			}
			projects, err := store.ProjectCount(ctx)
			if err != nil || projects != 26 {
				b.Fatalf("projects=%d err=%v", projects, err)
			}
			clients, _, err := store.ClientCounts(ctx)
			if err != nil || clients != 33 {
				b.Fatalf("clients=%d err=%v", clients, err)
			}
			events, err := store.ListActivityMetadata(ctx, 8, 0, ActivityFilter{})
			if err != nil || len(events) != 8 {
				b.Fatalf("events=%d err=%v", len(events), err)
			}
		}
	})
}

func TestDashboardInventoryCountsAndIndependentErrors(t *testing.T) {
	store, ctx := seededStore(t)
	if _, err := store.DB().ExecContext(ctx, `INSERT INTO targets(id,display_name,platform,host,port,user,privilege_policy,enabled) VALUES ('off','Off','linux','127.0.0.1',22,'fixture','never',0),('nonzero','Nonzero','linux','127.0.0.1',22,'fixture','never',2); UPDATE project_tasks SET argv_json='broken'; UPDATE projects SET enabled=0 WHERE id='z'`); err != nil {
		t.Fatal(err)
	}
	if total, enabled, err := store.TargetCounts(ctx); err != nil || total != 3 || enabled != 2 {
		t.Fatalf("counts=%d/%d err=%v", total, enabled, err)
	}
	if count, err := store.ProjectCount(ctx); err != nil || count != 2 {
		t.Fatalf("projects=%d err=%v", count, err)
	}
	if _, err := store.ListProjects(ctx, ""); err == nil {
		t.Fatal("malformed task must still fail detailed read")
	}
	for _, flag := range []any{"bad", 1.5, int64(math.MaxInt64)} {
		if _, err := store.DB().ExecContext(ctx, "UPDATE targets SET enabled=? WHERE id='off'", flag); err != nil {
			t.Fatal(err)
		}
		total, enabled, err := store.TargetCounts(ctx)
		if flag == int64(math.MaxInt64) && int64(math.MaxInt) == int64(math.MaxInt64) {
			if err != nil || total != 3 || enabled != 3 {
				t.Fatalf("representable flag counts=%d/%d err=%v", total, enabled, err)
			}
		} else if err == nil || total != 0 || enabled != 0 {
			t.Fatalf("invalid flag %v counts=%d/%d err=%v", flag, total, enabled, err)
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if total, enabled, err := store.TargetCounts(cancelled); err == nil || total != 0 || enabled != 0 {
		t.Fatalf("cancelled target=%d/%d err=%v", total, enabled, err)
	}
	if count, err := store.ProjectCount(cancelled); err == nil || count != 0 {
		t.Fatalf("cancelled projects=%d err=%v", count, err)
	}
	if _, err := store.DB().ExecContext(ctx, "UPDATE targets SET enabled=0 WHERE id='off'; ALTER TABLE projects RENAME TO fixture_projects"); err != nil {
		t.Fatal(err)
	}
	if count, err := store.ProjectCount(ctx); err == nil || count != 0 {
		t.Fatalf("missing project table count=%d err=%v", count, err)
	}
	if total, enabled, err := store.TargetCounts(ctx); err != nil || total != 3 || enabled != 2 {
		t.Fatalf("target count depends on projects=%d/%d err=%v", total, enabled, err)
	}
}

func TestActivityMetadataPreservesAuditDetailsInFullRead(t *testing.T) {
	store, ctx := seededStore(t)
	if _, err := store.DB().ExecContext(ctx, `INSERT INTO activity(actor,action,success,detail) VALUES ('fixture','RUN_COMMAND',1,'other'),('fixture','DENY',0,'kept'),('fixture','DENY',0,'newer')`); err != nil {
		t.Fatal(err)
	}
	filter := ActivityFilter{Actor: "fixture", Result: "DENY"}
	full, err := store.ListActivity(ctx, 1, 1, filter)
	if err != nil || len(full) != 1 || full[0].Detail != "kept" {
		t.Fatalf("full=%v err=%v", full, err)
	}
	metadata, err := store.ListActivityMetadata(ctx, 1, 1, filter)
	expected := full[0]
	expected.Detail = ""
	if err != nil || len(metadata) != 1 || metadata[0] != expected {
		t.Fatalf("metadata=%v err=%v expected=%v", metadata, err, expected)
	}
	again, err := store.ListActivity(ctx, 1, 1, filter)
	if err != nil || len(again) != 1 || again[0] != full[0] {
		t.Fatalf("audit detail changed=%v err=%v", again, err)
	}
}
