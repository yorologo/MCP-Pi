package registry

import (
	"context"
	"fmt"
	"testing"
)

func TestRecentExecutionSummaryBoundedAndClassifiesOutcomes(t *testing.T) {
	store, ctx := seededStore(t)
	// Large isolated fixture; the oldest rows must not enter the sample.
	if _, err := store.DB().ExecContext(ctx, `WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<50000)
 INSERT INTO activity(actor,action,success,detail,duration_ms) SELECT 'old-fixture','RUN_COMMAND',1,'private-fixture',99999 FROM n`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().ExecContext(ctx, `WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<995)
 INSERT INTO activity(actor,action,success,detail) SELECT 'system','UNRELATED',1,'private-fixture' FROM n`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().ExecContext(ctx, `INSERT INTO activity(actor,action,success,detail,error_code,duration_ms) VALUES
 ('client-a','RUN_COMMAND_ATTEMPT',1,'private-fixture',NULL,100),
 ('client-a','RUN_COMMAND',1,'private-fixture',NULL,10),
 ('client-a','RUN_COMMAND',0,'private-fixture','SSH_TIMEOUT',30),
 ('client-b','RUN_TASK',0,'private-fixture',NULL,20),
 ('client-b','RUN_TASK',0,'private-fixture','TASK_EXIT_NONZERO',NULL)`); err != nil {
		t.Fatal(err)
	}
	summary, err := store.RecentExecutionSummary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	c := summary.Counts
	if summary.SampleRows != 1000 || c.Attempts != 1 || c.Outcomes != 4 || c.Successes != 1 || c.Failures != 3 || c.Timeouts != 1 || c.Unclassified != 1 || c.Timed != 3 || c.P50MS != 20 || c.P95MS != 30 {
		t.Fatalf("unexpected counts %+v", summary)
	}
	if len(summary.Actors) != 2 || summary.Actors[0].Actor != "client-a" || summary.Actors[1].Actor != "client-b" {
		t.Fatalf("unexpected actors %+v", summary.Actors)
	}
}

func TestRecentExecutionSummaryBoundsActorListAndEmptySample(t *testing.T) {
	store, ctx := seededStore(t)
	summary, err := store.RecentExecutionSummary(ctx)
	if err != nil || summary.Counts.Outcomes != 0 {
		t.Fatalf("empty summary %+v %v", summary, err)
	}
	for i := 0; i < 15; i++ {
		if err := store.RecordActivity(ctx, Activity{Actor: fmt.Sprintf("client-%02d", i), Action: "RUN_COMMAND", Success: true}); err != nil {
			t.Fatal(err)
		}
	}
	summary, err = store.RecentExecutionSummary(ctx)
	if err != nil || summary.Counts.Outcomes != 15 || len(summary.Actors) != 12 || summary.OtherActors != 3 || summary.Actors[0].Actor != "client-00" {
		t.Fatalf("unexpected actor bounds %+v %v", summary, err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := store.RecentExecutionSummary(cancelled); err == nil {
		t.Fatal("cancelled summary reported success")
	}
}

func TestRecentActivityFilterDoesNotReachOldMatchingRows(t *testing.T) {
	store, ctx := seededStore(t)
	if _, err := store.DB().ExecContext(ctx, `INSERT INTO activity(actor,action,success,detail) VALUES ('old-live-fixture','RUN_COMMAND',1,'old row')`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().ExecContext(ctx, `WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<1000)
 INSERT INTO activity(actor,action,success,detail) SELECT 'recent-live-fixture','RUN_COMMAND',1,'recent row' FROM n`); err != nil {
		t.Fatal(err)
	}
	old := ActivityFilter{Actor: "old-live-fixture", RecentOnly: true}
	if rows, err := store.ListActivity(ctx, 25, 0, old); err != nil || len(rows) != 0 {
		t.Fatalf("live included old matches: %d %v", len(rows), err)
	}
	old.RecentOnly = false
	if rows, err := store.ListActivity(ctx, 25, 0, old); err != nil || len(rows) != 1 {
		t.Fatalf("history did not preserve old matches: %d %v", len(rows), err)
	}
	recent := ActivityFilter{Actor: "recent-live-fixture", RecentOnly: true}
	if n, err := store.GetActivityCountFiltered(ctx, recent); err != nil || n != RecentActivityLimit {
		t.Fatalf("wrong recent window %d %v", n, err)
	}
}
