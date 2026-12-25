package registry

import (
	"reflect"
	"testing"
)

func TestActivityResultConsistentAcrossFilters(t *testing.T) {
	store, ctx := seededStore(t)
	fixtures := []struct {
		action  string
		success any
		want    string
	}{
		{"run_task_attempt", 1, "ATTEMPT"},
		{" \tRUN_COMMAND_ATTEMPT\r\n", 1, "ATTEMPT"},
		{" RUN_TASK_ATTEMPT ", 0, "ATTEMPT"},
		{"write_denied", 0, "DENY"},
		{"\tDeNy ", 0, "DENY"},
		{" run_denied\r", 0, "DENY"},
		{"RUN_COMMAND", 0, "FAILED"},
		{"RUN_TASK", 1, "PASS"},
		{"RUN_COMMAND", 2, "UNKNOWN"},
		{"RUN_TASK", -1, "UNKNOWN"},
		{"RUN_TASK", "invalid", "UNKNOWN"},
		{"RUN_TASK", 0.5, "UNKNOWN"},
		{"RUN_TASK_ATTEMPT", 2, "UNKNOWN"},
		{"RUN_TASK", []byte("1"), "UNKNOWN"},
		{"not_anattempt", 1, "PASS"},
	}
	expected := map[string][]int64{}
	wanted := map[int64]string{}
	for _, f := range fixtures {
		r, err := store.DB().ExecContext(ctx, "INSERT INTO activity(actor,action,success,detail) VALUES ('fixture',?,?, 'private-fixture')", f.action, f.success)
		if err != nil {
			t.Fatal(err)
		}
		id, err := r.LastInsertId()
		if err != nil {
			t.Fatal(err)
		}
		expected[f.want] = append([]int64{id}, expected[f.want]...)
		wanted[id] = f.want
	}
	for _, filter := range []string{"", "ATTEMPT", "DENY", "FAILED", "PASS", "UNKNOWN", "invalid-filter"} {
		for _, recent := range []bool{false, true} {
			f := ActivityFilter{Actor: "fixture", Result: filter, RecentOnly: recent}
			count, err := store.GetActivityCountFiltered(ctx, f)
			wantCount := len(expected[filter])
			if filter == "" {
				wantCount = len(fixtures)
			}
			if err != nil || count != wantCount {
				t.Errorf("filter=%q recent=%v got count %d want %d err=%v", filter, recent, count, wantCount, err)
			}
			for _, metadata := range []bool{false, true} {
				list := store.ListActivity
				if metadata {
					list = store.ListActivityMetadata
				}
				rows, err := list(ctx, 100, 0, f)
				if err != nil {
					t.Errorf("filter=%q recent=%v metadata=%v: %v", filter, recent, metadata, err)
					continue
				}
				var ids []int64
				for _, row := range rows {
					ids = append(ids, row.ID)
					if row.Result != wanted[row.ID] || (row.Result == "UNKNOWN" && row.Success) || (metadata && row.Detail != "") || (!metadata && row.Detail != "private-fixture") {
						t.Errorf("row=%+v want=%s", row, wanted[row.ID])
					}
				}
				if filter != "" && !reflect.DeepEqual(ids, expected[filter]) {
					t.Errorf("filter=%q recent=%v metadata=%v ids=%v want=%v", filter, recent, metadata, ids, expected[filter])
				}
				if len(rows) != wantCount {
					t.Errorf("filter=%q len=%d want=%d", filter, len(rows), wantCount)
				}
			}
		}
	}
}

func TestActivityResultSummaryUsesSameExecutionClassification(t *testing.T) {
	store, ctx := seededStore(t)
	if _, err := store.DB().ExecContext(ctx, `INSERT INTO activity(actor,action,success,error_code,duration_ms) VALUES
 ('fixture',' run_command_attempt ',1,NULL,100),
 ('fixture',char(9)||'RUN_TASK ',0,'TASK_EXIT_NONZERO',20),
 ('fixture','run_task',1,NULL,10),
 ('fixture','OTHER',2,NULL,30)`); err != nil {
		t.Fatal(err)
	}
	summary, err := store.RecentExecutionSummary(ctx)
	if err != nil || summary.Counts.Attempts != 1 || summary.Counts.Outcomes != 2 || summary.Counts.Successes != 1 || summary.Counts.Failures != 1 || summary.Counts.Timed != 2 {
		t.Fatalf("summary=%+v err=%v", summary, err)
	}
	if _, err := store.DB().ExecContext(ctx, "INSERT INTO activity(actor,action,success) VALUES ('fixture','run_command',2)"); err != nil {
		t.Fatal(err)
	}
	if summary, err = store.RecentExecutionSummary(ctx); err == nil || summary.SampleRows != 0 {
		t.Fatalf("invalid outcome emitted summary=%+v err=%v", summary, err)
	}
}
