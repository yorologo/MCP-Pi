package registry

import (
	"context"
	"reflect"
	"testing"
)

func TestListProjectRecordsPreserveScopeAndFullInventoryContract(t *testing.T) {
	store, ctx := seededStore(t)
	// Duplicate Project IDs under different Targets and a disabled row are
	// configured metadata, not evidence of effective access.
	if _, err := store.DB().Exec("INSERT INTO targets(id,display_name,platform,host,port,user,privilege_policy,enabled) VALUES ('a','Other','linux','127.0.0.2',22,'fixture','never',0); INSERT INTO projects(id,target_id,display_name,root,read_enabled,write_enabled,enabled) VALUES ('p','a','Other project','/srv/other',0,0,0)"); err != nil {
		t.Fatal(err)
	}
	full, err := store.ListProjects(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	records, err := store.ListProjectRecords(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(full) != 3 || full[0].TargetID != "a" || full[0].Enabled || full[1].TargetID != "t" || full[1].ID != "p" || full[2].ID != "z" || len(full[1].Tasks) != 1 {
		t.Fatalf("full inventory=%+v", full)
	}
	for i := range full {
		full[i].Tasks = nil
	}
	if !reflect.DeepEqual(records, full) {
		t.Fatalf("project metadata differs from full inventory")
	}
	if _, err := store.DB().Exec("UPDATE project_tasks SET argv_json='not-json' WHERE target_id='t' AND project_id='p'"); err != nil {
		t.Fatal(err)
	}
	for _, filter := range []string{"", "t", "a", "missing"} {
		got, err := store.ListProjectRecords(ctx, filter)
		if err != nil {
			t.Fatal(err)
		}
		var want []Project
		for _, p := range full {
			if filter == "" || filter == p.TargetID {
				want = append(want, p)
			}
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("scope %q metadata differs", filter)
		}
	}
	if got, err := store.ListProjects(ctx, "t"); err == nil || got != nil {
		t.Error("full inventory treated damaged Tasks as complete")
	}
	if got, err := store.GetProject(ctx, "t", "p", true); err == nil || got.ID != "" {
		t.Error("detail treated damaged Tasks as healthy")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := store.ListProjectRecords(canceled, ""); err == nil || got != nil {
		t.Error("canceled metadata read treated as success")
	}
	if _, err := store.DB().Exec("UPDATE projects SET enabled='bad' WHERE id='z'"); err != nil {
		t.Fatal(err)
	}
	if got, err := store.ListProjectRecords(ctx, "t"); err == nil || got != nil {
		t.Error("invalid Project row returned partial metadata")
	}
	if got, err := store.ListProjectRecords(ctx, "a"); err != nil || len(got) != 1 {
		t.Error("unrelated scope lost")
	}
}
