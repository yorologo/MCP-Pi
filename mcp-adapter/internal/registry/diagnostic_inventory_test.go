package registry

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

func TestVisitGrantsPreservesOrderedTypedRowsAndReleasesConnection(t *testing.T) {
	s, ctx := seededStore(t)
	if _, err := s.DB().Exec("INSERT INTO ai_clients(id,display_name) VALUES ('a','A'); INSERT INTO grants(client_id,target_id,project_id,capability,enabled) VALUES ('a',NULL,NULL,'target_admin',1)"); err != nil {
		t.Fatal(err)
	}
	for _, scope := range []string{"", "client", "missing"} {
		want, err := s.ListGrants(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		var observed []Grant
		if err = s.VisitGrants(ctx, scope, func(g Grant) { observed = append(observed, g) }); err != nil || !reflect.DeepEqual(want, observed) {
			t.Fatalf("scope=%q changed grants %+v %+v %v", scope, want, observed, err)
		}
	}
	all, err := s.ListGrants(ctx, "")
	if err != nil || len(all) != 4 || all[0].ClientID != "a" || all[0].TargetID != "*" || all[0].ProjectID != "*" || all[3].Enabled {
		t.Fatalf("typed/order contract %+v %v", all, err)
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	visited := 0
	if err = s.VisitGrants(cancelCtx, "", func(g Grant) { visited++; cancel() }); !errors.Is(err, context.Canceled) || visited != 1 {
		t.Fatalf("cancellation err=%v visited=%d", err, visited)
	}
	if _, err = s.DB().Exec("UPDATE grants SET enabled='invalid' WHERE client_id='client' AND capability='write'"); err != nil {
		t.Fatal(err)
	}
	visited = 0
	if err = s.VisitGrants(ctx, "", func(g Grant) { visited++ }); err == nil || visited != 3 {
		t.Fatalf("partial scan err=%v visited=%d", err, visited)
	}
	if result, err := s.ListGrants(ctx, ""); err == nil || result != nil {
		t.Fatalf("partial grants exposed: %+v %v", result, err)
	}
	if err = s.VisitGrants(ctx, "", nil); err == nil {
		t.Fatal("nil visitor accepted")
	}
	probeCtx, stop := context.WithTimeout(ctx, time.Second)
	defer stop()
	if _, err := s.GetTargetRecord(probeCtx, "t", false); err != nil {
		t.Fatalf("connection retained %v", err)
	}
}

func TestListTargetDiagnosticsDoesNotHydrateProjects(t *testing.T) {
	s, ctx := seededStore(t)
	if _, err := s.DB().Exec("INSERT INTO targets(id,display_name,platform,host,port,user,privilege_policy,enabled) VALUES ('a','A','linux','127.0.0.1',22,'fixture','never',0); INSERT INTO projects(id,target_id,display_name,root) VALUES (x'ff','t','damaged','/srv/project')"); err != nil {
		t.Fatal(err)
	}
	want := []TargetDiagnosticRecord{{ID: "a", Platform: "linux", PrivilegePolicy: "never", Enabled: false}, {ID: "t", Platform: "linux", PrivilegePolicy: "never", Enabled: true}}
	got, err := s.ListTargetDiagnostics(ctx)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("diagnostics %+v %v", got, err)
	}
	if _, err = s.ListTargets(ctx); err == nil {
		t.Fatal("full project inventory no longer rejects damaged value")
	}
	if _, err = s.DB().Exec("UPDATE targets SET enabled='broken' WHERE id='t'"); err != nil {
		t.Fatal(err)
	}
	if got, err = s.ListTargetDiagnostics(ctx); err == nil || got != nil {
		t.Fatalf("partial targets exposed: %+v %v", got, err)
	}
}
