package registry

import (
	"context"
	"fmt"
	"sync"
	"testing"
)

func TestProjectConfigRevisionSeparatesScopeAndConfigurationFromTasks(t *testing.T) {
	store, ctx := seededStore(t)
	p, err := store.GetProject(ctx, "t", "p", false)
	if err != nil {
		t.Fatal(err)
	}
	base := p.ConfigRevision()
	if len(base) != 64 || base != p.ConfigRevision() {
		t.Fatal("unstable revision")
	}
	for _, mutate := range []func(*Project){
		func(p *Project) { p.ID = "other" }, func(p *Project) { p.TargetID = "other" }, func(p *Project) { p.DisplayName = "other" },
		func(p *Project) { p.Root = "/other" }, func(p *Project) { p.Read = !p.Read }, func(p *Project) { p.Write = !p.Write }, func(p *Project) { p.Enabled = !p.Enabled },
	} {
		changed := p
		mutate(&changed)
		if changed.ConfigRevision() == base {
			t.Fatal("configuration change not represented")
		}
	}
	// Different raw paths must not become equal through Unicode replacement.
	invalid, replacement := p, p
	invalid.Root, replacement.Root = "/fixture/\xff", "/fixture/\uFFFD"
	if invalid.ConfigRevision() == replacement.ConfigRevision() {
		t.Fatal("raw path revision collision")
	}

	if err := store.AddTask(ctx, "t", "p", "extra", Task{Argv: []string{"echo", "fixture"}, Timeout: 30, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	p, err = store.GetProject(ctx, "t", "p", false)
	if err != nil || p.ConfigRevision() != base {
		t.Fatalf("independent task changed revision: %+v %v", p, err)
	}
}

func TestProjectAuditedRevisionConflictPreservesNewApprovalAndState(t *testing.T) {
	for _, failure := range []string{"stale revision", "wrong scope", "missing revision", "audit failure", "approval delete failure"} {
		t.Run(failure, func(t *testing.T) {
			s := newSecurityTestStore(t)
			ctx := context.Background()
			original, err := s.GetProject(ctx, "t", "p", true)
			if err != nil {
				t.Fatal(err)
			}
			expected := original.ConfigRevision()
			current := original
			switch failure {
			case "stale revision":
				current.Root = "/fixture-revoked"
				current.Enabled = false
				if err := s.UpdateProject(ctx, current); err != nil {
					t.Fatal(err)
				}
			case "wrong scope":
				other := original
				other.TargetID = "other"
				expected = other.ConfigRevision()
			case "missing revision":
				expected = ""
			}
			if err := s.SetPrivilegeApproval(ctx, "t", "ask_always", "c", "p", ""); err != nil {
				t.Fatal(err)
			}
			switch failure {
			case "audit failure":
				_, err = s.DB().Exec("CREATE TRIGGER reject_project_success BEFORE INSERT ON activity WHEN NEW.action='fixture_project_update' BEGIN SELECT RAISE(ABORT,'fixture'); END")
			case "approval delete failure":
				_, err = s.DB().Exec("CREATE TRIGGER reject_approval_delete BEFORE DELETE ON privilege_approvals BEGIN SELECT RAISE(ABORT,'fixture'); END")
			}
			if err != nil {
				t.Fatal(err)
			}
			desired := original
			desired.Write = true
			desired.DisplayName = "changed"
			err = s.UpdateProjectAudited(ctx, desired, expected, Activity{Actor: "operator", Action: "fixture_project_update", Success: true})
			if err == nil {
				t.Fatal("failed precondition committed")
			}
			if failure != "audit failure" && failure != "approval delete failure" && ErrorCode(err) != "PROJECT_CONFIG_CONFLICT" {
				t.Fatalf("wrong conflict error: %v", err)
			}
			after, err := s.GetProject(ctx, "t", "p", true)
			if err != nil || after.ConfigRevision() != current.ConfigRevision() {
				t.Fatalf("changed state %+v %v", after, err)
			}
			if approval, err := s.GetPrivilegeApproval(ctx, "t"); err != nil || approval == nil {
				t.Fatalf("approval lost: %+v %v", approval, err)
			}
			var count int
			if err := s.DB().QueryRow("SELECT count(*) FROM activity WHERE action='fixture_project_update'").Scan(&count); err != nil || count != 0 {
				t.Fatalf("success audit %d %v", count, err)
			}
		})
	}
}

func TestProjectAuditedRevisionConcurrentStores(t *testing.T) {
	s := newSecurityTestStore(t)
	ctx := context.Background()
	var seq int
	var name, path string
	if err := s.DB().QueryRow("PRAGMA database_list").Scan(&seq, &name, &path); err != nil {
		t.Fatal(err)
	}
	other, err := OpenStore(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	original, err := s.GetProject(ctx, "t", "p", true)
	if err != nil {
		t.Fatal(err)
	}
	expected := original.ConfigRevision()
	if err := s.SetPrivilegeApproval(ctx, "t", "ask_always", "c", "p", ""); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan error, 8)
	var wg sync.WaitGroup
	for i := range 8 {
		store := s
		if i%2 == 1 {
			store = other
		}
		wg.Add(1)
		go func(i int, store *Store) {
			defer wg.Done()
			<-start
			desired := original
			desired.Root = fmt.Sprintf("/fixture-%d", i)
			desired.Write = true
			results <- store.UpdateProjectAudited(ctx, desired, expected, Activity{Actor: "operator", Action: "fixture_project_update", Success: true})
		}(i, store)
	}
	close(start)
	wg.Wait()
	close(results)
	success, conflicts := 0, 0
	for err := range results {
		switch {
		case err == nil:
			success++
		case ErrorCode(err) == "PROJECT_CONFIG_CONFLICT":
			conflicts++
		default:
			t.Fatalf("unexpected result %v", err)
		}
	}
	var count int
	if err := s.DB().QueryRow("SELECT count(*) FROM activity WHERE action='fixture_project_update'").Scan(&count); err != nil || success != 1 || conflicts != 7 || count != 1 {
		t.Fatalf("success=%d conflicts=%d audit=%d %v", success, conflicts, count, err)
	}
	if approval, err := s.GetPrivilegeApproval(ctx, "t"); err != nil || approval != nil {
		t.Fatalf("approval was not revoked: %+v %v", approval, err)
	}
	p, err := s.GetProject(ctx, "t", "p", true)
	if err != nil || !p.Write || p.Root == original.Root {
		t.Fatalf("winner missing: %+v %v", p, err)
	}
}
