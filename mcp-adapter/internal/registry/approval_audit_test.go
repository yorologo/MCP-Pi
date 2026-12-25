package registry

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
)

func TestAuditedApprovalConsumptionRollbackAndScopes(t *testing.T) {
	for _, policy := range []string{"ask_always", "ask_once_per_boot"} {
		t.Run(policy, func(t *testing.T) {
			s := newSecurityTestStore(t)
			ctx := context.Background()
			if err := s.SetPrivilegeApproval(ctx, "t", policy, "c", "p", "boot"); err != nil {
				t.Fatal(err)
			}
			action := Activity{Actor: "c", Action: "RUN_COMMAND_ATTEMPT", Success: true, Detail: "{}"}
			if _, err := s.DB().Exec("CREATE TRIGGER reject_intent BEFORE INSERT ON activity WHEN NEW.action='RUN_COMMAND_ATTEMPT' BEGIN SELECT RAISE(ABORT,'fixture'); END"); err != nil {
				t.Fatal(err)
			}
			if approved, err := s.ConsumePrivilegeApprovalAudited(ctx, "t", policy, "c", "p", "boot", 300, action); approved || !errors.Is(err, ErrPrivilegeIntentAudit) {
				t.Fatalf("audit failure: %v %v", approved, err)
			}
			if approval, err := s.GetPrivilegeApproval(ctx, "t"); err != nil || approval == nil {
				t.Fatalf("rollback lost approval %+v %v", approval, err)
			}
			if _, err := s.DB().Exec("DROP TRIGGER reject_intent"); err != nil {
				t.Fatal(err)
			}
			if approved, err := s.ConsumePrivilegeApprovalAudited(ctx, "t", policy, "wrong", "p", "boot", 300, action); approved || err != nil {
				t.Fatalf("wrong scope: %v %v", approved, err)
			}
			if approval, err := s.GetPrivilegeApproval(ctx, "t"); err != nil || approval == nil {
				t.Fatalf("wrong scope removed approval %+v %v", approval, err)
			}
			for i := 0; i < 2; i++ {
				want := i == 0 || policy == "ask_once_per_boot"
				if approved, err := s.ConsumePrivilegeApprovalAudited(ctx, "t", policy, "c", "p", "boot", 300, action); approved != want || err != nil {
					t.Fatalf("consume %d: %v %v", i, approved, err)
				}
			}
			want := 1
			if policy == "ask_once_per_boot" {
				want = 2
				if approved, err := s.ConsumePrivilegeApprovalAudited(ctx, "t", policy, "c", "p", "new-boot", 300, action); approved || err != nil {
					t.Fatalf("stale boot: %v %v", approved, err)
				}
			}
			var count int
			if err := s.DB().QueryRow("SELECT count(*) FROM activity WHERE action='RUN_COMMAND_ATTEMPT'").Scan(&count); err != nil || count != want {
				t.Fatalf("intent count %d want %d %v", count, want, err)
			}
			if approval, err := s.GetPrivilegeApproval(ctx, "t"); err != nil || approval != nil {
				t.Fatalf("approval remained %+v %v", approval, err)
			}
		})
	}
}

func TestAuditedOneUseApprovalConcurrentStores(t *testing.T) {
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
	if err := s.SetPrivilegeApproval(ctx, "t", "ask_always", "c", "p", ""); err != nil {
		t.Fatal(err)
	}
	type result struct {
		approved bool
		err      error
	}
	start := make(chan struct{})
	results := make(chan result, 8)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		store := s
		if i%2 == 1 {
			store = other
		}
		go func(i int, s *Store) {
			defer wg.Done()
			<-start
			ok, err := s.ConsumePrivilegeApprovalAudited(ctx, "t", "ask_always", "c", "p", "", 300, Activity{Actor: "c", Action: "RUN_COMMAND_ATTEMPT", Success: true, Detail: fmt.Sprintf("{\"request_id\":\"fixture-%d\"}", i)})
			results <- result{ok, err}
		}(i, store)
	}
	close(start)
	wg.Wait()
	close(results)
	n := 0
	for r := range results {
		if r.err != nil {
			t.Fatal(r.err)
		}
		if r.approved {
			n++
		}
	}
	var count int
	if err := s.DB().QueryRow("SELECT count(*) FROM activity WHERE action='RUN_COMMAND_ATTEMPT'").Scan(&count); err != nil || n != 1 || count != 1 {
		t.Fatalf("approved=%d intents=%d %v", n, count, err)
	}
}

// Recreate one-use approval outside the measured interval. The sequential
// case is the previous execution path, now using the same consumption helper.
func BenchmarkApprovalIntentCommit(b *testing.B) {
	for _, atomic := range []bool{false, true} {
		name := "separate"
		if atomic {
			name = "atomic"
		}
		b.Run(name, func(b *testing.B) {
			s, ctx := seededStore(b)
			detail := Activity{Actor: "client", Action: "RUN_COMMAND_ATTEMPT", Success: true, Detail: "{}"}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				b.StopTimer()
				if err := s.SetPrivilegeApproval(ctx, "t", "ask_always", "client", "p", ""); err != nil {
					b.Fatal(err)
				}
				b.StartTimer()
				var allowed bool
				var err error
				if atomic {
					allowed, err = s.ConsumePrivilegeApprovalAudited(ctx, "t", "ask_always", "client", "p", "", 300, detail)
				} else {
					allowed, err = s.ConsumePrivilegeApproval(ctx, "t", "ask_always", "client", "p", "", 300)
					if allowed && err == nil {
						err = s.RecordActivity(ctx, detail)
					}
				}
				if !allowed || err != nil {
					b.Fatalf("admit=%v %v", allowed, err)
				}
			}
		})
	}
}
