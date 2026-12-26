package core

import (
	"context"
	"fmt"
	"testing"
	"time"

	"mcp-gateway-adapter/internal/registry"
	"mcp-gateway-adapter/internal/remote"
)

type copyOutcomeRemote struct {
	*mutationRemote
	calls   int
	callErr error
	cancel  context.CancelFunc
}

func (f *copyOutcomeRemote) CopyMovePath(_ context.Context, _ registry.Target, _, _ string, _ bool, _ time.Duration) error {
	f.calls++
	if f.cancel != nil {
		f.cancel()
	}
	return f.callErr
}
func TestCopyMoveCorrelatesPublicationOutcome(t *testing.T) {
	for _, move := range []bool{false, true} {
		for _, mode := range []string{"collision", "cancelled", "audit-failed"} {
			t.Run(fmt.Sprintf("%v/%s", move, mode), func(t *testing.T) {
				c, f, db := seededMutationCore(t)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				fake := &copyOutcomeRemote{mutationRemote: f}
				c.remote = fake
				action := "COPY_FILE"
				if move {
					action = "MOVE_FILE"
				}
				want := "FILE_ALREADY_EXISTS"
				switch mode {
				case "collision":
					fake.callErr = remote.NewError(want, "late fixture collision", 17)
				case "cancelled":
					want = "SSH_CANCELLED"
					fake.callErr = remote.NewError(want, "fixture cancellation", 0)
					fake.cancel = cancel
				case "audit-failed":
					want = "AUDIT_UNAVAILABLE"
					if _, err := db.Exec("CREATE TRIGGER reject_terminal BEFORE INSERT ON activity WHEN NEW.action='" + action + "' BEGIN SELECT RAISE(ABORT,'fixture failure'); END"); err != nil {
						t.Fatal(err)
					}
				}
				var got Response
				if move {
					got = c.MoveFile(ctx, "race-id", "client", "mock-target", "mock-proj", "existing.txt", "destination.txt")
				} else {
					got = c.CopyFile(ctx, "race-id", "client", "mock-target", "mock-proj", "existing.txt", "destination.txt")
				}
				if got.OK || got.Error == nil || got.Error.Code != want || got.Error.NotStarted || fake.calls != 1 {
					t.Errorf("response %+v calls=%d want %s", got, fake.calls, want)
				}
				if got.Error != nil {
					recovery := responseMap(got)["error"].(map[string]any)["recovery"].(map[string]any)
					if recovery["operation_state"] != "unknown" || recovery["action"] != "verify_state" {
						t.Errorf("unsafe recovery: %v", recovery)
					}
				}
				var intent, outcome int
				if err := db.QueryRow("SELECT count(*) FROM activity WHERE action=? AND json_extract(detail,'$.request_id')='race-id'", action+"_ATTEMPT").Scan(&intent); err != nil {
					t.Fatal(err)
				}
				if err := db.QueryRow("SELECT count(*) FROM activity WHERE action=? AND success=0 AND json_extract(detail,'$.request_id')='race-id'", action).Scan(&outcome); err != nil {
					t.Fatal(err)
				}
				wantOutcome := 1
				if mode == "audit-failed" {
					wantOutcome = 0
				}
				if intent != 1 || outcome != wantOutcome {
					t.Errorf("intent=%d outcome=%d want=1/%d", intent, outcome, wantOutcome)
				}
			})
		}
	}
}
