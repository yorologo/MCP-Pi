package core

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"mcp-gateway-adapter/internal/registry"
)

func TestRebootAuditCorrelatesScheduleOutcome(t *testing.T) {
	previous := scheduleReboot
	t.Cleanup(func() { scheduleReboot = previous })
	for _, tc := range []struct {
		name, id                                    string
		reject, cancel, rejectIntent, rejectOutcome bool
	}{
		{name: "accepted", id: "req-reboot-accepted"},
		{name: "rejected", id: "req-reboot-rejected", reject: true},
		{name: "cancelled_during_schedule", id: "req-reboot-cancel", reject: true, cancel: true},
		{name: "generated"},
		{name: "intent_unavailable", id: "req-reboot-no-intent", rejectIntent: true},
		{name: "accepted_outcome_unavailable", id: "req-reboot-no-outcome", rejectOutcome: true},
		{name: "failed_outcome_unavailable", id: "req-reboot-failed-no-outcome", reject: true, rejectOutcome: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, ctx, _, _ := seededApplianceCore(t)
			cx, cancel := context.WithCancel(ctx)
			defer cancel()
			calls := 0
			scheduleReboot = func(_ context.Context, when time.Time) error {
				calls++
				if tc.cancel {
					cancel()
				}
				if tc.reject {
					return fmt.Errorf("fixture scheduling diagnostic")
				}
				return nil
			}
			if tc.rejectIntent {
				if _, err := c.store.DB().Exec("CREATE TRIGGER reject_reboot_intent BEFORE INSERT ON activity WHEN NEW.action IN ('REBOOT_ATTEMPT','REBOOT_REQUESTED') BEGIN SELECT RAISE(ABORT,'fixture'); END"); err != nil {
					t.Fatal(err)
				}
			}
			if tc.rejectOutcome {
				if _, err := c.store.DB().Exec("CREATE TRIGGER reject_reboot_outcome BEFORE INSERT ON activity WHEN NEW.action='REBOOT_SCHEDULE' BEGIN SELECT RAISE(ABORT,'fixture'); END"); err != nil {
					t.Fatal(err)
				}
			}
			r := c.GatewayReboot(cx, tc.id, "fixture-operator", true)
			if tc.rejectIntent {
				if r.OK || r.Error.Code != "AUDIT_UNAVAILABLE" || !r.Error.NotStarted || calls != 0 {
					t.Fatalf("dispatched without intent: calls=%d response=%+v", calls, r)
				}
				return
			}
			if calls != 1 {
				t.Fatalf("calls=%d", calls)
			}
			if tc.id == "" {
				if !strings.HasPrefix(r.RequestID, "req-") {
					t.Errorf("no generated request ID: %+v", r)
				}
			} else if r.RequestID != tc.id {
				t.Errorf("request ID=%q", r.RequestID)
			}
			want := ""
			if tc.reject {
				want = "REBOOT_SCHEDULE_FAILED"
			}
			if tc.rejectOutcome {
				if r.OK || r.Error == nil || r.Error.Code != "AUDIT_UNAVAILABLE" {
					t.Errorf("missing audit error: %+v", r)
				} else if result, ok := r.Result.(map[string]any); !ok || (!tc.reject && result["reboot_scheduled"] != true) || (tc.reject && result["operation_error_code"] != want) {
					t.Errorf("lost schedule evidence: %+v", r.Result)
				}
			} else if tc.reject && (r.OK || r.Error.Code != want) || !tc.reject && !r.OK {
				t.Errorf("unexpected outcome: %+v", r)
			}
			requireLifecycleEvent(t, c, "REBOOT_ATTEMPT", r.RequestID, "", true)
			attempts, err := c.store.ListActivityMetadata(ctx, 10, 0, registry.ActivityFilter{Result: "ATTEMPT"})
			if err != nil || len(attempts) != 1 || attempts[0].Action != "REBOOT_ATTEMPT" {
				t.Fatalf("attempt misclassified: %+v %v", attempts, err)
			}
			if !tc.rejectOutcome {
				d := requireLifecycleEvent(t, c, "REBOOT_SCHEDULE", r.RequestID, want, !tc.reject)
				if strings.Contains(mustJSON(d), "fixture scheduling diagnostic") {
					t.Error("raw diagnostic persisted")
				}
				if !tc.reject {
					raw, ok := d["scheduled_for"].(string)
					if _, err := time.Parse(time.RFC3339Nano, raw); !ok || err != nil {
						t.Errorf("missing schedule time: %+v", d)
					}
				} else if _, ok := d["scheduled_for"]; ok {
					t.Error("unconfirmed schedule reported as accepted")
				}
				label := "PASS"
				if tc.reject {
					label = "FAILED"
				}
				outcomes, err := c.store.ListActivityMetadata(ctx, 10, 0, registry.ActivityFilter{Result: label})
				if err != nil || len(outcomes) != 1 || outcomes[0].Action != "REBOOT_SCHEDULE" || outcomes[0].Result != label {
					t.Fatalf("outcome misclassified: %+v %v", outcomes, err)
				}
			}
		})
	}
}
