package core

import (
	"context"
	"testing"
)

func TestRecoveryDoesNotInferSafeReplayFromCode(t *testing.T) {
	for _, tc := range []struct {
		code          string
		notStarted    bool
		state, action string
	}{
		{"GATEWAY_BUSY", true, "not_started", "retry_after_capacity"},
		{"INVALID_ARGUMENTS", true, "not_started", "correct_request"},
		{"TOOL_NOT_ALLOWED", true, "not_started", "check_access"},
		{"REQUEST_CANCELLED", true, "not_started", "review_cancellation"},
		{"ADAPTER_NOT_READY", true, "not_started", "check_readiness"},
		{"SSH_TIMEOUT", false, "unknown", "verify_state"},
		{"SSH_CANCELLED", false, "unknown", "verify_state"},
		{"AUDIT_UNAVAILABLE", false, "unknown", "verify_state"},
		{"COMMAND_EXIT_NONZERO", false, "unknown", "inspect_result"},
		{"TASK_EXIT_NONZERO", false, "unknown", "inspect_result"},
		{"PATH_NOT_FOUND", false, "unknown", "check_target"},
		{"GATEWAY_BUSY", false, "unknown", "verify_state"},
		{"INVALID_ARGUMENTS", false, "unknown", "verify_state"},
		{"UNRECOGNIZED", false, "unknown", "verify_state"},
	} {
		d := errorDetails(tc.code, "fixture", tc.notStarted)
		rec := d["recovery"].(map[string]any)
		if d["code"] != tc.code || rec["operation_state"] != tc.state || rec["action"] != tc.action || rec["guidance"] == "" {
			t.Errorf("%+v: %#v", tc, d)
		}
	}
}
func TestInvokeErrorsCarryRequestIDAndPreserveAuthorization(t *testing.T) {
	c, _, _ := seededRemoteCore(t)
	for _, tc := range []struct{ actor, tool, code string }{
		{"NONE", "read_file", "TOOL_NOT_ALLOWED"},
		{"local", "no_such_tool", "TOOL_NOT_ALLOWED"},
		{"local", "read_file", "INVALID_ARGUMENTS"},
	} {
		r := c.Invoke(context.Background(), Invocation{ClientID: tc.actor, RequestID: "req-recovery-fixture"}, tc.tool, nil)
		code, _ := invokeError(t, r)
		if code != tc.code || r["request_id"] != "req-recovery-fixture" {
			t.Fatalf("unexpected response %#v", r)
		}
		rec := r["error"].(map[string]any)["recovery"].(map[string]any)
		if rec["operation_state"] != "not_started" {
			t.Fatalf("incorrect state %#v", rec)
		}
	}
}
