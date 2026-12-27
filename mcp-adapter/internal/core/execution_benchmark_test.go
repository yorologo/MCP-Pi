package core

import "testing"

// The fake transport isolates local Registry/admission cost; this does not
// measure SSH, real target latency or ARMv6 performance.
func BenchmarkInvokeExecutionLocalAdmission(b *testing.B) {
	c, _, ctx := seededExecutionCore(b)
	args := map[string]any{"target": "termux-main", "project": "MCP_Local", "command": "echo fixture"}
	invocation := Invocation{ClientID: "test-client", RequestID: "fixture"}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		got := c.Invoke(ctx, invocation, "run_command", args)
		if got["ok"] != true {
			b.Fatalf("admission failed: %+v", got)
		}
	}
}
