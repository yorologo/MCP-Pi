package core

import (
	"context"
	"time"
)

// The HTTP ingress supplies an absolute, server-owned budget, not a client
// argument. Values survive the SDK's detached request contexts.
type httpBudgetKey struct{}

func WithHTTPBudget(ctx context.Context, deadline time.Time) context.Context {
	return context.WithValue(ctx, httpBudgetKey{}, deadline)
}

func HTTPBudget(ctx context.Context) (time.Time, bool) {
	deadline, ok := ctx.Value(httpBudgetKey{}).(time.Time)
	return deadline, ok
}

// Reserve time for terminal audit (up to two seconds). The ingress reserves
// additional time for response serialization and transmission separately.
func executionFitsHTTPBudget(ctx context.Context, seconds int) bool {
	deadline, ok := HTTPBudget(ctx)
	if !ok {
		return true
	}
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	return ctx.Err() == nil && time.Until(deadline) >= time.Duration(seconds)*time.Second+2*time.Second
}

func executionBudgetError(tool, requestID, target, project string, started time.Time) Response {
	r := errorResponse(tool, "EXECUTION_BUDGET_EXCEEDED", "Requested execution time does not fit the remaining HTTP budget. No command was started. Use a shorter explicit timeout for a short operation, or an authorized target-side managed job for long work.", requestID, target, project, started)
	r.Error.NotStarted = true
	return r
}
