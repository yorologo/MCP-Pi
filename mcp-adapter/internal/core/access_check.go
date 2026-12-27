package core

import (
	"context"

	"mcp-gateway-adapter/internal/policy"
	"mcp-gateway-adapter/internal/registry"
)

// ToolAccessScope is the resource dimension of a concrete MCP request, not
// the wildcard scope of its grant. The Admin check cannot prove access to
// every resource from a wildcard grant.
func ToolAccessScope(tool string) string {
	switch tool {
	case "health", "list_targets", "gateway_status", "gateway_doctor", "gateway_backup", "gateway_maintenance", "gateway_reboot":
		return "gateway"
	case "target_status", "android_status":
		return "target"
	case "list_directory", "file_stat", "read_file", "git_status", "run_task", "write_file", "append_file", "delete_file", "copy_file", "move_file", "mkdir", "search", "run_command":
		return "project"
	default:
		return ""
	}
}

// AccessCheckScope discards dimensions that the actual request does not use.
// A missing required dimension remains empty and must not produce ALLOWED.
func AccessCheckScope(tool, targetID, projectID string) (string, string) {
	if targetID == "*" {
		targetID = ""
	}
	if projectID == "*" {
		projectID = ""
	}
	switch ToolAccessScope(tool) {
	case "gateway":
		return "", ""
	case "target":
		return targetID, ""
	default:
		return targetID, projectID
	}
}

// CheckToolAccess evaluates configuration gates for a concrete tool scope.
// Except the explicit run_command privilege check, this is local-only: a
// positive result is not evidence of reachability, a path, task, or execution.
func (c *Core) CheckToolAccess(ctx context.Context, actor, targetID, projectID, tool, privilege string) (ExecutionAccessCheck, error) {
	targetID, projectID = AccessCheckScope(tool, targetID, projectID)
	scope := ToolAccessScope(tool)
	if scope == "" {
		return ExecutionAccessCheck{Code: "TOOL_NOT_RECOGNIZED", Reason: "Tool is not in the gateway catalog."}, nil
	}
	if (scope == "target" || scope == "project") && targetID == "" {
		return ExecutionAccessCheck{Code: "CONCRETE_SCOPE_REQUIRED", Reason: "Select a specific Target for this tool."}, nil
	}
	if scope == "project" && projectID == "" {
		return ExecutionAccessCheck{Code: "CONCRETE_SCOPE_REQUIRED", Reason: "Select a specific Target and Project for this tool."}, nil
	}
	if tool == "run_command" {
		return c.CheckRunCommandAccess(ctx, actor, targetID, projectID, privilege)
	}
	decision, err := c.Authorize(ctx, actor, targetID, projectID, tool, false)
	if err != nil {
		return ExecutionAccessCheck{}, err
	}
	if !decision.Allowed {
		return ExecutionAccessCheck{Code: decision.Code, Reason: decision.Reason}, nil
	}
	switch tool {
	case "list_directory", "file_stat", "read_file", "search":
		// Use the same local Project read gate as actual Core execution.
		if _, _, err := c.readContext(ctx, targetID, projectID); err != nil {
			if code := policy.ValidationErrorCode(err); code != "" {
				return ExecutionAccessCheck{Code: code, Reason: err.Error()}, nil
			}
			if code := registry.ErrorCode(err); code != "" {
				return ExecutionAccessCheck{Code: code, Reason: err.Error()}, nil
			}
			return ExecutionAccessCheck{}, err
		}
	}
	return ExecutionAccessCheck{Allowed: true}, nil
}
