package core

// ToolFailure is the common MCP error envelope. notStarted is evidence from
// the dispatch boundary, not an inference from a transport error code.
// Recovery advice is advisory only; it never authorizes or executes a retry.
func ToolFailure(tool, code, message, requestID string, notStarted bool) map[string]any {
	out := map[string]any{"ok": false, "tool": tool, "error": errorDetails(code, message, notStarted)}
	if requestID != "" {
		out["request_id"] = requestID
	}
	return out
}

func errorDetails(code, message string, notStarted bool) map[string]any {
	state, action, guidance := "unknown", "verify_state", "Verify the operation and current state before repeating it. Use the request ID for diagnosis."
	if notStarted {
		state = "not_started"
		action = "diagnose"
		guidance = "Review the error and gateway readiness before submitting a new request."
	}
	switch code {
	case "GATEWAY_BUSY":
		if notStarted {
			action = "retry_after_capacity"
			guidance = "Wait for an admitted operation to finish, then submit a new authorized request. Do not loop aggressively."
		}
	case "EXECUTION_BUDGET_EXCEEDED":
		if notStarted {
			action = "adjust_execution_budget"
			guidance = "Use a shorter timeout for short work, or start an authorized managed job on the target and inspect its status in separate calls. Do not split a non-idempotent operation blindly."
		}
	case "INVALID_ARGUMENTS", "INVALID_EXECUTION_LIMIT", "INVALID_PATH":
		if notStarted {
			action = "correct_request"
			guidance = "Review the tool schema and supplied arguments before submitting a corrected request."
		}
	case "INVALID_TASK_DEFINITION":
		if notStarted {
			action = "check_task_configuration"
			guidance = "Ask the operator to correct the stored Task before submitting a new request."
		}
	case "TOOL_NOT_ALLOWED", "ANONYMOUS_CLIENT_DENIED", "GATEWAY_DISABLED", "TOOL_NOT_IMPLEMENTED":
		if notStarted {
			action = "check_access"
			guidance = "Check the authorized tool catalog, effective access and administrator settings. Do not bypass access controls."
		}
	case "ADAPTER_NOT_READY", "CORE_INIT_ERROR", "CORE_UNAVAILABLE":
		if notStarted {
			action = "check_readiness"
			guidance = "Check gateway readiness and diagnostics before trying again."
		}
	case "REQUEST_CANCELLED":
		if notStarted {
			action = "review_cancellation"
			guidance = "The operation was not started. Submit a new request only if it is still needed."
		}
	case "COMMAND_EXIT_NONZERO", "TASK_EXIT_NONZERO":
		action = "inspect_result"
		guidance = "Inspect the returned exit status and output; partial changes may already exist. Do not repeat blindly."
	case "PATH_NOT_FOUND":
		action = "check_target"
		guidance = "Check target reachability and the authorized project path. A connection failure may also prevent path resolution. Verify state before repeating."
	case "TARGET_CONFIG_CONFLICT", "TARGET_STATUS_UNVERIFIED":
		action = "check_target"
		guidance = "Review current Target configuration, effective access and gateway status before submitting a new status check."
	case "ADB_CONFIG_CONFLICT":
		action = "check_access"
		guidance = "Review current Target configuration, ADB switch and effective access before submitting a new Android diagnostic."
	case "EXECUTION_CONFIG_CONFLICT", "EXECUTION_AUTHORIZATION_UNVERIFIED":
		action = "check_access"
		guidance = "Review current Target, Project, Task and effective access, then submit a new authorized request if still needed."
	case "SSH_RECOVERY_CONTEXT_CHANGED":
		action = "check_access"
		guidance = "Target configuration changed during SSH recovery. Review current Target and authorization before submitting a new request; no automatic retry was made."
	case "SSH_RECOVERY_REAUTH_REQUIRED":
		action = "check_access"
		guidance = "The pinned Target endpoint was recovered. Verify the current boot and required approval before submitting a new request; no automatic retry was made."
	case "SSH_TIMEOUT", "SSH_CANCELLED":
		action = "verify_state"
		guidance = "Local waiting ended; remote completion is not confirmed. Verify remote state before repeating."
	case "AUDIT_UNAVAILABLE":
		action = "verify_state"
		guidance = "Audit evidence is unavailable. Check gateway diagnostics and remote state before repeating."
	}
	return map[string]any{"code": code, "message": message, "recovery": map[string]any{"operation_state": state, "action": action, "guidance": guidance}}
}
