package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"mcp-gateway-adapter/internal/policy"
	"mcp-gateway-adapter/internal/registry"
)

// InvocationConcurrencyLimit bounds admitted non-health MCP operations per Core.
// Independent service processes and direct Admin/CLI operations are not included.
const InvocationConcurrencyLimit = 2

type Invocation struct {
	ClientID  string
	RequestID string
}

// Invoke is the in-process MCP tool dispatch boundary.
// It preserves bridge authorization precedence and dispatches only tools that
// have already demonstrated Go parity. Unported tools fail closed.
func (c *Core) Invoke(ctx context.Context, invocation Invocation, toolName string, args map[string]any) (out map[string]any) {
	defer func() {
		if out != nil && out["ok"] == false && invocation.RequestID != "" {
			out["request_id"] = invocation.RequestID
		}
	}()
	if args == nil {
		args = map[string]any{}
	}
	if _, ok := policy.ToolCapabilities[toolName]; !ok {
		return directError(toolName, "TOOL_NOT_ALLOWED", fmt.Sprintf("Tool '%s' is not in the allowlisted gateway tools", toolName))
	}

	clientID := strings.TrimSpace(invocation.ClientID)
	if clientID == "" {
		clientID = "local"
	}

	targetID, _ := args["target"].(string)
	projectID, _ := args["project"].(string)

	decision, err := c.Authorize(ctx, clientID, targetID, projectID, toolName, false)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return directError(toolName, "REQUEST_CANCELLED", "Request cancelled before execution.")
		}
		return directError(toolName, "CORE_INIT_ERROR", "Gateway authorization is unavailable. Check gateway readiness and Registry health.")
	}
	if !decision.Allowed {
		message := decision.Reason
		if message == "" {
			message = fmt.Sprintf("Client '%s' is not authorized to invoke tool '%s'", clientID, toolName)
		}
		// bridge.py intentionally wraps authorization failures with the
		// public TOOL_NOT_ALLOWED code while retaining the specific reason.
		return directError(toolName, "TOOL_NOT_ALLOWED", message)
	}

	// Admission follows authorization: an overloaded Core never changes
	// who is allowed to call a tool. Health remains a cheap diagnostic.
	if toolName != "health" {
		if ctx.Err() != nil {
			return directError(toolName, "REQUEST_CANCELLED", "Request cancelled before execution.")
		}
		select {
		case c.invocationSlots <- struct{}{}:
			defer func() { <-c.invocationSlots }()
		default:
			return directError(toolName, "GATEWAY_BUSY", "Concurrent MCP operation limit reached. No operation was started. Retry after another operation finishes.")
		}
		if ctx.Err() != nil {
			return directError(toolName, "REQUEST_CANCELLED", "Request cancelled before execution.")
		}
	}

	switch toolName {
	case "health":
		return responseMap(c.Health(ctx, invocation.RequestID))
	case "list_targets":
		return responseMap(c.ListTargets(ctx, invocation.RequestID))
	case "android_status":
		target, ok := requiredString(args, "target")
		if !ok || len(args) != 1 {
			return directError(toolName, "INVALID_ARGUMENTS", "Only a configured target is accepted")
		}
		return responseMap(c.AndroidStatus(ctx, invocation.RequestID, clientID, target))
	case "target_status":
		target, ok := requiredString(args, "target")
		if !ok {
			return directError(toolName, "INVALID_ARGUMENTS", "Missing or invalid required argument 'target'")
		}
		if blocked := c.operationalGate(ctx, toolName, invocation.RequestID, target, ""); blocked != nil {
			return blocked
		}
		return responseMap(c.targetStatus(ctx, invocation.RequestID, target, "", clientID))

	case "list_directory":
		target, ok := requiredString(args, "target")
		if !ok {
			return directError(toolName, "INVALID_ARGUMENTS", "Missing or invalid required argument 'target'")
		}
		project, ok := requiredString(args, "project")
		if !ok {
			return directError(toolName, "INVALID_ARGUMENTS", "Missing or invalid required argument 'project'")
		}
		relPath := "."
		if raw, exists := args["relative_path"]; exists {
			value, ok := raw.(string)
			if !ok {
				started := time.Now()
				return responseMap(errorResponse(toolName, "INVALID_PATH", "Relative path must be a string", invocation.RequestID, target, project, started))
			}
			relPath = value
		}
		if blocked := c.operationalGate(ctx, toolName, invocation.RequestID, target, project); blocked != nil {
			return blocked
		}
		return responseMap(c.listDirectory(ctx, invocation.RequestID, clientID, target, project, relPath))

	case "file_stat", "read_file":
		target, project, relPath, ok := requiredTargetProjectPath(args)
		if !ok {
			return directError(toolName, "INVALID_ARGUMENTS", "Missing or invalid required arguments: 'target', 'project', and 'relative_path' are required")
		}
		if blocked := c.operationalGate(ctx, toolName, invocation.RequestID, target, project); blocked != nil {
			return blocked
		}
		if toolName == "file_stat" {
			return responseMap(c.fileStat(ctx, invocation.RequestID, clientID, target, project, relPath))
		}
		return responseMap(c.readFile(ctx, invocation.RequestID, clientID, target, project, relPath))

	case "git_status":
		target, okTarget := requiredString(args, "target")
		project, okProject := requiredString(args, "project")
		if !okTarget || !okProject {
			return directError(toolName, "INVALID_ARGUMENTS", "Missing or invalid required arguments: 'target' and 'project' are required")
		}
		if blocked := c.operationalGate(ctx, toolName, invocation.RequestID, target, project); blocked != nil {
			return blocked
		}
		return responseMap(c.gitStatus(ctx, invocation.RequestID, clientID, target, project))

	case "write_file":
		target, okTarget := requiredString(args, "target")
		project, okProject := requiredString(args, "project")
		relativePath, okPath := preferredString(args, "relative_path", "path")
		content, okContent := args["content"].(string)
		if !okTarget || !okProject || !okPath || !okContent {
			return directError(toolName, "INVALID_ARGUMENTS", "Missing or invalid required arguments: 'target', 'project', 'relative_path', and 'content' are required")
		}
		expectedSHA, okSHA := optionalArgument(args, "expected_sha256", "")
		dryRun, okDryRun := optionalArgument(args, "dry_run", false)
		create, okCreate := optionalArgument(args, "create", false)
		if !okSHA || !okDryRun || !okCreate {
			return directError(toolName, "INVALID_ARGUMENTS", "expected_sha256 must be a string; dry_run and create must be booleans")
		}
		return responseMap(c.WriteFile(ctx, invocation.RequestID, clientID, target, project, writeRequest{
			Path:           relativePath,
			Content:        content,
			ExpectedSHA256: expectedSHA,
			DryRun:         dryRun,
			Create:         create,
		}))

	case "append_file":
		target, okTarget := requiredString(args, "target")
		project, okProject := requiredString(args, "project")
		path, okPath := preferredString(args, "relative_path", "path")
		content, okContent := args["content"].(string)
		if !okTarget || !okProject || !okPath || !okContent {
			return directError(toolName, "INVALID_ARGUMENTS", "Missing or invalid required arguments: 'target', 'project', 'path' (or 'relative_path'), and 'content' are required")
		}
		return responseMap(c.AppendFile(ctx, invocation.RequestID, clientID, target, project, path, content))

	case "delete_file":
		target, okTarget := requiredString(args, "target")
		project, okProject := requiredString(args, "project")
		path, okPath := preferredString(args, "relative_path", "path")
		if !okTarget || !okProject || !okPath {
			return directError(toolName, "INVALID_ARGUMENTS", "Missing or invalid required arguments: 'target', 'project', and 'path' (or 'relative_path') are required")
		}
		return responseMap(c.DeleteFile(ctx, invocation.RequestID, clientID, target, project, path))

	case "copy_file", "move_file":
		target, okTarget := requiredString(args, "target")
		project, okProject := requiredString(args, "project")
		sourcePath, okSource := requiredString(args, "source_path")
		destPath, okDest := requiredString(args, "dest_path")
		if !okTarget || !okProject || !okSource || !okDest {
			return directError(toolName, "INVALID_ARGUMENTS", "Missing or invalid required arguments: 'target', 'project', 'source_path', and 'dest_path' are required")
		}
		if toolName == "copy_file" {
			return responseMap(c.CopyFile(ctx, invocation.RequestID, clientID, target, project, sourcePath, destPath))
		}
		return responseMap(c.MoveFile(ctx, invocation.RequestID, clientID, target, project, sourcePath, destPath))

	case "mkdir":
		target, okTarget := requiredString(args, "target")
		project, okProject := requiredString(args, "project")
		path, okPath := preferredString(args, "relative_path", "path")
		if !okTarget || !okProject || !okPath {
			return directError(toolName, "INVALID_ARGUMENTS", "Missing or invalid required arguments: 'target', 'project', and 'path' (or 'relative_path') are required")
		}
		parents, okParents := optionalArgument(args, "parents", true)
		if !okParents {
			return directError(toolName, "INVALID_ARGUMENTS", "parents must be a boolean")
		}
		return responseMap(c.Mkdir(ctx, invocation.RequestID, clientID, target, project, path, parents))

	case "search":
		target, okTarget := requiredString(args, "target")
		project, okProject := requiredString(args, "project")
		patternText, okPattern := requiredString(args, "pattern")
		if !okTarget || !okProject || !okPattern {
			return directError(toolName, "INVALID_ARGUMENTS", "Missing or invalid required arguments: 'target', 'project', and 'pattern' are required")
		}
		relativePath, okPath := aliasedString(args, "relative_path", "path")
		isRegex, okRegex := optionalArgument(args, "is_regex", false)
		if !okPath || !okRegex {
			return directError(toolName, "INVALID_ARGUMENTS", "relative_path (or path) must be an unambiguous string; is_regex must be a boolean")
		}
		if relativePath == "" {
			relativePath = "."
		}
		if blocked := c.operationalGate(ctx, toolName, invocation.RequestID, target, project); blocked != nil {
			return blocked
		}
		return responseMap(c.search(ctx, invocation.RequestID, clientID, target, project, patternText, relativePath, isRegex))

	case "run_command":
		target, okTarget := requiredString(args, "target")
		project, okProject := requiredString(args, "project")
		command, okCmd := requiredString(args, "command")
		if !okTarget || !okProject || !okCmd {
			return directError(toolName, "INVALID_ARGUMENTS", "Missing or invalid required arguments: 'target', 'project', and 'command' are required")
		}
		cwd, okCWD := optionalArgument(args, "cwd", "")
		stdin, okStdin := optionalArgument(args, "stdin", "")
		privilege, okPrivilege := optionalArgument(args, "privilege", "")
		envRaw, okEnv := optionalArgument[map[string]any](args, "env", nil)
		if !okCWD || !okStdin || !okPrivilege || !okEnv {
			return directError(toolName, "INVALID_ARGUMENTS", "cwd, stdin and privilege must be strings; env must be an object of strings")
		}
		envMap := make(map[string]string, len(envRaw))
		for k, v := range envRaw {
			value, ok := v.(string)
			if !ok {
				return directError(toolName, "INVALID_ARGUMENTS", "env values must be strings")
			}
			envMap[k] = value
		}
		timeout := 0
		if raw, exists := args["timeout"]; exists {
			switch v := raw.(type) {
			case float64:
				if !(v >= 0 && v <= 3600) || v != float64(int(v)) {
					return directError(toolName, "INVALID_EXECUTION_LIMIT", "timeout must be an integer from 0 to 3600; 0 uses Settings")
				}
				timeout = int(v)
			case int:
				if v < 0 || v > 3600 {
					return directError(toolName, "INVALID_EXECUTION_LIMIT", "timeout must be an integer from 0 to 3600; 0 uses Settings")
				}
				timeout = v
			default:
				return directError(toolName, "INVALID_EXECUTION_LIMIT", "timeout must be an integer from 0 to 3600; 0 uses Settings")
			}
		}
		return responseMap(c.RunCommand(ctx, invocation.RequestID, clientID, target, project, command, CommandRequest{
			CWD:       cwd,
			Env:       envMap,
			Timeout:   timeout,
			Stdin:     stdin,
			Privilege: privilege,
		}))

	case "run_task":
		target, okTarget := requiredString(args, "target")
		project, okProject := requiredString(args, "project")
		task, okTask := requiredString(args, "task")
		if !okTarget || !okProject || !okTask {
			return directError(toolName, "INVALID_ARGUMENTS", "Missing or invalid required arguments: 'target', 'project', and 'task' are required")
		}
		return responseMap(c.RunTask(ctx, invocation.RequestID, clientID, target, project, task))

	case "gateway_status":
		return responseMap(c.gatewayStatusAuthorized(ctx, invocation.RequestID, clientID))

	case "gateway_doctor":
		checkTargets, okTargets := optionalArgument(args, "check_targets", false)
		verbose, okVerbose := optionalArgument(args, "verbose", false)
		if !okTargets || !okVerbose {
			return directError(toolName, "INVALID_ARGUMENTS", "check_targets and verbose must be booleans")
		}
		return responseMap(c.gatewayDoctorAuthorized(ctx, invocation.RequestID, clientID, DoctorOptions{
			CheckTargets: checkTargets,
			Verbose:      verbose,
		}, applianceSystemdAvailable, httpEndpointReady))

	case "gateway_backup":
		if len(args) != 0 {
			return directError(toolName, "INVALID_ARGUMENTS", "gateway_backup does not accept a destination over MCP")
		}
		response, _ := c.gatewayBackupAuthorized(ctx, invocation.RequestID, clientID, clientID, "gateway_backup", "")
		return responseMap(response)

	case "gateway_maintenance":
		if len(args) != 0 {
			return directError(toolName, "INVALID_ARGUMENTS", "gateway_maintenance does not accept arguments")
		}
		return responseMap(c.gatewayMaintenanceAuthorized(ctx, invocation.RequestID, clientID, clientID, c.GatewayDoctor))

	case "gateway_reboot":
		confirm, ok := args["confirm"].(bool)
		if !ok {
			return directError(toolName, "INVALID_ARGUMENTS", "confirm must be a boolean")
		}
		return responseMap(c.gatewayRebootAuthorized(ctx, invocation.RequestID, clientID, clientID, confirm))

	default:
		return directError(toolName, "TOOL_NOT_IMPLEMENTED", fmt.Sprintf("Tool '%s' has not been ported to Go core yet", toolName))
	}
}

func (c *Core) operationalGate(ctx context.Context, tool, requestID, targetID, projectID string) map[string]any {
	enabled, err := c.store.GetRequiredBoolSetting(ctx, "gateway_enabled")
	if err != nil {
		return responseMap(errorResponse(tool, "INTERNAL_ERROR", err.Error(), requestID, targetID, projectID, time.Now()))
	}
	if !enabled {
		return responseMap(errorResponse(
			tool,
			"GATEWAY_DISABLED",
			"Gateway operations are disabled by administrator kill switch",
			requestID,
			targetID,
			projectID,
			time.Now(),
		))
	}
	return nil
}

func (c *Core) auditSearchBestEffort(
	ctx context.Context,
	clientID, requestID, targetID, projectID, action string,
	response Response,
) {
	result, _ := response.Result.(map[string]any)
	count, _ := result["count"].(int)
	detail := map[string]any{"count": count}
	if requestID != "" {
		detail["request_id"] = requestID
	}
	rawDetail, err := json.Marshal(detail)
	if err != nil {
		return
	}
	duration := response.DurationMS
	target := targetID
	project := projectID
	var errorCode *string
	if response.Error != nil {
		errorCode = &response.Error.Code
	}
	_ = c.store.RecordActivity(ctx, registry.Activity{
		Actor:      nonEmpty(clientID, "mcp-local"),
		Action:     action,
		TargetID:   &target,
		ProjectID:  &project,
		DurationMS: &duration,
		Success:    response.OK,
		ErrorCode:  errorCode,
		Detail:     string(rawDetail),
	})
}

func requiredTargetProjectPath(args map[string]any) (string, string, string, bool) {
	target, okTarget := requiredString(args, "target")
	project, okProject := requiredString(args, "project")
	relativePath, okPath := requiredString(args, "relative_path")
	return target, project, relativePath, okTarget && okProject && okPath
}

// Defaults apply only when an optional field is absent. In particular JSON
// null, strings such as "false", and collections are not booleans.
func optionalArgument[T any](args map[string]any, key string, fallback T) (T, bool) {
	raw, exists := args[key]
	if !exists {
		return fallback, true
	}
	value, ok := raw.(T)
	return value, ok
}

// Preserve the legacy path alias, but do not use one member to conceal a
// malformed or contradictory other member.
func aliasedString(args map[string]any, primary, fallback string) (string, bool) {
	a, okA := optionalArgument(args, primary, "")
	b, okB := optionalArgument(args, fallback, "")
	if !okA || !okB || (a != "" && b != "" && a != b) {
		return "", false
	}
	if a != "" {
		return a, true
	}
	return b, true
}

func preferredString(args map[string]any, primary, fallback string) (string, bool) {
	value, ok := aliasedString(args, primary, fallback)
	return value, ok && value != ""
}

func requiredString(args map[string]any, key string) (string, bool) {
	value, ok := args[key].(string)
	if !ok || value == "" {
		return "", false
	}
	return value, true
}

func directError(tool, code, message string) map[string]any {
	return ToolFailure(tool, code, message, "", true)
}

func responseMap(response Response) map[string]any {
	out := map[string]any{
		"ok":          response.OK,
		"tool":        response.Tool,
		"duration_ms": response.DurationMS,
	}
	if response.Result != nil {
		out["result"] = response.Result
	}
	if response.Error != nil {
		out["error"] = errorDetails(response.Error.Code, response.Error.Message, response.Error.NotStarted)
	}
	if response.RequestID != "" {
		out["request_id"] = response.RequestID
	}
	if response.Target != "" {
		out["target"] = response.Target
	}
	if response.Project != "" {
		out["project"] = response.Project
	}
	return out
}
