package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"mcp-gateway-adapter/internal/policy"
	"mcp-gateway-adapter/internal/registry"
	"mcp-gateway-adapter/internal/remote"
)

type CommandRequest struct {
	CWD       string
	Env       map[string]string
	Timeout   int
	Stdin     string
	Privilege string
}

type executionPrivilegeState struct {
	PolicyName               string
	BootID                   string
	CurrentLevel             string
	MaximumLevel             string
	Backend                  string
	IndependentElevator      string
	BackendReady             bool
	TransportAlreadyElevated bool
	ShellCanElevate          bool
	Guarded                  bool
	Effective                bool
}

type executionPrivilegeError struct {
	Code    string
	Message string
}

func (c *Core) authorizeExecutionPrivilege(
	ctx context.Context,
	actor, targetID, projectID, privilegeRequest string,
	target registry.Target,
	transport remote.Transport,
	deferApproval bool,
) (executionPrivilegeState, *executionPrivilegeError) {
	state := executionPrivilegeState{
		PolicyName: policy.PrivilegePolicyName(target.PrivilegePolicy),
	}

	includeBootID := state.PolicyName == "ask_once_per_boot" && privilegeRequest == "required"
	facts, err := transport.ProbePrivilege(ctx, target, includeBootID, privilegeRequest == "required", 10*time.Second)
	if err != nil || facts == nil || facts["probe_status"] != "ok" {
		reason := "Target privilege probe failed"
		if facts != nil {
			if r, ok := facts["reason"].(string); ok && r != "" {
				reason = r
			}
		}
		if err != nil {
			reason = fmt.Sprintf("Target privilege probe failed: %v", err)
		}
		return state, &executionPrivilegeError{Code: "PRIVILEGE_STATUS_UNAVAILABLE", Message: reason}
	}

	privilegeInfo, ok := facts["privilege"].(map[string]any)
	if !ok || privilegeInfo == nil {
		return state, &executionPrivilegeError{
			Code:    "PRIVILEGE_STATUS_UNAVAILABLE",
			Message: "Target privilege status is unavailable",
		}
	}

	state.CurrentLevel, _ = privilegeInfo["current_level"].(string)
	state.CurrentLevel = strings.ToLower(strings.TrimSpace(state.CurrentLevel))
	if state.CurrentLevel == "" {
		return state, &executionPrivilegeError{
			Code:    "PRIVILEGE_STATUS_UNAVAILABLE",
			Message: "Target privilege level is unavailable",
		}
	}
	state.MaximumLevel, _ = privilegeInfo["maximum_level"].(string)
	state.Backend, _ = privilegeInfo["backend"].(string)
	state.BackendReady, _ = privilegeInfo["backend_ready"].(bool)
	state.ShellCanElevate, _ = privilegeInfo["shell_can_elevate"].(bool)
	state.IndependentElevator, _ = privilegeInfo["independent_elevator"].(string)
	state.TransportAlreadyElevated = state.CurrentLevel == "root" || state.CurrentLevel == "administrator"
	bootID, _ := facts["boot_id"].(string)

	if privilegeRequest != "required" && !state.TransportAlreadyElevated && state.IndependentElevator != "magisk-su" {
		return state, nil
	}

	if state.PolicyName == "ask_once_per_boot" && strings.TrimSpace(bootID) == "" {
		bootFacts, bootErr := transport.ProbePrivilege(ctx, target, true, false, 10*time.Second)
		if bootErr != nil || bootFacts == nil || bootFacts["probe_status"] != "ok" {
			reason := "Target boot identity probe failed"
			if bootFacts != nil {
				if r, ok := bootFacts["reason"].(string); ok && r != "" {
					reason = r
				}
			}
			if bootErr != nil {
				reason = fmt.Sprintf("Target boot identity probe failed: %v", bootErr)
			}
			return state, &executionPrivilegeError{Code: "PRIVILEGE_STATUS_UNAVAILABLE", Message: reason}
		}
		bootID, _ = bootFacts["boot_id"].(string)
	}

	state.Guarded = true

	decision, err := policy.AuthorizePrivilegeRequest(ctx, c.store, actor, targetID, projectID)
	if err != nil {
		return state, &executionPrivilegeError{Code: "PRIVILEGE_STATUS_UNAVAILABLE", Message: "Privilege authorization is unavailable. Check gateway readiness and Registry health."}
	}
	if !decision.Allowed {
		reason := decision.Reason
		if reason == "" {
			reason = fmt.Sprintf("Client '%s' requires an explicit target_admin grant for %s/%s", actor, targetID, projectID)
		}
		return state, &executionPrivilegeError{Code: "PRIVILEGE_GRANT_REQUIRED", Message: reason}
	}

	if state.PolicyName == "never" {
		return state, &executionPrivilegeError{
			Code:    "PRIVILEGE_DISABLED",
			Message: "Target privilege policy denies elevation",
		}
	}

	// A required request selects the verified backend, which may be a different
	// SSH login. Evidence that the original transport is elevated cannot
	// substitute for readiness of that selected backend. Standard commands
	// and tasks keep the original transport and its privilege gate.
	if privilegeRequest == "required" && !state.BackendReady {
		return state, &executionPrivilegeError{
			Code:    "PRIVILEGE_SETUP_REQUIRED",
			Message: "The selected privilege backend is not verified as ready on this Target",
		}
	}

	if state.PolicyName != "always_allow" {
		if state.PolicyName == "ask_once_per_boot" && strings.TrimSpace(bootID) == "" {
			return state, &executionPrivilegeError{
				Code:    "PRIVILEGE_BOOT_ID_UNAVAILABLE",
				Message: "Target boot identity is unavailable; per-boot approval fails closed",
			}
		}

		state.BootID = bootID
		// The diagnostic checks approval without consuming. Actual execution
		// resolves all preflight conditions first and checks/consumes the
		// approval atomically with its required intent at admission.
		if !deferApproval {
			approved, err := c.store.CheckPrivilegeApproval(ctx, targetID, state.PolicyName, actor, projectID, bootID, policy.PrivilegeApprovalTTLSeconds)
			if err != nil {
				return state, approvalUnavailableError()
			}
			if !approved {
				return state, approvalRequiredError()
			}
		}
	}

	state.Effective = privilegeRequest == "required" || state.TransportAlreadyElevated
	return state, nil
}

type ExecutionAccessCheck struct {
	Allowed   bool
	Code      string
	Reason    string
	Privilege map[string]any
}

func (c *Core) CheckRunCommandAccess(
	ctx context.Context,
	actor, targetID, projectID, privilegeRequest string,
) (ExecutionAccessCheck, error) {
	normalizedPrivilege, err := policy.NormalizePrivilegeRequest(privilegeRequest)
	if err != nil {
		return ExecutionAccessCheck{
			Code:   "INVALID_ARGUMENTS",
			Reason: err.Error(),
		}, nil
	}
	privilegeRequest = normalizedPrivilege
	if strings.TrimSpace(targetID) == "" || strings.TrimSpace(projectID) == "" {
		return ExecutionAccessCheck{
			Code:   "CONCRETE_SCOPE_REQUIRED",
			Reason: "run_command access requires a specific Target and Project to evaluate execution privilege safely",
		}, nil
	}

	ordinary, err := policy.AuthorizeClient(ctx, c.store, actor, targetID, projectID, "run_command", false)
	if err != nil {
		return ExecutionAccessCheck{}, err
	}
	if !ordinary.Allowed {
		return ExecutionAccessCheck{Code: ordinary.Code, Reason: ordinary.Reason}, nil
	}

	target, err := c.store.GetTargetRecord(ctx, targetID, false)
	if err != nil {
		return ExecutionAccessCheck{}, err
	}
	transport, err := remote.Required(c.remote)
	if err != nil {
		return ExecutionAccessCheck{}, err
	}

	state, privilegeErr := c.authorizeExecutionPrivilege(
		ctx, actor, targetID, projectID, privilegeRequest, target, transport, false,
	)
	privilege := map[string]any{
		"requested":            privilegeRequest,
		"guarded":              state.Guarded,
		"effective":            state.Effective,
		"policy":               state.PolicyName,
		"current_level":        state.CurrentLevel,
		"maximum_level":        state.MaximumLevel,
		"backend":              state.Backend,
		"backend_ready":        state.BackendReady,
		"shell_can_elevate":    state.ShellCanElevate,
		"independent_elevator": state.IndependentElevator,
	}
	if privilegeErr != nil {
		return ExecutionAccessCheck{
			Code:      privilegeErr.Code,
			Reason:    privilegeErr.Message,
			Privilege: privilege,
		}, nil
	}

	if state.Effective && privilegeRequest == "required" {
		switch {
		case state.Backend == "privileged-ssh" && strings.TrimSpace(target.PrivilegeUser) == "":
			return ExecutionAccessCheck{
				Code:      "PRIVILEGE_SETUP_REQUIRED",
				Reason:    "Privileged SSH user is not configured",
				Privilege: privilege,
			}, nil
		case state.Backend != "privileged-ssh" && state.Backend != "shizuku" && state.Backend != "magisk-su" && !state.TransportAlreadyElevated:
			return ExecutionAccessCheck{
				Code:      "PRIVILEGE_SETUP_REQUIRED",
				Reason:    fmt.Sprintf("Privilege backend %q cannot execute this request safely", state.Backend),
				Privilege: privilege,
			}, nil
		}
	}

	return ExecutionAccessCheck{
		Allowed:   true,
		Privilege: privilege,
	}, nil
}

func approvalRequiredError() *executionPrivilegeError {
	return &executionPrivilegeError{Code: "PRIVILEGE_APPROVAL_REQUIRED", Message: "Human approval is required by the Target privilege policy"}
}

func approvalUnavailableError() *executionPrivilegeError {
	return &executionPrivilegeError{Code: "PRIVILEGE_STATUS_UNAVAILABLE", Message: "Human approval state is unavailable. Check gateway readiness and Registry health."}
}

// admitExecution only persists local evidence. A guarded human approval and
// its required intent commit together; a failed intent never burns a one-use
// approval. The HTTP admission deadline reserves the requested execution and
// terminal audit budget even while the Registry writer is contended.
func (c *Core) admitExecution(ctx context.Context, actor, action, targetID, projectID string, state executionPrivilegeState, detail map[string]any, timeoutSec int, started time.Time) *executionPrivilegeError {
	admissionCtx := ctx
	if deadline, ok := HTTPBudget(ctx); ok {
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		var cancel context.CancelFunc
		admissionCtx, cancel = context.WithDeadline(ctx, deadline.Add(-time.Duration(timeoutSec)*time.Second-2*time.Second))
		defer cancel()
	}
	if state.Guarded && state.PolicyName != "always_allow" {
		// These facts become durable only in the same commit as the
		// authorization check/consumption. Never log raw boot identity.
		detail["approval_policy"] = state.PolicyName
		detail["approval_consumed"] = state.PolicyName == "ask_always"
		activity := requiredAuditEntry(actor, action, targetID, projectID, detail, started)
		approved, err := c.store.ConsumePrivilegeApprovalAudited(admissionCtx, targetID, state.PolicyName, actor, projectID, state.BootID, policy.PrivilegeApprovalTTLSeconds, activity)
		if errors.Is(err, registry.ErrPrivilegeIntentAudit) {
			return &executionPrivilegeError{Code: "AUDIT_UNAVAILABLE", Message: "Audit sink is unavailable for a critical operation"}
		}
		if err != nil {
			return approvalUnavailableError()
		}
		if !approved {
			return approvalRequiredError()
		}
	} else if err := c.recordAuditRequired(admissionCtx, actor, action, targetID, projectID, detail, started); err != nil {
		return &executionPrivilegeError{Code: "AUDIT_UNAVAILABLE", Message: "Audit sink is unavailable for a critical operation"}
	}
	return nil
}

// recheckExecution verifies current policy and the exact configuration used by
// preflight. A change requires a fresh request, never substitution of a new
// endpoint, path or Task under an old privilege probe. This is a local
// point-in-time check, not a transaction spanning a remote operation.
func (c *Core) recheckExecution(ctx context.Context, actor, tool string, target registry.Target, project registry.Project, taskName string, guarded bool) *executionPrivilegeError {
	unavailable := &executionPrivilegeError{Code: "EXECUTION_AUTHORIZATION_UNVERIFIED", Message: "Current execution authorization could not be verified. Check Registry and gateway readiness."}
	conflict := &executionPrivilegeError{Code: "EXECUTION_CONFIG_CONFLICT", Message: "Target, Project or Task configuration changed during execution preparation. Review current configuration and submit a new request."}
	if ctx.Err() != nil {
		return unavailable
	}
	// Normal delegated policy already loads exact scoped records and gates.
	// Reuse that evidence instead of rereading/hydrating the same Project.
	decision, scope, err := policy.AuthorizeClientWithScope(ctx, c.store, actor, target.ID, project.ID, tool)
	if err != nil {
		return unavailable
	}
	if !decision.Allowed {
		return &executionPrivilegeError{Code: "TOOL_NOT_ALLOWED", Message: decision.Reason}
	}
	currentTarget, currentProject := scope.Target, scope.Project
	if policy.IsReservedInternalClientID(actor) {
		// Reserved internal clients bypass ordinary policy but not operational
		// switches or the concrete Target/Project/Task identity checks.
		enabled, err := c.store.GetRequiredBoolSetting(ctx, "gateway_enabled")
		if err != nil {
			return unavailable
		}
		if !enabled {
			return &executionPrivilegeError{Code: "GATEWAY_DISABLED", Message: "Gateway operations are disabled by administrator kill switch"}
		}
		if tool == "run_command" {
			enabled, err = c.boolSetting(ctx, "shell_enabled", false)
			if err != nil {
				return unavailable
			}
			if !enabled {
				return &executionPrivilegeError{Code: "TARGET_SHELL_DISABLED", Message: "Trusted target shell execution is disabled"}
			}
		}
		currentTarget, err = c.store.GetTargetRecord(ctx, target.ID, false)
		if err != nil {
			if registry.ErrorCode(err) != "" {
				return conflict
			}
			return unavailable
		}
		if taskName != "" {
			currentProject, err = c.store.GetProject(ctx, target.ID, project.ID, false)
		} else {
			currentProject, err = c.store.GetProjectRecord(ctx, target.ID, project.ID, false)
		}
		if err != nil {
			if registry.ErrorCode(err) != "" {
				return conflict
			}
			return unavailable
		}
	}
	if currentTarget.ConfigRevision() != target.ConfigRevision() {
		return conflict
	}
	if currentProject.ConfigRevision() != project.ConfigRevision() {
		return conflict
	}
	if taskName != "" {
		currentTask, ok := currentProject.Tasks[taskName]
		if !ok || !currentTask.Enabled || currentTask.ConfigRevision(target.ID, project.ID, taskName) != project.Tasks[taskName].ConfigRevision(target.ID, project.ID, taskName) {
			return conflict
		}
	}
	if guarded {
		privilege, err := policy.AuthorizePrivilegeRequest(ctx, c.store, actor, target.ID, project.ID)
		if err != nil {
			return unavailable
		}
		if !privilege.Allowed {
			return &executionPrivilegeError{Code: "PRIVILEGE_GRANT_REQUIRED", Message: privilege.Reason}
		}
	}
	return nil
}

// A reusable per-boot approval may be revoked while the intent is being
// committed. A consumed one-use approval is deliberately not re-created.
func (c *Core) recheckCommittedExecution(ctx context.Context, actor, tool string, target registry.Target, project registry.Project, taskName string, state executionPrivilegeState) *executionPrivilegeError {
	if state.Guarded && state.PolicyName == "ask_once_per_boot" {
		approved, err := c.store.CheckPrivilegeApproval(ctx, target.ID, state.PolicyName, actor, project.ID, state.BootID, policy.PrivilegeApprovalTTLSeconds)
		if err != nil {
			return approvalUnavailableError()
		}
		if !approved {
			return approvalRequiredError()
		}
	}
	return c.recheckExecution(ctx, actor, tool, target, project, taskName, state.Guarded)
}

func (c *Core) executionAdmissionFailure(ctx context.Context, failure *executionPrivilegeError, tool, requestID, actor, targetID, projectID string, timeoutSec int, started time.Time) Response {
	if !executionFitsHTTPBudget(ctx, timeoutSec) {
		return executionBudgetError(tool, requestID, targetID, projectID, started)
	}
	if ctx.Err() != nil {
		response := errorResponse(tool, "REQUEST_CANCELLED", "Request cancelled before execution.", requestID, targetID, projectID, started)
		response.Error.NotStarted = true
		return response
	}
	if failure.Code != "AUDIT_UNAVAILABLE" {
		c.auditExecutionDeny(ctx, actor, requestID, tool, targetID, projectID, failure.Code, started)
	}
	response := errorResponse(tool, failure.Code, failure.Message, requestID, targetID, projectID, started)
	response.Error.NotStarted = true
	return response
}

func (c *Core) RunCommand(
	ctx context.Context,
	requestID, actor, targetID, projectID, command string,
	req CommandRequest,
) (response Response) {
	started := time.Now()
	trace := executionAudit{RequestID: requestID}
	attempted := false
	var disclosureCheck func() *executionPrivilegeError
	defer func() {
		if attempted {
			response = c.finishExecutionDelivery(ctx, actor, "RUN_COMMAND", targetID, projectID, trace, response, started, disclosureCheck)
		}
	}()
	if strings.TrimSpace(command) == "" {
		return errorResponse("run_command", "INVALID_ARGUMENTS", "Command must be a non-empty string", requestID, targetID, projectID, started)
	}

	target, err := c.store.GetTargetRecord(ctx, targetID, false)
	if err != nil {
		if registry.ErrorCode(err) == "TARGET_DISABLED" {
			return errorResponse("run_command", "TARGET_DISABLED", fmt.Sprintf("Target '%s' is disabled", targetID), requestID, targetID, projectID, started)
		}
		return errorResponse("run_command", "TARGET_NOT_FOUND", fmt.Sprintf("Target '%s' is not configured", targetID), requestID, targetID, projectID, started)
	}

	if target.Platform == registry.AndroidADBPlatform {
		return errorResponse("run_command", "TRANSPORT_UNSUPPORTED", "ADB diagnostic targets do not support SSH execution", requestID, targetID, projectID, started)
	}

	if strings.TrimSpace(projectID) == "" {
		return errorResponse("run_command", "INVALID_ARGUMENTS", "Trusted target shell requires an explicit project scope for authorization and audit", requestID, targetID, projectID, started)
	}

	if blocked := c.operationalGate(ctx, "run_command", requestID, targetID, projectID); blocked != nil {
		return responseFromMap(blocked)
	}

	shellEnabled, err := c.boolSetting(ctx, "shell_enabled", false)
	if err != nil {
		return errorResponse("run_command", "INTERNAL_ERROR", err.Error(), requestID, targetID, projectID, started)
	}
	if !shellEnabled {
		return errorResponse("run_command", "TARGET_SHELL_DISABLED", "Trusted target shell execution is disabled", requestID, targetID, projectID, started)
	}

	project, err := c.store.GetProjectRecord(ctx, targetID, projectID, false)
	if err != nil {
		if registry.ErrorCode(err) == "PROJECT_DISABLED" {
			return errorResponse("run_command", "PROJECT_DISABLED", fmt.Sprintf("Project '%s' is disabled", projectID), requestID, targetID, projectID, started)
		}
		return errorResponse("run_command", "PROJECT_NOT_FOUND", fmt.Sprintf("Project '%s' not found in target '%s'", projectID, targetID), requestID, targetID, projectID, started)
	}

	transport, err := remote.Required(c.remote)
	if err != nil {
		return errorResponse("run_command", "INTERNAL_ERROR", err.Error(), requestID, targetID, projectID, started)
	}

	timeoutSec, err := c.executionTimeout(ctx, req.Timeout, 3600)
	if err != nil {
		return errorResponse("run_command", "INVALID_EXECUTION_LIMIT", "Execution timeout is invalid; review Settings or the requested timeout.", requestID, targetID, projectID, started)
	}
	trace.TimeoutSeconds = timeoutSec
	if !executionFitsHTTPBudget(ctx, timeoutSec) {
		return executionBudgetError("run_command", requestID, targetID, projectID, started)
	}
	outputLimit, err := c.executionOutputLimit(ctx)
	if err != nil {
		return errorResponse("run_command", "INVALID_EXECUTION_LIMIT", "Execution output limit is invalid; review Settings.", requestID, targetID, projectID, started)
	}
	trace.OutputLimitBytes = outputLimit
	if failure := c.recheckExecution(ctx, actor, "run_command", target, project, "", false); failure != nil {
		return c.executionAdmissionFailure(ctx, failure, "run_command", requestID, actor, targetID, projectID, timeoutSec, started)
	}
	phase := time.Now()
	rootCanonical, err := transport.ResolveCanonicalPath(ctx, target, project.Root, 10*time.Second)
	trace.ResolveMS = time.Since(phase).Milliseconds()
	if err != nil {
		return errorResponse("run_command", "PATH_NOT_FOUND", fmt.Sprintf("Failed to resolve project root: %v", err), requestID, targetID, projectID, started)
	}

	effectiveCWD := rootCanonical
	rawCWD := strings.TrimSpace(req.CWD)
	if rawCWD != "" && rawCWD != "." {
		if filepath.IsAbs(rawCWD) {
			effectiveCWD = filepath.Clean(rawCWD)
		} else {
			effectiveCWD = filepath.Clean(filepath.Join(rootCanonical, rawCWD))
		}
	}

	privReq, err := policy.NormalizePrivilegeRequest(req.Privilege)
	if err != nil {
		return errorResponse("run_command", "INVALID_ARGUMENTS", err.Error(), requestID, targetID, projectID, started)
	}

	if failure := c.recheckExecution(ctx, actor, "run_command", target, project, "", false); failure != nil {
		return c.executionAdmissionFailure(ctx, failure, "run_command", requestID, actor, targetID, projectID, timeoutSec, started)
	}
	phase = time.Now()
	privilegeState, privilegeErr := c.authorizeExecutionPrivilege(ctx, actor, targetID, projectID, privReq, target, transport, true)
	trace.PrivilegeMS = time.Since(phase).Milliseconds()
	if privilegeErr != nil {
		c.auditExecutionDeny(ctx, actor, requestID, "run_command", targetID, projectID, privilegeErr.Code, started)
		response := errorResponse("run_command", privilegeErr.Code, privilegeErr.Message, requestID, targetID, projectID, started)
		response.Error.NotStarted = true
		return response
	}

	policyName := privilegeState.PolicyName
	maximumLevel := privilegeState.MaximumLevel
	transportAlreadyElevated := privilegeState.TransportAlreadyElevated
	backend := privilegeState.Backend
	independentElevator := privilegeState.IndependentElevator
	privilegeGuarded := privilegeState.Guarded
	privilegeEffective := privilegeState.Effective

	remoteCommand := command
	executionTarget := target
	executionCWD := effectiveCWD
	executionEnv := req.Env
	backendUser := ""

	if privilegeEffective && privReq == "required" {
		if backend == "privileged-ssh" {
			if strings.TrimSpace(target.PrivilegeUser) == "" {
				return errorResponse("run_command", "PRIVILEGE_SETUP_REQUIRED", "Privileged SSH user is not configured", requestID, targetID, projectID, started)
			}
			executionTarget.User = strings.TrimSpace(target.PrivilegeUser)
			backendUser = executionTarget.User
		} else if backend == "magisk-su" {
			executionEnv = nil
			executionCWD = "/"
			remoteCommand = prepareMagiskCommand(command, req.Env)
		} else if backend == "shizuku" {
			executionEnv = nil
			executionCWD = "/"
			remoteCommand = prepareShizukuCommand(command, req.Env)
		} else if !transportAlreadyElevated {
			return errorResponse("run_command", "PRIVILEGE_SETUP_REQUIRED", fmt.Sprintf("Privilege backend '%s' cannot execute this request safely", backend), requestID, targetID, projectID, started)
		}
	}

	trace.PrivilegeRequest = privReq
	trace.PrivilegeGuarded = privilegeGuarded
	trace.PrivilegeEffective = privilegeEffective
	if failure := c.recheckExecution(ctx, actor, "run_command", target, project, "", privilegeState.Guarded); failure != nil {
		return c.executionAdmissionFailure(ctx, failure, "run_command", requestID, actor, targetID, projectID, timeoutSec, started)
	}
	if !executionFitsHTTPBudget(ctx, timeoutSec) {
		return executionBudgetError("run_command", requestID, targetID, projectID, started)
	}
	if ctx.Err() != nil {
		response = errorResponse("run_command", "REQUEST_CANCELLED", "Request cancelled before execution.", requestID, targetID, projectID, started)
		response.Error.NotStarted = true
		return response
	}
	phase = time.Now()
	attemptDetail := map[string]any{"request_id": requestID, "privilege_request": privReq, "privilege_guarded": privilegeGuarded, "privilege_effective": privilegeEffective, "timeout_seconds": timeoutSec, "output_limit_bytes_per_stream": outputLimit}
	if failure := c.admitExecution(ctx, actor, "RUN_COMMAND_ATTEMPT", targetID, projectID, privilegeState, attemptDetail, timeoutSec, started); failure != nil {
		return c.executionAdmissionFailure(ctx, failure, "run_command", requestID, actor, targetID, projectID, timeoutSec, started)
	}

	attempted = true
	trace.IntentMS = time.Since(phase).Milliseconds()
	if failure := c.recheckCommittedExecution(ctx, actor, "run_command", target, project, "", privilegeState); failure != nil {
		return c.executionAdmissionFailure(ctx, failure, "run_command", requestID, actor, targetID, projectID, timeoutSec, started)
	}
	if !executionFitsHTTPBudget(ctx, timeoutSec) {
		return executionBudgetError("run_command", requestID, targetID, projectID, started)
	}
	if ctx.Err() != nil {
		response = errorResponse("run_command", "REQUEST_CANCELLED", "Request cancelled before execution.", requestID, targetID, projectID, started)
		response.Error.NotStarted = true
		return response
	}
	phase = time.Now()
	timeoutDuration := time.Duration(timeoutSec) * time.Second

	recoveryContext := ""
	if backendUser != "" {
		recoveryContext = target.SSHRecoveryRevision()
	}
	res, err := transport.RunCommand(ctx, executionTarget, remoteCommand, remote.CommandOptions{
		CWD:                          executionCWD,
		Env:                          executionEnv,
		Stdin:                        []byte(req.Stdin),
		Timeout:                      timeoutDuration,
		MaxOutputBytes:               outputLimit,
		RecoveryTargetRevision:       recoveryContext,
		RecoveryRequiresNewAdmission: privilegeState.Guarded && policyName == "ask_once_per_boot",
	})
	// Trust only the exact endpoint receipt emitted by pinned SSH recovery.
	// All other Target fields must still match the originally admitted record.
	disclosureTarget := target
	if recovered := res.RecoveredEndpoint; recovered != nil {
		disclosureTarget.Host, disclosureTarget.Port = recovered.Host, recovered.Port
	}
	disclosureCheck = func() *executionPrivilegeError {
		return c.recheckCommittedExecution(ctx, actor, "run_command", disclosureTarget, project, "", privilegeState)
	}
	trace.ExecutionMS = time.Since(phase).Milliseconds()
	if err == nil {
		trace.ExitCode = &res.ExitCode
		trace.StdoutTruncated = res.StdoutTruncated
		trace.StderrTruncated = res.StderrTruncated
	}
	if remote.ErrorCode(err) == "SSH_TIMEOUT" {
		trace.TimedOut = true
	}

	if remote.ErrorCode(err) == "SSH_TIMEOUT" {
		durSec := roundDurationSec(started)
		resultData := map[string]any{
			"stdout":                        "",
			"stderr":                        err.Error(),
			"exit_code":                     124,
			"timed_out":                     true,
			"effective_timeout_seconds":     timeoutSec,
			"output_limit_bytes_per_stream": outputLimit,
			"duration":                      durSec,
			"effective_cwd":                 executionCWD,
			"authorization_cwd":             effectiveCWD,
			"privilege": map[string]any{
				"requested": privReq,
				"effective": privilegeEffective,
			},
		}

		return errorResponseWithResult("run_command", "SSH_TIMEOUT", err.Error(), resultData, requestID, targetID, projectID, started)
	}

	if err != nil {
		return errorResponse("run_command", remote.ErrorCode(err), err.Error(), requestID, targetID, projectID, started)
	}

	durSec := roundDurationSec(started)
	effectiveLevel := "standard"
	if privilegeEffective {
		effectiveLevel = maximumLevel
	}

	resultData := map[string]any{
		"stdout":                        res.Stdout,
		"stderr":                        res.Stderr,
		"exit_code":                     res.ExitCode,
		"timed_out":                     false,
		"effective_timeout_seconds":     timeoutSec,
		"output_limit_bytes_per_stream": outputLimit,
		"stdout_truncated":              res.StdoutTruncated,
		"stderr_truncated":              res.StderrTruncated,
		"duration":                      durSec,
		"effective_cwd":                 executionCWD,
		"authorization_cwd":             effectiveCWD,
		"privilege": map[string]any{
			"requested":            privReq,
			"guarded":              privilegeGuarded,
			"effective":            privilegeEffective,
			"independent_elevator": independentElevator,
			"policy":               policyName,
			"backend":              backend,
			"backend_user":         backendUser,
			"level":                effectiveLevel,
		},
	}

	if res.ExitCode != 0 {
		return errorResponseWithResult("run_command", "COMMAND_EXIT_NONZERO", fmt.Sprintf("Command exited with status %d", res.ExitCode), resultData, requestID, targetID, projectID, started)
	}
	return successResponse("run_command", resultData, requestID, targetID, projectID, started)
}

func (c *Core) RunTask(
	ctx context.Context,
	requestID, actor, targetID, projectID, taskName string,
) (response Response) {
	started := time.Now()
	trace := executionAudit{RequestID: requestID}
	attempted := false
	var disclosureCheck func() *executionPrivilegeError
	defer func() {
		if attempted {
			response = c.finishExecutionDelivery(ctx, actor, "RUN_TASK", targetID, projectID, trace, response, started, disclosureCheck)
		}
	}()
	taskName = strings.TrimSpace(taskName)
	if taskName == "" {
		return errorResponse("run_task", "INVALID_ARGUMENTS", "Task name must be a non-empty string", requestID, targetID, projectID, started)
	}

	if blocked := c.operationalGate(ctx, "run_task", requestID, targetID, projectID); blocked != nil {
		return responseFromMap(blocked)
	}

	target, err := c.store.GetTargetRecord(ctx, targetID, false)
	if err != nil {
		if registry.ErrorCode(err) == "TARGET_DISABLED" {
			return errorResponse("run_task", "TARGET_DISABLED", fmt.Sprintf("Target '%s' is disabled", targetID), requestID, targetID, projectID, started)
		}
		return errorResponse("run_task", "TARGET_NOT_FOUND", fmt.Sprintf("Target '%s' is not configured", targetID), requestID, targetID, projectID, started)
	}

	if target.Platform == registry.AndroidADBPlatform {
		return errorResponse("run_task", "TRANSPORT_UNSUPPORTED", "ADB diagnostic targets do not support SSH execution", requestID, targetID, projectID, started)
	}

	project, err := c.store.GetProject(ctx, targetID, projectID, false)
	if err != nil {
		if registry.ErrorCode(err) == "PROJECT_DISABLED" {
			return errorResponse("run_task", "PROJECT_DISABLED", fmt.Sprintf("Project '%s' is disabled", projectID), requestID, targetID, projectID, started)
		}
		switch registry.ErrorCode(err) {
		case "UNKNOWN_PROJECT", "UNKNOWN_TARGET", "TARGET_DISABLED":
			return errorResponse("run_task", "PROJECT_NOT_FOUND", fmt.Sprintf("Project '%s' not found in target '%s'", projectID, targetID), requestID, targetID, projectID, started)
		default:
			response := errorResponse("run_task", "CORE_INIT_ERROR", "Project configuration is unavailable. Check Registry health.", requestID, targetID, projectID, started)
			response.Error.NotStarted = true
			return response
		}
	}

	taskDef, ok := project.Tasks[taskName]
	if !ok || !taskDef.Enabled {
		return errorResponse("run_task", "TASK_NOT_FOUND", fmt.Sprintf("Task '%s' is not defined or not enabled for project '%s'", taskName, projectID), requestID, targetID, projectID, started)
	}
	if err := taskDef.ValidateDefinition(); err != nil {
		c.auditExecutionDeny(ctx, actor, requestID, "run_task", targetID, projectID, "INVALID_TASK_DEFINITION", started)
		response := errorResponse("run_task", "INVALID_TASK_DEFINITION", err.Error()+". Ask the operator to review the stored Task.", requestID, targetID, projectID, started)
		response.Error.NotStarted = true
		return response
	}

	transport, err := remote.Required(c.remote)
	if err != nil {
		return errorResponse("run_task", "INTERNAL_ERROR", err.Error(), requestID, targetID, projectID, started)
	}

	timeoutSec := taskDef.Timeout // Validated stored timeout; never fall back to the command default.
	trace.TimeoutSeconds = timeoutSec
	if !executionFitsHTTPBudget(ctx, timeoutSec) {
		return executionBudgetError("run_task", requestID, targetID, projectID, started)
	}
	outputLimit, err := c.executionOutputLimit(ctx)
	if err != nil {
		return errorResponse("run_task", "INVALID_EXECUTION_LIMIT", "Execution output limit is invalid; review Settings.", requestID, targetID, projectID, started)
	}
	trace.OutputLimitBytes = outputLimit
	if failure := c.recheckExecution(ctx, actor, "run_task", target, project, taskName, false); failure != nil {
		return c.executionAdmissionFailure(ctx, failure, "run_task", requestID, actor, targetID, projectID, timeoutSec, started)
	}
	phase := time.Now()
	rootCanonical, err := transport.ResolveCanonicalPath(ctx, target, project.Root, 10*time.Second)
	trace.ResolveMS = time.Since(phase).Milliseconds()
	if err != nil {
		return errorResponse("run_task", "PATH_NOT_FOUND", fmt.Sprintf("Failed to resolve project root: %v", err), requestID, targetID, projectID, started)
	}

	if err := policy.ValidateCanonicalPath(rootCanonical, project.Root, target.Platform); err != nil {
		c.auditExecutionDeny(ctx, actor, requestID, "run_task", targetID, projectID, "PATH_OUTSIDE_ALLOWED_ROOT", started)
		response := errorResponse("run_task", "PATH_OUTSIDE_ALLOWED_ROOT", "Task working directory resolves outside the authorized Project", requestID, targetID, projectID, started)
		response.Error.NotStarted = true
		return response
	}
	command, executionCWD, err := remote.PrepareTaskCommand(target, taskDef.Argv, rootCanonical)
	if err != nil {
		c.auditExecutionDeny(ctx, actor, requestID, "run_task", targetID, projectID, "INVALID_TASK_DEFINITION", started)
		response := errorResponse("run_task", "INVALID_TASK_DEFINITION", err.Error()+". Ask the operator to review the stored Task.", requestID, targetID, projectID, started)
		response.Error.NotStarted = true
		return response
	}

	if failure := c.recheckExecution(ctx, actor, "run_task", target, project, taskName, false); failure != nil {
		return c.executionAdmissionFailure(ctx, failure, "run_task", requestID, actor, targetID, projectID, timeoutSec, started)
	}
	phase = time.Now()
	privilegeState, privilegeErr := c.authorizeExecutionPrivilege(ctx, actor, targetID, projectID, "standard", target, transport, true)
	trace.PrivilegeMS = time.Since(phase).Milliseconds()
	if privilegeErr != nil {
		c.auditExecutionDeny(ctx, actor, requestID, "run_task", targetID, projectID, privilegeErr.Code, started)
		return errorResponse("run_task", privilegeErr.Code, privilegeErr.Message, requestID, targetID, projectID, started)
	}

	trace.PrivilegeRequest = "standard"
	trace.PrivilegeGuarded = privilegeState.Guarded
	trace.PrivilegeEffective = privilegeState.Effective
	if failure := c.recheckExecution(ctx, actor, "run_task", target, project, taskName, privilegeState.Guarded); failure != nil {
		return c.executionAdmissionFailure(ctx, failure, "run_task", requestID, actor, targetID, projectID, timeoutSec, started)
	}
	if !executionFitsHTTPBudget(ctx, timeoutSec) {
		return executionBudgetError("run_task", requestID, targetID, projectID, started)
	}
	if ctx.Err() != nil {
		response = errorResponse("run_task", "REQUEST_CANCELLED", "Request cancelled before execution.", requestID, targetID, projectID, started)
		response.Error.NotStarted = true
		return response
	}
	phase = time.Now()
	attemptDetail := map[string]any{"request_id": requestID, "privilege_guarded": trace.PrivilegeGuarded, "privilege_effective": trace.PrivilegeEffective, "timeout_seconds": timeoutSec, "output_limit_bytes_per_stream": outputLimit}
	if failure := c.admitExecution(ctx, actor, "RUN_TASK_ATTEMPT", targetID, projectID, privilegeState, attemptDetail, timeoutSec, started); failure != nil {
		return c.executionAdmissionFailure(ctx, failure, "run_task", requestID, actor, targetID, projectID, timeoutSec, started)
	}

	attempted = true
	trace.IntentMS = time.Since(phase).Milliseconds()
	if failure := c.recheckCommittedExecution(ctx, actor, "run_task", target, project, taskName, privilegeState); failure != nil {
		return c.executionAdmissionFailure(ctx, failure, "run_task", requestID, actor, targetID, projectID, timeoutSec, started)
	}
	if !executionFitsHTTPBudget(ctx, timeoutSec) {
		return executionBudgetError("run_task", requestID, targetID, projectID, started)
	}
	if ctx.Err() != nil {
		response = errorResponse("run_task", "REQUEST_CANCELLED", "Request cancelled before execution.", requestID, targetID, projectID, started)
		response.Error.NotStarted = true
		return response
	}
	phase = time.Now()
	res, err := transport.RunCommand(ctx, target, command, remote.CommandOptions{
		CWD:                          executionCWD,
		Timeout:                      time.Duration(timeoutSec) * time.Second,
		MaxOutputBytes:               outputLimit,
		RecoveryRequiresNewAdmission: privilegeState.Guarded && privilegeState.PolicyName == "ask_once_per_boot",
	})
	// Trust only the exact endpoint receipt emitted by pinned SSH recovery.
	// All other Target fields must still match the originally admitted record.
	disclosureTarget := target
	if recovered := res.RecoveredEndpoint; recovered != nil {
		disclosureTarget.Host, disclosureTarget.Port = recovered.Host, recovered.Port
	}
	disclosureCheck = func() *executionPrivilegeError {
		return c.recheckCommittedExecution(ctx, actor, "run_task", disclosureTarget, project, taskName, privilegeState)
	}
	trace.ExecutionMS = time.Since(phase).Milliseconds()
	if err == nil {
		trace.ExitCode = &res.ExitCode
		trace.StdoutTruncated = res.StdoutTruncated
		trace.StderrTruncated = res.StderrTruncated
	}
	if remote.ErrorCode(err) == "SSH_TIMEOUT" {
		trace.TimedOut = true
	}

	if err != nil {
		return errorResponse("run_task", remote.ErrorCode(err), err.Error(), requestID, targetID, projectID, started)
	}

	result := map[string]any{
		"task":                          taskName,
		"exit_code":                     res.ExitCode,
		"stdout":                        res.Stdout,
		"stderr":                        res.Stderr,
		"duration_ms":                   res.DurationMS,
		"effective_timeout_seconds":     timeoutSec,
		"output_limit_bytes_per_stream": outputLimit,
		"stdout_truncated":              res.StdoutTruncated,
		"stderr_truncated":              res.StderrTruncated,
	}
	if res.ExitCode != 0 {
		return errorResponseWithResult("run_task", "TASK_EXIT_NONZERO", fmt.Sprintf("Task %q exited with status %d", taskName, res.ExitCode), result, requestID, targetID, projectID, started)
	}
	return successResponse("run_task", result, requestID, targetID, projectID, started)
}

// prepareMagiskCommand is called only after policy and Magisk UID 0 verification.
func prepareMagiskCommand(command string, env map[string]string) string {
	var envParts []string
	for k, v := range env {
		if isSafeEnvKey(k) {
			envParts = append(envParts, fmt.Sprintf("export %s=%s;", k, shellQuote(v)))
		}
	}
	prefix := strings.Join(envParts, " ")
	if prefix != "" {
		prefix += " "
	}
	inner := fmt.Sprintf("%scd / && %s", prefix, command)
	return fmt.Sprintf("/debug_ramdisk/su -c %s", shellQuote(inner))
}

func prepareShizukuCommand(command string, env map[string]string) string {
	var envParts []string
	for k, v := range env {
		if isSafeEnvKey(k) {
			envParts = append(envParts, fmt.Sprintf("export %s=%s;", k, shellQuote(v)))
		}
	}
	envPrefix := strings.Join(envParts, " ")
	if envPrefix != "" {
		envPrefix += " "
	}
	inner := fmt.Sprintf("%scd / && %s", envPrefix, command)
	return fmt.Sprintf("rish -c %s", shellQuote(inner))
}

func isSafeEnvKey(key string) bool {
	if len(key) == 0 {
		return false
	}
	for i, r := range key {
		if r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			continue
		}
		if i > 0 && r >= '0' && r <= '9' {
			continue
		}
		return false
	}
	return true
}

func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

func roundDurationSec(started time.Time) float64 {
	dur := time.Since(started).Seconds()
	return float64(int(dur*1000+0.5)) / 1000.0
}

// Only fixed metadata belongs in execution Activity. Payloads, paths, argv,
// environment, stderr and raw transport errors remain in the live response.
type executionAudit struct {
	RequestID          string `json:"request_id"`
	NotStarted         bool   `json:"not_started,omitempty"`
	PrivilegeRequest   string `json:"privilege_request"`
	PrivilegeGuarded   bool   `json:"privilege_guarded"`
	PrivilegeEffective bool   `json:"privilege_effective"`
	TimeoutSeconds     int    `json:"timeout_seconds"`
	ResolveMS          int64  `json:"resolve_ms"`
	PrivilegeMS        int64  `json:"privilege_ms"`
	IntentMS           int64  `json:"intent_ms"`
	ExecutionMS        int64  `json:"execution_ms"`
	ExitCode           *int   `json:"exit_code,omitempty"`
	TimedOut           bool   `json:"timed_out"`
	OutputLimitBytes   int    `json:"output_limit_bytes_per_stream"`
	StdoutTruncated    bool   `json:"stdout_truncated"`
	StderrTruncated    bool   `json:"stderr_truncated"`
}

func (c *Core) executionTimeout(ctx context.Context, requested, maxExplicit int) (int, error) {
	if requested == 0 {
		configured, err := c.intSetting(ctx, "default_timeout", 30)
		if err != nil || configured < 5 || configured > 300 {
			return 0, fmt.Errorf("invalid default timeout")
		}
		return configured, nil
	}
	if requested < 1 || requested > maxExplicit {
		return 0, fmt.Errorf("invalid explicit timeout")
	}
	return requested, nil
}

func (c *Core) executionOutputLimit(ctx context.Context) (int, error) {
	configured, err := c.intSetting(ctx, "max_output_bytes", remote.CommandOutputHardLimit)
	if err != nil || configured < 1024 || configured > 10485760 {
		return 0, fmt.Errorf("invalid output limit")
	}
	return min(configured, remote.CommandOutputHardLimit), nil
}

func executionTerminalAuditFailure(response Response, requestID, targetID, projectID string, started time.Time) Response {
	notStarted := response.Error != nil && response.Error.NotStarted
	message := "Execution was attempted but its final audit could not be recorded. Verify remote state before retrying."
	if notStarted {
		message = "Execution was not started, but its final audit could not be recorded. Check gateway diagnostics."
	}
	result := errorResponse(response.Tool, "AUDIT_UNAVAILABLE", message, requestID, targetID, projectID, started)
	result.Error.NotStarted = notStarted
	return result
}

// The actual execution outcome and permission to disclose it are different
// observations. Run the existing local scope check before and after the
// terminal audit. Never retry execution, consume another one-use approval,
// or mark an already dispatched request not_started.
func (c *Core) finishExecutionDelivery(ctx context.Context, actor, action, targetID, projectID string, trace executionAudit, response Response, started time.Time, check func() *executionPrivilegeError) Response {
	verify := func() *executionPrivilegeError {
		if ctx.Err() != nil {
			return &executionPrivilegeError{Code: "REQUEST_CANCELLED"}
		}
		failure := check()
		if ctx.Err() != nil {
			return &executionPrivilegeError{Code: "REQUEST_CANCELLED"}
		}
		return failure
	}
	var denied *executionPrivilegeError
	if check != nil {
		denied = verify()
	}
	// Persist the real remote outcome, not the later disclosure decision.
	auditErr := c.finishExecutionAudit(ctx, actor, action, targetID, projectID, trace, response, started)
	if check != nil && denied == nil {
		denied = verify()
	}
	if denied != nil {
		code := denied.Code
		detail := map[string]any{"request_id": trace.RequestID, "tool": response.Tool, "terminal_audit_persisted": auditErr == nil}
		auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 500*time.Millisecond)
		defer cancel()
		duration := durationMS(started)
		_ = c.store.RecordActivity(auditCtx, registry.Activity{
			Actor: nonEmpty(actor, "mcp-local"), Action: "EXECUTION_DISCLOSURE_DENIED",
			TargetID: &targetID, ProjectID: &projectID, DurationMS: &duration,
			Success: false, ErrorCode: &code, Detail: mustJSON(detail),
		})
		message := "Execution was attempted, but current authorization could not be verified. No result disclosed. Verify remote state before retrying."
		if code == "REQUEST_CANCELLED" {
			message = "Request cancelled after execution was attempted. No result disclosed. Verify remote state before retrying."
		}
		if auditErr != nil {
			message += " Final execution audit could not be recorded."
		}
		return errorResponse(response.Tool, code, message, trace.RequestID, targetID, projectID, started)
	}
	if auditErr != nil {
		return executionTerminalAuditFailure(response, trace.RequestID, targetID, projectID, started)
	}
	return response
}

func (c *Core) finishExecutionAudit(ctx context.Context, actor, action, targetID, projectID string, trace executionAudit, response Response, started time.Time) error {
	// Cancellation of the caller must not suppress an outcome. This detached
	// budget is for local audit only, never for a second remote execution.
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	duration := time.Since(started).Milliseconds()
	trace.NotStarted = response.Error != nil && response.Error.NotStarted
	var code *string
	if !response.OK {
		value := "INTERNAL_ERROR"
		if response.Error != nil && response.Error.Code != "" {
			value = response.Error.Code
		}
		code = &value
	}
	return c.store.RecordActivity(auditCtx, registry.Activity{Actor: nonEmpty(actor, "mcp-local"), Action: action, TargetID: &targetID, ProjectID: &projectID, DurationMS: &duration, Success: response.OK, ErrorCode: code, Detail: mustJSON(trace)})
}

func (c *Core) auditExecutionDeny(ctx context.Context, actor, requestID, tool, targetID, projectID, code string, started time.Time) {
	duration := time.Since(started).Milliseconds()
	_ = c.store.RecordActivity(ctx, registry.Activity{Actor: nonEmpty(actor, "mcp-local"), Action: "DENY", TargetID: &targetID, ProjectID: &projectID, DurationMS: &duration, Success: false, ErrorCode: &code, Detail: mustJSON(map[string]any{"request_id": requestID, "tool": tool})})
}

func (c *Core) recordAuditRequired(
	ctx context.Context,
	actor, action, targetID, projectID string,
	detail map[string]any,
	started time.Time,
) error {
	return c.store.RecordActivity(ctx, requiredAuditEntry(actor, action, targetID, projectID, detail, started))
}

func requiredAuditEntry(actor, action, targetID, projectID string, detail map[string]any, started time.Time) registry.Activity {
	durMS := time.Since(started).Milliseconds()
	return registry.Activity{Actor: nonEmpty(actor, "mcp-local"), Action: action, TargetID: &targetID, ProjectID: &projectID, DurationMS: &durMS, Success: true, Detail: mustJSON(detail)}
}

func responseFromMap(m map[string]any) Response {
	var resp Response
	raw, err := json.Marshal(m)
	if err == nil {
		_ = json.Unmarshal(raw, &resp)
	}
	return resp
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}
