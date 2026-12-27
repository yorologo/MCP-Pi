package core

import (
	"context"
	"time"

	"mcp-gateway-adapter/internal/policy"
	"mcp-gateway-adapter/internal/registry"
	"mcp-gateway-adapter/internal/remote"
)

const adbConfigConflictMessage = "Target configuration changed during Android diagnostic. Review current Target and access before retrying."

// The injectable probe is limited to the fixed diagnostic operation.
func (c *Core) AndroidStatus(ctx context.Context, requestID, actor, targetID string) Response {
	return c.androidStatus(ctx, requestID, actor, targetID, remote.AndroidStatus)
}

// AndroidStatusForAdmin is called only after authenticated Admin routing.
// Keep the human Admin identity in Activity, separate from the internal
// policy principal used for the operator path.
func (c *Core) AndroidStatusForAdmin(ctx context.Context, requestID, username, targetID, expectedRevision string) Response {
	if username == "" {
		return errorResponse("android_status", "TOOL_NOT_ALLOWED", "Admin identity required", requestID, targetID, "", time.Now())
	}
	if expectedRevision == "" {
		response := errorResponse("android_status", "ADB_CONFIG_CONFLICT", adbConfigConflictMessage, requestID, targetID, "", time.Now())
		response.Error.NotStarted = true
		return response
	}
	return c.androidStatusAuthorizedForRevision(ctx, requestID, "admin", username, targetID, expectedRevision, remote.AndroidStatus)
}

func (c *Core) androidStatus(ctx context.Context, requestID, actor, targetID string, probe func(context.Context, string) (map[string]any, error)) Response {
	return c.androidStatusAuthorized(ctx, requestID, actor, actor, targetID, probe)
}

// Recheck the exact Target and ordinary policy at the diagnostic dispatch
// boundary and again after observation. Reserved Admin is still subject to
// the global and ADB switches. These are point-in-time local observations.
func (c *Core) recheckAndroidStatus(ctx context.Context, clientID string, target registry.Target) (code, message string) {
	if ctx.Err() != nil {
		return "REQUEST_CANCELLED", "Android diagnostic request cancelled"
	}
	enabled, err := c.store.GetRequiredBoolSetting(ctx, "gateway_enabled")
	if err != nil || !enabled {
		return "GATEWAY_DISABLED", "Gateway unavailable or disabled"
	}
	decision, scope, err := policy.AuthorizeClientWithScope(ctx, c.store, clientID, target.ID, "", "android_status")
	if err != nil {
		return "TOOL_NOT_ALLOWED", "Android diagnostic authorization no longer verified"
	}
	if !decision.Allowed {
		switch decision.Code {
		case "ADB_DISABLED", "TARGET_DISABLED", "TARGET_NOT_FOUND":
			return "ADB_DISABLED", "ADB configuration changed during diagnostic"
		case "GATEWAY_DISABLED":
			return "GATEWAY_DISABLED", "Gateway unavailable or disabled"
		}
		return "TOOL_NOT_ALLOWED", "Android diagnostic authorization no longer verified"
	}
	current := scope.Target
	if policy.IsReservedInternalClientID(clientID) {
		current, err = c.store.GetTargetRecord(ctx, target.ID, false)
		if err != nil {
			return "ADB_DISABLED", "ADB configuration changed during diagnostic"
		}
	}
	if !current.ADBEnabled || current.ADBSerial != target.ADBSerial {
		return "ADB_DISABLED", "ADB configuration changed during diagnostic"
	}
	if current.ConfigRevision() != target.ConfigRevision() || !registry.IsAndroidPlatform(current.Platform) || registry.ValidateADBTarget(current) != nil {
		return "ADB_CONFIG_CONFLICT", adbConfigConflictMessage
	}
	if ctx.Err() != nil {
		return "REQUEST_CANCELLED", "Android diagnostic request cancelled"
	}
	return "", ""
}

func (c *Core) androidStatusAuthorized(ctx context.Context, requestID, clientID, actor, targetID string, probe func(context.Context, string) (map[string]any, error)) Response {
	return c.androidStatusAuthorizedForRevision(ctx, requestID, clientID, actor, targetID, "", probe)
}

func (c *Core) androidStatusAuthorizedForRevision(ctx context.Context, requestID, clientID, actor, targetID, expectedRevision string, probe func(context.Context, string) (map[string]any, error)) (response Response) {
	const tool = "android_status"
	started := time.Now()
	probeStarted := false
	defer func() {
		if !probeStarted && response.Error != nil {
			response.Error.NotStarted = true
		}
	}()
	if blocked := c.operationalGate(ctx, tool, requestID, targetID, ""); blocked != nil {
		return responseFromMap(blocked)
	}
	decision, err := c.Authorize(ctx, clientID, targetID, "", tool, false)
	if err == nil && !decision.Allowed && decision.Code == "ADB_DISABLED" {
		return errorResponse(tool, "ADB_DISABLED", "ADB access is disabled for this Target", requestID, targetID, "", started)
	}
	if err != nil || !decision.Allowed {
		return errorResponse(tool, "TOOL_NOT_ALLOWED", "Explicit Android status grant required", requestID, targetID, "", started)
	}
	target, err := c.store.GetTargetRecord(ctx, targetID, false)
	if err != nil {
		return corePolicyError(tool, err, requestID, targetID, "", started)
	}
	if expectedRevision != "" && target.ConfigRevision() != expectedRevision {
		return errorResponse(tool, "ADB_CONFIG_CONFLICT", adbConfigConflictMessage, requestID, targetID, "", started)
	}
	if !registry.IsAndroidPlatform(target.Platform) || registry.ValidateADBTarget(target) != nil {
		return errorResponse(tool, "TRANSPORT_UNSUPPORTED", "Expected a configured Android Wi-Fi ADB target", requestID, targetID, "", started)
	}
	if !target.ADBEnabled {
		return errorResponse(tool, "ADB_DISABLED", "ADB access is disabled for this Target", requestID, targetID, "", started)
	}
	detail := map[string]any{"request_id": requestID, "operation": "wifi_inventory"}
	if err := c.recordAuditRequired(ctx, actor, "ANDROID_STATUS_ATTEMPT", targetID, "", detail, started); err != nil {
		response := errorResponse(tool, "AUDIT_UNAVAILABLE", "Cannot record Android diagnostic attempt", requestID, targetID, "", started)
		response.Error.NotStarted = true
		return response
	}
	// Even a committed intent is not permission to invoke a now-revoked
	// diagnostic. No inventory request may start after an observed change.
	code, message := c.recheckAndroidStatus(ctx, clientID, target)
	notStarted := code != ""
	var result map[string]any
	if !notStarted {
		var probeErr error
		probeStarted = true
		result, probeErr = probe(ctx, target.ADBSerial)
		code, message = c.recheckAndroidStatus(ctx, clientID, target)
		if code == "" && probeErr != nil {
			code, message = remoteCodeOr(probeErr, "ADB_FAILED"), "Android diagnostic failed; check ADB connection"
		}
	}
	// Cancellation must not erase a durable intent or its terminal outcome.
	// Detached budget is local audit only, never another daemon request.
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if code != "" {
		if notStarted {
			detail["not_started"] = true
		}
		duration := time.Since(started).Milliseconds()
		if auditErr := c.store.RecordActivity(auditCtx, registry.Activity{Actor: actor, Action: "ANDROID_STATUS", TargetID: &targetID, DurationMS: &duration, Success: false, ErrorCode: &code, Detail: mustJSON(detail)}); auditErr != nil {
			response := errorResponse(tool, "AUDIT_UNAVAILABLE", "Cannot record Android diagnostic outcome", requestID, targetID, "", started)
			response.Error.NotStarted = notStarted
			return response
		}
		response := errorResponse(tool, code, message, requestID, targetID, "", started)
		response.Error.NotStarted = notStarted
		return response
	}
	if err := c.recordAuditRequired(auditCtx, actor, "ANDROID_STATUS", targetID, "", detail, started); err != nil {
		return errorResponse(tool, "AUDIT_UNAVAILABLE", "Cannot record Android diagnostic outcome", requestID, targetID, "", started)
	}
	return successResponse(tool, result, requestID, targetID, "", started)
}
