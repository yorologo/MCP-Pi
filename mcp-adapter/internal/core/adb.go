package core

import (
	"context"
	"time"

	"mcp-gateway-adapter/internal/registry"
	"mcp-gateway-adapter/internal/remote"
)

// The injectable probe is limited to the fixed diagnostic operation.
func (c *Core) AndroidStatus(ctx context.Context, requestID, actor, targetID string) Response {
	return c.androidStatus(ctx, requestID, actor, targetID, remote.AndroidStatus)
}

// AndroidStatusForAdmin is called only after authenticated Admin routing.
// Keep the human Admin identity in Activity, separate from the internal
// policy principal used for the operator path.
func (c *Core) AndroidStatusForAdmin(ctx context.Context, requestID, username, targetID string) Response {
	if username == "" {
		return errorResponse("android_status", "TOOL_NOT_ALLOWED", "Admin identity required", requestID, targetID, "", time.Now())
	}
	return c.androidStatusAuthorized(ctx, requestID, "admin", username, targetID, remote.AndroidStatus)
}

func (c *Core) androidStatus(ctx context.Context, requestID, actor, targetID string, probe func(context.Context, string) (map[string]any, error)) Response {
	return c.androidStatusAuthorized(ctx, requestID, actor, actor, targetID, probe)
}

func (c *Core) androidStatusAuthorized(ctx context.Context, requestID, clientID, actor, targetID string, probe func(context.Context, string) (map[string]any, error)) Response {
	const tool = "android_status"
	started := time.Now()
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
	if !registry.IsAndroidPlatform(target.Platform) || registry.ValidateADBTarget(target) != nil {
		return errorResponse(tool, "TRANSPORT_UNSUPPORTED", "Expected a configured Android Wi-Fi ADB target", requestID, targetID, "", started)
	}
	if !target.ADBEnabled {
		return errorResponse(tool, "ADB_DISABLED", "ADB access is disabled for this Target", requestID, targetID, "", started)
	}
	detail := map[string]any{"request_id": requestID, "operation": "wifi_inventory"}
	if err := c.recordAuditRequired(ctx, actor, "ANDROID_STATUS_ATTEMPT", targetID, "", detail, started); err != nil {
		return errorResponse(tool, "AUDIT_UNAVAILABLE", "Cannot record Android diagnostic attempt", requestID, targetID, "", started)
	}
	result, probeErr := probe(ctx, target.ADBSerial)
	// Re-evaluate the full authorization after the observation, not just
	// the ADB switch. An observed revocation must withhold all payloads.
	code, message := "", ""
	current, checkErr := c.store.GetTargetRecord(ctx, targetID, false)
	switch {
	case checkErr != nil || !current.ADBEnabled || current.ADBSerial != target.ADBSerial:
		code, message = "ADB_DISABLED", "ADB configuration changed during diagnostic"
	default:
		// Reserved Admin principals bypass ordinary client policy, so check
		// the global switch independently of Authorize for both paths.
		enabled, settingErr := c.store.GetRequiredBoolSetting(ctx, "gateway_enabled")
		if settingErr != nil || !enabled {
			code, message = "GATEWAY_DISABLED", "Gateway unavailable or disabled"
		} else {
			decision, authErr := c.Authorize(ctx, clientID, targetID, "", tool, false)
			if authErr != nil || !decision.Allowed {
				code, message = "TOOL_NOT_ALLOWED", "Android diagnostic authorization no longer verified"
			}
		}
	}
	if code == "" && probeErr != nil {
		code, message = remoteCodeOr(probeErr, "ADB_FAILED"), "Android diagnostic failed; check ADB connection"
	}
	if code != "" {
		duration := time.Since(started).Milliseconds()
		if auditErr := c.store.RecordActivity(ctx, registry.Activity{Actor: actor, Action: "ANDROID_STATUS", TargetID: &targetID, DurationMS: &duration, Success: false, ErrorCode: &code, Detail: mustJSON(detail)}); auditErr != nil {
			return errorResponse(tool, "AUDIT_UNAVAILABLE", "Cannot record Android diagnostic outcome", requestID, targetID, "", started)
		}
		return errorResponse(tool, code, message, requestID, targetID, "", started)
	}
	if err := c.recordAuditRequired(ctx, actor, "ANDROID_STATUS", targetID, "", detail, started); err != nil {
		return errorResponse(tool, "AUDIT_UNAVAILABLE", "Cannot record Android diagnostic outcome", requestID, targetID, "", started)
	}
	return successResponse(tool, result, requestID, targetID, "", started)
}
