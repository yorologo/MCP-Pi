package core

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"mcp-gateway-adapter/internal/policy"
	"mcp-gateway-adapter/internal/processcapture"
	"mcp-gateway-adapter/internal/registry"
	"mcp-gateway-adapter/internal/sqliteutil"
)

const (
	gatewayAdminServiceUnit           = "mcp-gateway-admin.service"
	gatewayMCPServiceUnit             = "mcp-gateway-mcp.service"
	gatewayGeminiServiceUnit          = "mcp-gateway-gemini.service"
	gatewayTunnelServiceUnit          = "mcp-gateway-tunnel.service"
	gatewayCloudflaredServiceUnit     = "mcp-gateway-cloudflared.service"
	gatewayMaintenanceServiceUnit     = "mcp-gateway-maintenance.service"
	gatewayMaintenanceTimerUnit       = "mcp-gateway-maintenance.timer"
	gatewayNetworkRecoveryServiceUnit = "mcp-gateway-network-recovery.service"
	gatewayNetworkRecoveryTimerUnit   = "mcp-gateway-network-recovery.timer"
	gatewayPostbootServiceUnit        = "mcp-gateway-postboot.service"

	cloudflaredBinaryPath = "/usr/local/bin/cloudflared"
	cloudflaredTokenPath  = "/home/mcp-gateway/.config/mcp-gateway/cloudflared.token"
)

var applianceObservedServiceUnits = []string{
	gatewayAdminServiceUnit,
	gatewayMCPServiceUnit,
	gatewayGeminiServiceUnit,
	gatewayTunnelServiceUnit,
	gatewayCloudflaredServiceUnit,
	gatewayMaintenanceServiceUnit,
	gatewayMaintenanceTimerUnit,
	gatewayNetworkRecoveryServiceUnit,
	gatewayNetworkRecoveryTimerUnit,
	gatewayPostbootServiceUnit,
}

var registryQuiescenceServiceUnits = []string{
	gatewayAdminServiceUnit,
	gatewayMCPServiceUnit,
	gatewayGeminiServiceUnit,
	gatewayMaintenanceServiceUnit,
	gatewayMaintenanceTimerUnit,
	gatewayPostbootServiceUnit,
}

func ApplianceObservedServiceUnits() []string {
	return append([]string(nil), applianceObservedServiceUnits...)
}

func RegistryQuiescenceServiceUnits() []string {
	return append([]string(nil), registryQuiescenceServiceUnits...)
}

func (c *Core) dbPath() string {
	if c.config.DBPath != "" {
		return c.config.DBPath
	}
	if p := os.Getenv("MCP_GATEWAY_DB"); p != "" {
		return p
	}
	baseInstall := os.Getenv("MCP_GATEWAY_HOME")
	if baseInstall == "" {
		baseInstall = "/home/mcp-gateway"
	}
	return filepath.Join(baseInstall, ".local", "share", "mcp-gateway", "gateway.db")
}

func (c *Core) backupDir() string {
	if c.config.BackupDir != "" {
		return c.config.BackupDir
	}
	return filepath.Join(filepath.Dir(c.dbPath()), "backups")
}

// BackupDirectory is the canonical directory used by backup and maintenance.
func (c *Core) BackupDirectory() string { return c.backupDir() }

func (c *Core) GatewayStatus(ctx context.Context, requestID string) Response {
	return c.gatewayStatusAuthorized(ctx, requestID, "")
}

func (c *Core) gatewayStatusAuthorized(ctx context.Context, requestID, principal string) Response {
	started := time.Now()
	if principal == "" {
		if blocked := c.operationalGate(ctx, "gateway_status", requestID, "", ""); blocked != nil {
			return responseFromMap(blocked)
		}
	} else if blocked := c.recheckApplianceDiagnostic(ctx, principal, "gateway_status", requestID, started, true); blocked != nil {
		return *blocked
	}
	res, err := c.ApplianceSnapshot(ctx)
	if blocked := c.recheckApplianceDiagnostic(ctx, principal, "gateway_status", requestID, started, false); blocked != nil {
		return *blocked
	}
	if err != nil {
		return errorResponse("gateway_status", "INTERNAL_ERROR", err.Error(), requestID, "", "", started)
	}

	durMS := time.Since(started).Milliseconds()
	auditCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	_ = c.store.RecordActivity(auditCtx, registry.Activity{
		Actor:      nonEmpty(principal, "system"),
		Action:     "STATUS_CHECK",
		DurationMS: &durMS,
		Success:    true,
		Detail:     mustJSON(map[string]any{"tool": "gateway_status", "request_id": requestID}),
	})

	if blocked := c.recheckApplianceDiagnostic(ctx, principal, "gateway_status", requestID, started, false); blocked != nil {
		return *blocked
	}
	return successResponse("gateway_status", res, requestID, "", "", started)
}

// ApplianceSnapshot is local read-only observation for authenticated Admin
// and the already-authorized GatewayStatus path. It does not write Activity
// or require the gateway kill switch to be open.
func (c *Core) ApplianceSnapshot(ctx context.Context) (map[string]any, error) {
	// Required Registry observations must succeed before optional hardware probes.
	registryCtx, cancelRegistry := context.WithTimeout(ctx, 2*time.Second)
	writesEnabled, err := c.boolSetting(registryCtx, "writes_enabled", false)
	if err != nil {
		cancelRegistry()
		return nil, fmt.Errorf("read writes_enabled: %w", err)
	}
	targetCount, err := c.store.TargetCount(registryCtx)
	cancelRegistry()
	if err != nil {
		return nil, fmt.Errorf("Failed to count configured targets: %w", err)
	}

	// A shared budget prevents independently bounded optional probes from
	// accumulating latency. Unknown observations must remain unknown.
	probeCtx, cancelProbes := context.WithTimeout(ctx, 5*time.Second)
	defer cancelProbes()
	uptimeSec := getUptimeSeconds("/proc/uptime")
	cpuLoad := getCPULoad("/proc/loadavg")
	mem := getMemoryInfo()
	zram := readZRAMStats("/sys/block/zram0")
	zramUsedMB := 0
	if zram.Available {
		zramUsedMB = int(min(zram.AllocatedBytes/(1024*1024), uint64(2147483647)))
	}
	storage := getDiskInfo("/")
	tempC := getTemperature("/sys/class/thermal/thermal_zone0/temp")
	throttled := getThrottled(probeCtx)
	services := getServiceStates(probeCtx, ApplianceObservedServiceUnits())
	deployment := loadDeploymentProvenance(probeCtx)

	dbPath := c.dbPath()
	var dbSize int64
	if fi, err := os.Stat(dbPath); err == nil {
		dbSize = fi.Size()
	}

	res := map[string]any{
		"gateway_status":               "ok",
		"gateway_version":              c.config.GatewayVersion,
		"architecture":                 runtime.GOARCH,
		"uptime_seconds":               uptimeSec,
		"cpu_load":                     cpuLoad,
		"memory":                       mem,
		"zram_used_mb":                 zramUsedMB,
		"zram":                         zram,
		"storage":                      storage,
		"temperature_c":                tempC,
		"throttled":                    throttled,
		"services":                     services,
		"deployment":                   deployment,
		"observation_budget_exhausted": probeCtx.Err() != nil,
		"database": map[string]any{
			"path":           dbPath,
			"size_bytes":     dbSize,
			"writes_enabled": writesEnabled,
			"targets_count":  targetCount,
		},
	}

	return res, nil
}

func lifecycleRequestID(requestID string) string {
	if requestID == "" {
		return "req-" + rand.Text()
	}
	return requestID
}

// Point-in-time gateway and canonical principal authorization. Only MCP
// dispatch supplies a delegated principal; direct lifecycle callers still
// observe the switch, while trusted recovery diagnostics do not require it.
func (c *Core) currentApplianceAuthorization(ctx context.Context, principal, tool string) string {
	if ctx.Err() != nil {
		return "REQUEST_CANCELLED"
	}
	enabled, err := c.store.GetRequiredBoolSetting(ctx, "gateway_enabled")
	if ctx.Err() != nil {
		return "REQUEST_CANCELLED"
	}
	if err != nil || !enabled {
		return "GATEWAY_DISABLED"
	}
	if principal != "" {
		decision, err := c.Authorize(ctx, principal, "", "", tool, false)
		if ctx.Err() != nil {
			return "REQUEST_CANCELLED"
		}
		if err != nil || !decision.Allowed {
			return "TOOL_NOT_ALLOWED"
		}
	}
	if ctx.Err() != nil {
		return "REQUEST_CANCELLED"
	}
	return ""
}

func (c *Core) recheckLifecycle(ctx context.Context, principal, tool, requestID string, started time.Time) *Response {
	code := c.currentApplianceAuthorization(ctx, principal, tool)
	if code == "" {
		return nil
	}
	message := "Current lifecycle authorization could not be verified"
	switch code {
	case "REQUEST_CANCELLED":
		message = "Lifecycle operation cancelled before dispatch"
	case "GATEWAY_DISABLED":
		message = "Gateway unavailable or disabled"
	}
	r := errorResponse(tool, code, message, requestID, "", "", started)
	r.Error.NotStarted = true
	return &r
}

// Withhold all diagnostic evidence after observed authorization loss, including
// backend errors. If observation began, record a distinct correlated denial:
// a completed local observation is not evidence that disclosure was authorized.
func (c *Core) recheckApplianceDiagnostic(ctx context.Context, principal, tool, requestID string, started time.Time, notStarted bool) *Response {
	if principal == "" {
		return nil
	}
	code := c.currentApplianceAuthorization(ctx, principal, tool)
	if code == "" {
		return nil
	}
	message := "Current diagnostic authorization could not be verified; no result disclosed"
	if code == "REQUEST_CANCELLED" {
		message = "Diagnostic cancelled; no result disclosed"
	}
	r := errorResponse(tool, code, message, requestID, "", "", started)
	r.Error.NotStarted = notStarted
	if !notStarted {
		auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 500*time.Millisecond)
		defer cancel()
		durMS := durationMS(started)
		_ = c.store.RecordActivity(auditCtx, registry.Activity{
			Actor: principal, Action: "DIAGNOSTIC_DISCLOSURE_DENIED", Success: false,
			ErrorCode: &code, DurationMS: &durMS,
			Detail: mustJSON(map[string]any{"tool": tool, "request_id": requestID}),
		})
	}
	return &r
}

// Lifecycle operations must retain a terminal record even if the request is
// cancelled after its durable intent. The detached budget is local audit only.
func (c *Core) finishLifecycleAudit(ctx context.Context, actor, action string, detail map[string]any, bytes *int64, response Response, started time.Time) error {
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	durMS := durationMS(started)
	var code *string
	if !response.OK {
		value := "INTERNAL_ERROR"
		if response.Error != nil {
			value = nonEmpty(response.Error.Code, value)
		}
		code = &value
		if response.Error != nil && response.Error.NotStarted {
			detail["operation_state"] = "not_started"
		}
	}
	return c.store.RecordActivity(auditCtx, registry.Activity{
		Actor: nonEmpty(actor, "mcp-local"), Action: action, DurationMS: &durMS,
		Success: response.OK, ErrorCode: code, BytesTransferred: bytes, Detail: mustJSON(detail),
	})
}

func lifecycleAuditFailure(response Response, message string, started time.Time) Response {
	result, ok := response.Result.(map[string]any)
	if !ok {
		result = map[string]any{}
	}
	if response.Error != nil {
		result["operation_error_code"] = response.Error.Code
	}
	r := errorResponseWithResult(response.Tool, "AUDIT_UNAVAILABLE", message, result, response.RequestID, "", "", started)
	if response.Error != nil && response.Error.NotStarted {
		r.Error.NotStarted = true
		r.Error.Message = "Operation was not started, but final audit evidence could not be persisted"
	}
	return r
}

func (c *Core) GatewayBackup(ctx context.Context, requestID, actor, destPath string) Response {
	response, _ := c.gatewayBackupWithReceipt(ctx, requestID, actor, destPath)
	return response
}

// Keep the verified published-file guard inside this request. It is never
// serialized into the MCP result or reconstructed from a recorded digest.
func (c *Core) gatewayBackupWithReceipt(ctx context.Context, requestID, actor, destPath string) (Response, *sqliteutil.BackupReceiptGuard) {
	return c.gatewayBackupAuthorized(ctx, requestID, actor, "", "gateway_backup", destPath)
}

func (c *Core) gatewayBackupAuthorized(ctx context.Context, requestID, actor, principal, authTool, destPath string) (response Response, guard *sqliteutil.BackupReceiptGuard) {
	started := time.Now()
	requestID = lifecycleRequestID(requestID)
	if blocked := c.operationalGate(ctx, "gateway_backup", requestID, "", ""); blocked != nil {
		return responseFromMap(blocked), nil
	}

	detail := map[string]any{"request_id": requestID}
	if err := c.recordAuditRequired(ctx, actor, "REGISTRY_BACKUP_ATTEMPT", "", "", detail, started); err != nil {
		r := errorResponse("gateway_backup", "AUDIT_UNAVAILABLE", "Audit sink is unavailable for a critical operation", requestID, "", "", started)
		r.Error.NotStarted = true
		return r, nil
	}

	var size *int64
	defer func() {
		if err := c.finishLifecycleAudit(ctx, actor, "REGISTRY_BACKUP", detail, size, response, started); err != nil {
			message := "Backup outcome audit could not be persisted. Verify the destination before retrying."
			if response.OK {
				response.Result.(map[string]any)["backup_created"] = true
				message = "Backup was created and verified, but final audit evidence could not be persisted"
			}
			response = lifecycleAuditFailure(response, message, started)
			guard = nil
		}
		response.DurationMS = durationMS(started)
	}()
	if strings.TrimSpace(destPath) == "" {
		backupDir := c.backupDir()
		destPath = filepath.Join(backupDir, fmt.Sprintf("gateway_backup_%s.db", time.Now().UTC().Format("20060102_150405.000000000")))
	}
	if blocked := c.recheckLifecycle(ctx, principal, authTool, requestID, started); blocked != nil {
		blocked.Tool = "gateway_backup"
		return *blocked, nil
	}
	info, receipt, err := sqliteutil.BackupWithReceipt(ctx, c.store.DB(), destPath)
	if err != nil {
		code := "INTERNAL_ERROR"
		switch {
		case errors.Is(err, sqliteutil.ErrBackupIntegrity):
			code = "BACKUP_INTEGRITY_FAILED"
		case strings.Contains(err.Error(), "already exists"):
			code = "ALREADY_EXISTS"
		}
		return errorResponse("gateway_backup", code, "Failed to backup database: "+err.Error(), requestID, "", "", started), nil
	}
	res := map[string]any{
		"backup_path":    destPath,
		"sha256":         info.SHA256,
		"size_bytes":     info.SizeBytes,
		"schema_version": info.SchemaVersion,
		"integrity":      info.Integrity,
		"created_at":     time.Now().UTC().Format(time.RFC3339),
	}
	size = &info.SizeBytes
	detail["backup_path"] = destPath
	detail["sha256"] = info.SHA256
	detail["schema_version"] = info.SchemaVersion

	return successResponse("gateway_backup", res, requestID, "", "", started), receipt
}

type ExternalDependencyEvidence struct {
	Passed        bool   `json:"passed"`
	BinaryPath    string `json:"binary_path"`
	ResolvedPath  string `json:"resolved_path,omitempty"`
	Version       string `json:"version,omitempty"`
	SHA256        string `json:"sha256,omitempty"`
	SizeBytes     int64  `json:"size_bytes,omitempty"`
	TokenPath     string `json:"token_path"`
	TokenMode     string `json:"token_mode,omitempty"`
	TokenOwnerUID uint32 `json:"token_owner_uid,omitempty"`
	Message       string `json:"message"`
}

func inspectCloudflaredDependency(ctx context.Context, binaryPath, tokenPath string) ExternalDependencyEvidence {
	evidence := ExternalDependencyEvidence{
		BinaryPath: binaryPath,
		TokenPath:  tokenPath,
	}

	if ctx.Err() != nil {
		evidence.Message = "cloudflared fingerprint observation cancelled or deadline exhausted"
		return evidence
	}
	resolved, err := filepath.EvalSymlinks(binaryPath)
	if err != nil {
		evidence.Message = "cloudflared binary is unavailable: " + err.Error()
		return evidence
	}
	evidence.ResolvedPath = resolved

	info, err := os.Stat(resolved)
	if err != nil {
		evidence.Message = "cloudflared binary stat failed: " + err.Error()
		return evidence
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 || info.Size() <= 0 {
		evidence.Message = "cloudflared binary is not a non-empty regular executable file"
		return evidence
	}
	evidence.SizeBytes = info.Size()

	tokenInfo, err := os.Lstat(tokenPath)
	if err != nil {
		evidence.Message = "Cloudflare token metadata is unavailable: " + err.Error()
		return evidence
	}
	if tokenInfo.Mode()&os.ModeSymlink != 0 || !tokenInfo.Mode().IsRegular() || tokenInfo.Size() <= 0 {
		evidence.Message = "Cloudflare token must be a non-empty regular file and not a symlink"
		return evidence
	}
	evidence.TokenMode = fmt.Sprintf("%04o", tokenInfo.Mode().Perm())

	stat, ok := tokenInfo.Sys().(*syscall.Stat_t)
	if !ok {
		evidence.Message = "Cloudflare token ownership metadata is unavailable"
		return evidence
	}
	evidence.TokenOwnerUID = stat.Uid
	if int(stat.Uid) != os.Getuid() {
		evidence.Message = fmt.Sprintf("Cloudflare token owner uid=%d does not match gateway uid=%d", stat.Uid, os.Getuid())
		return evidence
	}
	if tokenInfo.Mode().Perm()&0o077 != 0 {
		evidence.Message = "Cloudflare token permissions are too broad; group/other access must be removed"
		return evidence
	}

	// Verify inexpensive prerequisites before hashing the external binary.
	digest, err := fingerprintObservedFile(ctx, binaryPath, info)
	if err != nil {
		if ctx.Err() != nil {
			evidence.Message = "cloudflared fingerprint observation cancelled or deadline exhausted"
		} else {
			evidence.Message = "cloudflared binary changed or could not be fingerprinted"
		}
		return evidence
	}
	currentResolved, resolveErr := filepath.EvalSymlinks(binaryPath)
	currentToken, tokenErr := os.Lstat(tokenPath)
	if resolveErr != nil || currentResolved != resolved || tokenErr != nil || !sameObservedFile(tokenInfo, currentToken) {
		evidence.Message = "cloudflared binary path or private token metadata changed during observation"
		return evidence
	}
	currentStat, ok := currentToken.Sys().(*syscall.Stat_t)
	if !ok || currentStat.Uid != stat.Uid {
		evidence.Message = "Cloudflare token ownership changed during observation"
		return evidence
	}
	if ctx.Err() != nil {
		evidence.Message = "cloudflared fingerprint observation cancelled or deadline exhausted"
		return evidence
	}
	evidence.SHA256 = digest

	evidence.Passed = true
	evidence.Message = "cloudflared binary SHA-256 fingerprint and private token metadata verified"
	return evidence
}

type DoctorOptions struct {
	CheckTargets bool `json:"check_targets"`
	Verbose      bool `json:"verbose"`
}

type DoctorCheck struct {
	Name     string `json:"name"`
	Passed   bool   `json:"passed"`
	Message  string `json:"message"`
	Severity string `json:"severity"`
	Required bool   `json:"required"`
}

func (c *Core) privilegeHygieneChecks(ctx context.Context) []DoctorCheck {
	return []DoctorCheck{c.targetPrivilegeHygieneCheck(ctx), c.grantPrivilegeHygieneCheck(ctx)}
}

func (c *Core) targetPrivilegeHygieneCheck(ctx context.Context) DoctorCheck {
	targets, err := c.store.ListTargetDiagnostics(ctx)
	if err != nil {
		return DoctorCheck{
			Name: "Privilege Hygiene: Target Policies", Passed: false,
			Message:  "unable to inspect Target privilege policies: " + err.Error(),
			Severity: "warning", Required: false,
		}
	}
	var alwaysAllow, invalidPolicies []string
	for _, target := range targets {
		if !target.Enabled {
			continue
		}
		name, err := policy.NormalizePrivilegePolicy(target.PrivilegePolicy)
		if err != nil {
			invalidPolicies = append(invalidPolicies, target.ID)
		} else if name == "always_allow" {
			alwaysAllow = append(alwaysAllow, target.ID)
		}
	}
	sort.Strings(alwaysAllow)
	sort.Strings(invalidPolicies)

	targetCheck := DoctorCheck{
		Name: "Privilege Hygiene: Target Policies", Passed: len(alwaysAllow) == 0 && len(invalidPolicies) == 0,
		Message:  "no enabled Targets use always_allow",
		Severity: "warning", Required: false,
	}
	if len(alwaysAllow) > 0 {
		targetCheck.Message = "enabled Targets using persistent always_allow: " + strings.Join(alwaysAllow, ", ")
	}
	if len(invalidPolicies) > 0 {
		message := "enabled Targets with invalid privilege policy: " + strings.Join(invalidPolicies, ", ")
		if len(alwaysAllow) > 0 {
			targetCheck.Message += "; " + message
		} else {
			targetCheck.Message = message
		}
	}

	return targetCheck
}

func (c *Core) grantPrivilegeHygieneCheck(ctx context.Context) DoctorCheck {
	var broadAdmin []string
	err := c.store.VisitGrants(ctx, "", func(grant registry.Grant) {
		if targetScope, projectScope, broad := policy.BroadTargetAdminScope(grant); broad {
			broadAdmin = append(broadAdmin, fmt.Sprintf("%s:%s/%s", grant.ClientID, targetScope, projectScope))
		}
	})
	if err != nil {
		return DoctorCheck{
			Name: "Privilege Hygiene: target_admin Scope", Passed: false,
			Message:  "unable to inspect target_admin grants: " + err.Error(),
			Severity: "warning", Required: false,
		}
	}
	sort.Strings(broadAdmin)

	grantCheck := DoctorCheck{
		Name: "Privilege Hygiene: target_admin Scope", Passed: len(broadAdmin) == 0,
		Message:  "no enabled target_admin grants use wildcard scope",
		Severity: "warning", Required: false,
	}
	if len(broadAdmin) > 0 {
		grantCheck.Message = "enabled target_admin grants with wildcard scope: " + strings.Join(broadAdmin, ", ")
	}
	return grantCheck
}

func (c *Core) GatewayDoctor(ctx context.Context, requestID string, opts DoctorOptions) Response {
	return c.gatewayDoctor(ctx, requestID, opts, applianceSystemdAvailable, httpEndpointReady)
}

func (c *Core) gatewayDoctor(ctx context.Context, requestID string, opts DoctorOptions, applianceAvailable func() bool, endpointReady func(context.Context, string) (bool, string)) Response {
	return c.gatewayDoctorAuthorized(ctx, requestID, "", opts, applianceAvailable, endpointReady)
}

func (c *Core) gatewayDoctorAuthorized(ctx context.Context, requestID, principal string, opts DoctorOptions, applianceAvailable func() bool, endpointReady func(context.Context, string) (bool, string)) Response {
	started := time.Now()
	check := func(notStarted bool) *Response {
		return c.recheckApplianceDiagnostic(ctx, principal, "gateway_doctor", requestID, started, notStarted)
	}
	if blocked := check(true); blocked != nil {
		return *blocked
	}
	checks := []DoctorCheck{{
		Name:     "Gateway Core Health",
		Passed:   true,
		Message:  "Core is initialized and responding",
		Severity: "error",
		Required: true,
	}}
	checks = append(checks, c.privilegeHygieneChecks(ctx)...)

	dbHealthy := c.store != nil && c.store.DB() != nil
	checks = append(checks, DoctorCheck{
		Name: "Database Connection", Passed: dbHealthy,
		Message: "SQLite registry store connected", Severity: "error", Required: true,
	})

	integrity := ""
	if dbHealthy {
		if err := c.store.DB().QueryRowContext(ctx, "PRAGMA integrity_check;").Scan(&integrity); err != nil {
			integrity = "query failed: " + err.Error()
		}
	}
	integrityPassed := integrity == "ok"
	integMsg := "PRAGMA integrity_check passed: ok"
	if !integrityPassed {
		integMsg = "Database integrity check failed: " + integrity
	}
	checks = append(checks, DoctorCheck{
		Name: "Database Integrity", Passed: integrityPassed,
		Message: integMsg, Severity: "error", Required: true,
	})

	checks = append(checks, diskResourceCheck(getDiskInfo("/")))

	checks = append(checks, memoryResourceCheck(getMemoryInfo()))

	targetStatus := "SKIP"
	targetMsg := "Target probes not requested"
	if opts.CheckTargets {
		targets, err := c.store.ListTargetDiagnostics(ctx)
		if err != nil {
			checks = append(checks, DoctorCheck{
				Name: "Target Registry", Passed: false, Message: err.Error(), Severity: "error", Required: true,
			})
			targetStatus, targetMsg = "FAIL", "Unable to enumerate targets"
		} else {
			probed := 0
			failed := 0
			adbSkipped := 0
			for _, summary := range targets {
				if !summary.Enabled {
					continue
				}
				if summary.Platform == registry.AndroidADBPlatform {
					adbSkipped++
					checks = append(checks, DoctorCheck{Name: "Target " + summary.ID, Passed: false, Message: "ADB diagnostic not evaluated by SSH Doctor; use explicit android_status or Admin Check Connection", Severity: "warning", Required: false})
					continue
				}
				probed++
				target, err := c.store.GetTargetRecord(ctx, summary.ID, false)
				if err != nil {
					failed++
					checks = append(checks, DoctorCheck{
						Name: "Target " + summary.ID, Passed: false, Message: err.Error(), Severity: "error", Required: true,
					})
					continue
				}
				if c.remote == nil {
					failed++
					checks = append(checks, DoctorCheck{
						Name: "Target " + summary.ID, Passed: false, Message: "remote transport unavailable", Severity: "error", Required: true,
					})
					continue
				}
				if blocked := check(false); blocked != nil {
					return *blocked
				}
				hostname, _, err := observeTargetHostname(ctx, c.remote, target)
				if blocked := check(false); blocked != nil {
					return *blocked
				}
				if err != nil {
					failed++
					checks = append(checks, DoctorCheck{
						Name: "Target " + summary.ID, Passed: false, Message: err.Error(), Severity: "error", Required: true,
					})
					continue
				}
				checks = append(checks, DoctorCheck{
					Name: "Target " + summary.ID, Passed: true,
					Message: "reachable: " + hostname, Severity: "error", Required: true,
				})
			}
			switch {
			case probed == 0:
				targetStatus, targetMsg = "WARN", "No enabled SSH targets to probe"
				if adbSkipped == 0 {
					targetMsg = "No enabled targets configured"
				}
				checks = append(checks, DoctorCheck{
					Name: "Target Connectivity", Passed: false, Message: targetMsg, Severity: "warning", Required: true,
				})
			case failed > 0:
				targetStatus, targetMsg = "FAIL", fmt.Sprintf("%d of %d target probes failed", failed, probed)
			case adbSkipped > 0:
				targetStatus, targetMsg = "WARN", fmt.Sprintf("%d SSH target(s) reachable; %d ADB target(s) not evaluated", probed, adbSkipped)
			default:
				targetStatus, targetMsg = "PASS", fmt.Sprintf("%d target(s) reachable", probed)
			}
		}
	}

	if blocked := check(false); blocked != nil {
		return *blocked
	}
	applianceStatus := "WARN"
	applianceMsg := "systemd appliance checks unavailable on this platform"
	mcpAdapterStatus := "SKIP"
	mcpAdapterMsg := "MCP readiness not evaluated"
	tunnelStatus := "SKIP"
	tunnelMsg := "optional tunnel not evaluated"
	geminiStatus := "SKIP"
	geminiMsg := "optional Gemini ingress not evaluated"
	cloudflareStatus := "SKIP"
	cloudflareMsg := "optional Cloudflare connector not evaluated"
	var cloudflareDependency *ExternalDependencyEvidence

	if applianceAvailable() {
		units := observeDoctorUnits(ctx)
		adminActive := units[gatewayAdminServiceUnit].state(false) == "active"
		mcpActive := units[gatewayMCPServiceUnit].state(false) == "active"
		adminReady, adminReadyMsg := endpointReady(ctx, "http://127.0.0.1/login")
		servicesPassed := adminActive && mcpActive && adminReady
		checks = append(checks,
			DoctorCheck{
				Name: "Admin Service", Passed: adminActive,
				Message: doctorUnitStateMessage(gatewayAdminServiceUnit, units[gatewayAdminServiceUnit]), Severity: "error", Required: true,
			},
			DoctorCheck{
				Name: "Admin Readiness", Passed: adminReady,
				Message: adminReadyMsg, Severity: "error", Required: true,
			},
			DoctorCheck{
				Name: "MCP Service", Passed: mcpActive,
				Message: doctorUnitStateMessage(gatewayMCPServiceUnit, units[gatewayMCPServiceUnit]), Severity: "error", Required: true,
			},
		)

		mcpReady, mcpReadyMsg := endpointReady(ctx, "http://127.0.0.1:8090/ready")
		checks = append(checks, DoctorCheck{
			Name: "MCP Readiness", Passed: mcpReady,
			Message: mcpReadyMsg, Severity: "error", Required: true,
		})
		mcpAdapterStatus, mcpAdapterMsg = "FAIL", mcpReadyMsg
		if mcpReady {
			mcpAdapterStatus, mcpAdapterMsg = "PASS", mcpReadyMsg
		}

		timerActive := units[gatewayMaintenanceTimerUnit].state(false) == "active"
		checks = append(checks, DoctorCheck{
			Name: "Maintenance Timer", Passed: timerActive,
			Message: doctorUnitStateMessage(gatewayMaintenanceTimerUnit, units[gatewayMaintenanceTimerUnit]), Severity: "warning", Required: true,
		})

		switch units[gatewayNetworkRecoveryTimerUnit].enablement() {
		case "enabled":
			recoveryTimer := units[gatewayNetworkRecoveryTimerUnit]
			recoveryServiceState := units[gatewayNetworkRecoveryServiceUnit].state(false)
			recoveryPassed := recoveryTimer.state(false) == "active" && (recoveryServiceState == "active" || recoveryServiceState == "inactive")
			recoveryMessage := doctorUnitStateMessage(gatewayNetworkRecoveryTimerUnit, recoveryTimer) + "; " + doctorUnitStateMessage(gatewayNetworkRecoveryServiceUnit, units[gatewayNetworkRecoveryServiceUnit])
			checks = append(checks, DoctorCheck{Name: "Network Recovery", Passed: recoveryPassed, Message: recoveryMessage, Severity: "warning", Required: false})
		case "unknown":
			checks = append(checks, unknownDoctorEnablement("Network Recovery", gatewayNetworkRecoveryTimerUnit))
		}

		postbootPassed := true
		if os.Getenv("MCP_GATEWAY_POSTBOOT") != "1" {
			postbootPassed = units[gatewayPostbootServiceUnit].state(false) == "active"
			checks = append(checks, DoctorCheck{
				Name: "Post-Boot Verification", Passed: postbootPassed,
				Message: doctorUnitStateMessage(gatewayPostbootServiceUnit, units[gatewayPostbootServiceUnit]), Severity: "error", Required: true,
			})
		}

		applianceStatus, applianceMsg = "FAIL", "required appliance service/readiness checks failed"
		if servicesPassed && mcpReady && timerActive && postbootPassed {
			applianceStatus, applianceMsg = "PASS", "Admin/MCP services, readiness, and maintenance timer verified"
		}

		switch units[gatewayTunnelServiceUnit].enablement() {
		case "enabled":
			tunnelMsg = doctorUnitStateMessage(gatewayTunnelServiceUnit, units[gatewayTunnelServiceUnit])
			if units[gatewayTunnelServiceUnit].state(false) == "active" {
				tunnelStatus = "PASS"
			} else {
				tunnelStatus = "WARN"
				checks = append(checks, DoctorCheck{Name: "Optional Tunnel", Passed: false, Message: tunnelMsg, Severity: "warning", Required: false})
			}
		case "disabled":
			tunnelStatus, tunnelMsg = "SKIP", "not enabled"
		default:
			check := unknownDoctorEnablement("Optional Tunnel", gatewayTunnelServiceUnit)
			tunnelStatus, tunnelMsg = "WARN", check.Message
			checks = append(checks, check)
		}

		switch units[gatewayGeminiServiceUnit].enablement() {
		case "enabled":
			geminiActive := units[gatewayGeminiServiceUnit].state(false) == "active"
			geminiPassed := geminiActive
			geminiMsg = doctorUnitStateMessage(gatewayGeminiServiceUnit, units[gatewayGeminiServiceUnit])
			if geminiActive {
				geminiPassed, geminiMsg = endpointReady(ctx, "http://127.0.0.1:8092/ready")
			}
			geminiStatus = "PASS"
			if !geminiPassed {
				geminiStatus = "WARN"
			}
			checks = append(checks, DoctorCheck{Name: "Gemini MCP Ingress", Passed: geminiPassed, Message: geminiMsg, Severity: "warning", Required: false})
		case "disabled":
			geminiStatus, geminiMsg = "SKIP", "not enabled"
		default:
			check := unknownDoctorEnablement("Gemini MCP Ingress", gatewayGeminiServiceUnit)
			geminiStatus, geminiMsg = "WARN", check.Message
			checks = append(checks, check)
		}

		switch units[gatewayCloudflaredServiceUnit].enablement() {
		case "enabled":
			cloudflareActive := units[gatewayCloudflaredServiceUnit].state(false) == "active"
			dependency := inspectCloudflaredDependency(ctx, cloudflaredBinaryPath, cloudflaredTokenPath)
			cloudflareDependency = &dependency
			cloudflarePassed := cloudflareActive && dependency.Passed
			cloudflareMsg = doctorUnitStateMessage(gatewayCloudflaredServiceUnit, units[gatewayCloudflaredServiceUnit]) + "; " + dependency.Message
			cloudflareStatus = "PASS"
			if !cloudflarePassed {
				cloudflareStatus = "WARN"
			}
			checks = append(checks, DoctorCheck{Name: "Cloudflare Connector", Passed: cloudflarePassed, Message: cloudflareMsg, Severity: "warning", Required: false})
		case "disabled":
			cloudflareStatus, cloudflareMsg = "SKIP", "not enabled"
		default:
			check := unknownDoctorEnablement("Cloudflare Connector", gatewayCloudflaredServiceUnit)
			cloudflareStatus, cloudflareMsg = "WARN", check.Message
			checks = append(checks, check)
		}
	} else {
		checks = append(checks, DoctorCheck{
			Name: "Appliance Services", Passed: false,
			Message: applianceMsg, Severity: "warning", Required: false,
		})
	}

	registered, enabled, err := c.store.ClientCounts(ctx)
	clientStatus := "SKIP"
	clientMsg := fmt.Sprintf("%d enabled of %d registered clients; external access not tested", enabled, registered)
	clientCheck := DoctorCheck{Name: "Client Registry", Passed: true, Message: clientMsg, Severity: "error", Required: true}
	if err != nil {
		clientStatus, clientMsg = "FAIL", "Client Registry inventory unavailable"
		clientCheck.Passed = false
		clientCheck.Message = clientMsg + ": " + err.Error()
	}
	checks = append(checks, clientCheck)

	controlPath := map[string]any{
		"appliance":         map[string]string{"status": applianceStatus, "message": applianceMsg},
		"client_entrypoint": map[string]string{"status": clientStatus, "message": clientMsg},
		"tunnel":            map[string]string{"status": tunnelStatus, "message": tunnelMsg},
		"gemini_ingress":    map[string]string{"status": geminiStatus, "message": geminiMsg},
		"cloudflare_tunnel": map[string]string{"status": cloudflareStatus, "message": cloudflareMsg},
		"mcp_adapter":       map[string]string{"status": mcpAdapterStatus, "message": mcpAdapterMsg},
		"gateway_core":      map[string]string{"status": "PASS", "message": "Core initialized with current Registry schema"},
		"targets":           map[string]string{"status": targetStatus, "message": targetMsg},
	}

	if ctx.Err() != nil {
		checks = append(checks, DoctorCheck{Name: "Diagnostic deadline", Passed: false, Message: "Diagnostic cancelled or timed out; coverage incomplete", Severity: "error", Required: true})
	}
	passedCnt, failedCnt, warnCnt := summarizeDoctorChecks(checks)

	overall := "HEALTHY"
	if failedCnt > 0 {
		overall = "ERROR"
	} else if warnCnt > 0 {
		overall = "WARNING"
	}

	res := map[string]any{
		"control_path":       controlPath,
		"status":             overall,
		"checks_count":       len(checks),
		"passed":             passedCnt,
		"failed":             failedCnt,
		"warnings":           warnCnt,
		"checks":             checks,
		"database_integrity": integrity,
	}
	if cloudflareDependency != nil {
		res["external_dependencies"] = map[string]any{
			"cloudflared": *cloudflareDependency,
		}
	}
	if opts.Verbose {
		res["database_path"] = c.dbPath()
		res["backup_dir"] = c.backupDir()
	}

	durMS := time.Since(started).Milliseconds()
	_ = c.store.RecordActivity(ctx, registry.Activity{
		Actor:      nonEmpty(principal, "system"),
		Action:     "DOCTOR_CHECK",
		DurationMS: &durMS,
		Success:    failedCnt == 0,
		Detail:     mustJSON(map[string]any{"status": overall, "passed": passedCnt, "failed": failedCnt, "warnings": warnCnt, "request_id": requestID}),
	})

	if blocked := check(false); blocked != nil {
		return *blocked
	}
	if overall == "ERROR" {
		return errorResponseWithResult("gateway_doctor", "DOCTOR_FAILED", "Doctor detected required check failures", res, requestID, "", "", started)
	}
	return successResponse("gateway_doctor", res, requestID, "", "", started)
}

func summarizeDoctorChecks(checks []DoctorCheck) (passed, failed, warnings int) {
	for _, check := range checks {
		switch {
		case check.Passed:
			passed++
		case check.Required:
			failed++
		default:
			warnings++
		}
	}
	return passed, failed, warnings
}

func (c *Core) GatewayMaintenance(ctx context.Context, requestID, actor string) Response {
	return c.gatewayMaintenance(ctx, requestID, actor, c.GatewayDoctor)
}

func (c *Core) gatewayMaintenance(ctx context.Context, requestID, actor string, doctor func(context.Context, string, DoctorOptions) Response) Response {
	return c.gatewayMaintenanceAuthorized(ctx, requestID, actor, "", doctor)
}

func (c *Core) gatewayMaintenanceAuthorized(ctx context.Context, requestID, actor, principal string, doctor func(context.Context, string, DoctorOptions) Response) (response Response) {
	started := time.Now()
	requestID = lifecycleRequestID(requestID)
	phases := map[string]int64{}
	if blocked := c.operationalGate(ctx, "gateway_maintenance", requestID, "", ""); blocked != nil {
		return responseFromMap(blocked)
	}
	unlock, err := lockMaintenance(c.backupDir())
	if err != nil {
		return errorResponse("gateway_maintenance", "MAINTENANCE_LOCK_FAILED", err.Error(), requestID, "", "", started)
	}
	defer unlock()
	if err := c.recordAuditRequired(ctx, actor, "MAINTENANCE_ATTEMPT", "", "", map[string]any{"request_id": requestID}, started); err != nil {
		r := errorResponse("gateway_maintenance", "AUDIT_UNAVAILABLE", "Audit sink is unavailable for a critical operation", requestID, "", "", started)
		r.Error.NotStarted = true
		return r
	}

	detail := map[string]any{"request_id": requestID, "phase_timings_ms": phases}
	defer func() {
		if err := c.finishLifecycleAudit(ctx, actor, "MAINTENANCE_RUN", detail, nil, response, started); err != nil {
			message := "Maintenance outcome audit could not be persisted. Verify current state before retrying."
			if response.OK {
				res := response.Result.(map[string]any)
				res["maintenance_complete"] = false
				res["message"] = "Maintenance operations executed but final audit evidence is missing"
				message = "Maintenance operations executed but final audit evidence could not be persisted"
			}
			response = lifecycleAuditFailure(response, message, started)
		}
		response.DurationMS = durationMS(started)
	}()

	if blocked := c.recheckLifecycle(ctx, principal, "gateway_maintenance", requestID, started); blocked != nil {
		return *blocked
	}
	cutoff, err := c.store.ActivityHighWatermark(ctx)
	if err != nil {
		return errorResponse("gateway_maintenance", "ACTIVITY_RETENTION_FAILED", err.Error(), requestID, "", "", started)
	}
	phaseStarted := time.Now()
	bakResp, guard := c.gatewayBackupAuthorized(ctx, requestID, actor, principal, "gateway_maintenance", "")
	phases["backup"] = durationMS(phaseStarted)
	if !bakResp.OK {
		detail["backup_error_code"] = bakResp.Error.Code
		message := "Maintenance backup failed: " + bakResp.Error.Message
		// A verified backup may exist even though its final audit failed.
		// Preserve the evidence, but never proceed to rotation or retention.
		if result, ok := bakResp.Result.(map[string]any); ok && result["backup_created"] == true {
			detail["backup_sha256"] = result["sha256"]
			return errorResponseWithResult("gateway_maintenance", "BACKUP_FAILED", message, map[string]any{
				"backup_created": result["backup_path"], "backup_sha256": result["sha256"],
				"backup_size_bytes": result["size_bytes"], "maintenance_complete": false, "phase_timings_ms": phases,
			}, requestID, "", "", started)
		}
		r := errorResponse("gateway_maintenance", "BACKUP_FAILED", message, requestID, "", "", started)
		r.Error.NotStarted = bakResp.Error.NotStarted
		return r
	}
	bakResult, _ := bakResp.Result.(map[string]any)
	bakPath, _ := bakResult["backup_path"].(string)
	bakSize, _ := bakResult["size_bytes"].(int64)
	bakHash, _ := bakResult["sha256"].(string)
	detail["backup_sha256"] = bakHash
	var denied *Response
	checkCurrent := func(checkCtx context.Context) error {
		denied = c.recheckLifecycle(checkCtx, principal, "gateway_maintenance", requestID, started)
		if denied != nil {
			detail["authorization_changed"] = true
			return errors.New(denied.Error.Message)
		}
		return nil
	}
	partialDenied := func(pruned int, activityPruned int64) Response {
		return errorResponseWithResult("gateway_maintenance", denied.Error.Code, "Maintenance stopped after backup: "+denied.Error.Message, map[string]any{
			"backup_created": bakPath, "backup_sha256": bakHash, "backup_size_bytes": bakSize,
			"pruned_backups_count": pruned, "pruned_activity_count": activityPruned,
			"maintenance_complete": false, "phase_timings_ms": phases,
		}, requestID, "", "", started)
	}
	if err := checkCurrent(ctx); err != nil {
		return partialDenied(0, 0)
	}
	phaseStarted = time.Now()
	// The publication was already hashed and bound to its exact inode by
	// BackupWithReceipt. Recheck that same guard, never reconstruct it from
	// the public result, and retain the same checks before each retention batch.
	if err := guard.Recheck(ctx); err != nil {
		detail["backup_receipt_recheck_failed"] = true
		return errorResponseWithResult("gateway_maintenance", "ACTIVITY_RETENTION_FAILED", "Cannot match verified backup receipt: "+err.Error(), map[string]any{
			"backup_created": bakPath, "backup_sha256": bakHash, "pruned_activity_count": int64(0), "maintenance_complete": false, "phase_timings_ms": phases, "backup_receipt_recheck_failed": true,
		}, requestID, "", "", started)
	}
	verifyReceipt := func(checkCtx context.Context) error {
		err := guard.Recheck(checkCtx)
		if err != nil {
			detail["backup_receipt_recheck_failed"] = true
		}
		return err
	}
	snapshot, err := registry.OpenReadOnlyStore(ctx, bakPath)
	if err != nil {
		return errorResponse("gateway_maintenance", "ACTIVITY_RETENTION_FAILED", "Cannot open verified backup", requestID, "", "", started)
	}
	backedUp, err := snapshot.ActivityHighWatermark(ctx)
	closeErr := snapshot.Close()
	if err != nil || closeErr != nil || backedUp < cutoff || verifyReceipt(ctx) != nil {
		return errorResponse("gateway_maintenance", "ACTIVITY_RETENTION_FAILED", "Backup does not cover retention cutoff", requestID, "", "", started)
	}

	phases["snapshot_validation"] = durationMS(phaseStarted)
	phaseStarted = time.Now()
	backupsDir := c.backupDir()
	entries, err := os.ReadDir(backupsDir)
	if err != nil {
		return errorResponse("gateway_maintenance", "BACKUP_ENUMERATION_FAILED", "Failed to enumerate backup directory: "+err.Error(), requestID, "", "", started)
	}
	groups := map[string][]string{
		"gateway_backup_":     {},
		installerBackupPrefix: {},
		"pre_restore_":        {},
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !strings.HasSuffix(entry.Name(), ".db") {
			continue
		}
		for prefix := range groups {
			if strings.HasPrefix(entry.Name(), prefix) {
				groups[prefix] = append(groups[prefix], filepath.Join(backupsDir, entry.Name()))
				break
			}
		}
	}
	// Enumerate backups before observing installer state. A new staged
	// snapshot created after this enumeration cannot be a prune candidate.
	var protectedRollbackBackup string
	var rollbackErr error
	if len(groups[installerBackupPrefix]) > 3 {
		protectedRollbackBackup, rollbackErr = currentRollbackBackup(ctx, backupsDir, filepath.Dir(c.dbPath()))
		if rollbackErr != nil {
			detail["rollback_rotation_skipped"] = true
			detail["rollback_rotation_reason"] = rollbackErr.Error()
		}
	}
	prunedCount := 0
	for prefix, files := range groups {
		if prefix == installerBackupPrefix && rollbackErr != nil {
			continue
		}
		keep := 3
		if prefix == "gateway_backup_" {
			keep = 5
		}
		if err := verifyReceipt(ctx); err != nil {
			return errorResponseWithResult("gateway_maintenance", "ACTIVITY_RETENTION_FAILED", "Verified backup unavailable before rotation: "+err.Error(), map[string]any{
				"backup_created": bakPath, "backup_sha256": bakHash, "pruned_activity_count": int64(0), "pruned_backups_count": prunedCount, "maintenance_complete": false, "phase_timings_ms": phases, "backup_receipt_recheck_failed": true,
			}, requestID, "", "", started)
		}
		if err := checkCurrent(ctx); err != nil {
			return partialDenied(prunedCount, 0)
		}
		pruned, err := pruneManagedBackupsChecked(ctx, files, keep, protectedRollbackBackup, checkCurrent, bakPath)
		prunedCount += pruned
		detail["pruned"] = prunedCount
		if denied != nil {
			return partialDenied(prunedCount, 0)
		}
		if err != nil {
			phases["backup_rotation"] = durationMS(phaseStarted)
			return errorResponseWithResult("gateway_maintenance", "BACKUP_PRUNE_FAILED", "Failed to prune old backup: "+err.Error(), map[string]any{
				"backup_created": bakPath, "backup_sha256": bakHash, "pruned_backups_count": prunedCount,
				"maintenance_complete": false, "rollback_rotation_skipped": rollbackErr != nil, "phase_timings_ms": phases,
			}, requestID, "", "", started)
		}
	}
	detail["pruned"] = prunedCount

	// Doctor already performs the required live Registry integrity check.
	// Reuse its explicit evidence instead of scanning the same database twice.
	phases["backup_rotation"] = durationMS(phaseStarted)
	phaseStarted = time.Now()
	if err := checkCurrent(ctx); err != nil {
		return partialDenied(prunedCount, 0)
	}
	docResp := doctor(ctx, requestID, DoctorOptions{})
	phases["doctor"] = durationMS(phaseStarted)
	docResult, ok := docResp.Result.(map[string]any)
	if !ok {
		return errorResponse("gateway_maintenance", "DOCTOR_FAILED", "Doctor returned an invalid result", requestID, "", "", started)
	}
	integrity, _ := docResult["database_integrity"].(string)
	if integrity != "ok" {
		return errorResponse("gateway_maintenance", "DATABASE_INTEGRITY_FAILED", "SQLite integrity check failed or unavailable: "+nonEmpty(integrity, "UNKNOWN"), requestID, "", "", started)
	}
	if !docResp.OK {
		return errorResponse("gateway_maintenance", "DOCTOR_FAILED", "Doctor execution failed", requestID, "", "", started)
	}
	docStatus, _ := docResult["status"].(string)
	detail["doctor_status"] = docStatus
	if docStatus == "" || docStatus == "ERROR" {
		return errorResponse("gateway_maintenance", "DOCTOR_FAILED", "Doctor reported "+nonEmpty(docStatus, "UNKNOWN"), requestID, "", "", started)
	}

	// Reserve the existing SQLite busy timeout for final audit/response.
	// A canceled batch rolls back; previously committed batches stay audited.
	pruneCtx := ctx
	if deadline, ok := ctx.Deadline(); ok {
		var cancel context.CancelFunc
		pruneCtx, cancel = context.WithDeadline(ctx, deadline.Add(-5*time.Second))
		defer cancel()
	}
	phaseStarted = time.Now()
	activityPruned, err := c.store.PruneBackedUpActivityChecked(pruneCtx, cutoff, nonEmpty(actor, "mcp-local"), bakHash, verifyReceipt, checkCurrent)
	phases["retention"] = durationMS(phaseStarted)
	detail["pruned_activity_count"] = activityPruned
	if denied != nil {
		return partialDenied(prunedCount, activityPruned)
	}
	if err != nil {
		// Each committed batch already contains its required audit event.
		// Preserve its progress and backup identity without claiming completion.
		return errorResponseWithResult("gateway_maintenance", "ACTIVITY_RETENTION_FAILED", err.Error(), map[string]any{
			"backup_created": bakPath, "backup_sha256": bakHash, "pruned_activity_count": activityPruned, "maintenance_complete": false, "phase_timings_ms": phases,
			"pruned_backups_count": prunedCount, "rollback_rotation_skipped": rollbackErr != nil, "backup_receipt_recheck_failed": detail["backup_receipt_recheck_failed"] == true,
		}, requestID, "", "", started)
	}

	if err := checkCurrent(ctx); err != nil {
		return partialDenied(prunedCount, activityPruned)
	}
	disk := getDiskInfo("/")
	mem := getMemoryInfo()
	secStatus := getSecurityUpdatesStatus(ctx)
	res := map[string]any{
		"message":                   "Appliance maintenance executed successfully",
		"maintenance_complete":      rollbackErr == nil,
		"rollback_rotation_skipped": rollbackErr != nil,
		"backup_created":            bakPath,
		"backup_size_bytes":         bakSize,
		"backup_sha256":             bakHash,
		"phase_timings_ms":          phases,
		"pruned_backups_count":      prunedCount,
		"pruned_activity_count":     activityPruned,
		"database_integrity":        integrity,
		"doctor_status":             docStatus,
		"security_updates":          secStatus.Summary,
		"security_updates_evidence": secStatus,
		"resources": map[string]any{
			"disk_free_gb":        disk["root_free_gb"],
			"memory_available_mb": mem["available_mb"],
		},
		"completed_at": time.Now().UTC().Format(time.RFC3339),
	}

	if rollbackErr != nil {
		message := "Installer rollback metadata is unavailable; pre-install snapshots were retained: " + rollbackErr.Error()
		res["message"] = message
		res["rollback_rotation_reason"] = rollbackErr.Error()
		return errorResponseWithResult("gateway_maintenance", "ROLLBACK_METADATA_UNAVAILABLE", message, res, requestID, "", "", started)
	}
	return successResponse("gateway_maintenance", res, requestID, "", "", started)
}

// A filesystem lock serializes maintenance across the Admin, MCP and CLI
// processes. The persistent file is never removed while another process may
// hold its inode. The kernel releases the lock on process exit.
func lockMaintenance(dir string) (func(), error) {
	if err := os.MkdirAll(dir, 0750); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(filepath.Join(dir, ".maintenance.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		file.Close()
		return nil, fmt.Errorf("maintenance already running or lock unavailable: %w", err)
	}
	return func() { _ = file.Close() }, nil
}

var scheduleReboot = scheduleRebootWithLogind

func scheduleRebootWithLogind(ctx context.Context, when time.Time) error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("controlled appliance reboot is supported only on Linux")
	}
	if _, err := exec.LookPath("busctl"); err != nil {
		return fmt.Errorf("systemd busctl is unavailable: %w", err)
	}
	cmd := exec.CommandContext(
		ctx,
		"busctl",
		"call",
		"org.freedesktop.login1",
		"/org/freedesktop/login1",
		"org.freedesktop.login1.Manager",
		"ScheduleShutdown",
		"st",
		"reboot",
		strconv.FormatInt(when.UnixMicro(), 10),
	)
	output, err := cmd.CombinedOutput()
	if err != nil {
		message := strings.TrimSpace(string(output))
		if message == "" {
			message = err.Error()
		}
		return fmt.Errorf("logind rejected reboot scheduling: %s", message)
	}
	return nil
}

func (c *Core) GatewayReboot(ctx context.Context, requestID, actor string, confirm bool) Response {
	return c.gatewayRebootAuthorized(ctx, requestID, actor, "", confirm)
}

func (c *Core) gatewayRebootAuthorized(ctx context.Context, requestID, actor, principal string, confirm bool) (response Response) {
	started := time.Now()
	requestID = lifecycleRequestID(requestID)
	if blocked := c.operationalGate(ctx, "gateway_reboot", requestID, "", ""); blocked != nil {
		return responseFromMap(blocked)
	}
	if !confirm {
		return errorResponse("gateway_reboot", "INVALID_ARGUMENTS", "Appliance reboot requires explicit confirmation parameter 'confirm=true'", requestID, "", "", started)
	}
	detail := map[string]any{"request_id": requestID}
	if err := c.recordAuditRequired(ctx, actor, "REBOOT_ATTEMPT", "", "", detail, started); err != nil {
		r := errorResponse("gateway_reboot", "AUDIT_UNAVAILABLE", "Audit sink is unavailable for a critical operation", requestID, "", "", started)
		r.Error.NotStarted = true
		return r
	}
	defer func() {
		if err := c.finishLifecycleAudit(ctx, actor, "REBOOT_SCHEDULE", detail, nil, response, started); err != nil {
			message := "Reboot scheduling outcome audit could not be persisted. Verify appliance state before retrying."
			if response.OK {
				message = "Reboot scheduling was accepted by logind, but final audit evidence could not be persisted. Verify appliance state before retrying."
			}
			response = lifecycleAuditFailure(response, message, started)
		}
		response.DurationMS = durationMS(started)
	}()

	if blocked := c.recheckLifecycle(ctx, principal, "gateway_reboot", requestID, started); blocked != nil {
		return *blocked
	}
	when := time.Now().Add(2 * time.Second)
	if err := scheduleReboot(ctx, when); err != nil {
		return errorResponse("gateway_reboot", "REBOOT_SCHEDULE_FAILED", err.Error(), requestID, "", "", started)
	}
	detail["scheduled_for"] = when.UTC().Format(time.RFC3339Nano)

	return successResponse("gateway_reboot", map[string]any{
		"reboot_scheduled": true,
		"message":          "Controlled appliance reboot accepted by systemd-logind",
		"requested_by":     actor,
		"timestamp":        time.Now().UTC().Format(time.RFC3339),
	}, requestID, "", "", started)
}

func getUptimeSeconds(path string) any {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return nil
	}
	val, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || !finiteObservation(val) || val < 0 || val >= float64(math.MaxInt64) {
		return nil
	}
	// Keep whole seconds without native-int overflow on ARMv6.
	return int64(val)
}

func finiteObservation(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0)
}

func getCPULoad(path string) map[string]any {
	out := map[string]any{"1m": nil, "5m": nil, "15m": nil}
	data, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	fields := strings.Fields(string(data))
	if len(fields) < 3 {
		return out
	}
	var values [3]float64
	for i := range values {
		v, err := strconv.ParseFloat(fields[i], 64)
		if err != nil || !finiteObservation(v) || v < 0 {
			return out
		}
		rounded := round2(v)
		if !finiteObservation(rounded) {
			return out
		}
		values[i] = rounded
	}
	out["1m"], out["5m"], out["15m"] = values[0], values[1], values[2]
	return out
}

func memoryResourceCheck(mem map[string]any) DoctorCheck {
	check := DoctorCheck{Name: "Memory Resources", Severity: "warning", Message: "Memory observation unavailable"}
	if avail, ok := mem["available_mb"].(int); ok {
		check.Passed = avail >= 50
		check.Message = fmt.Sprintf("Memory available: %v MB", avail)
		if !check.Passed {
			check.Message = fmt.Sprintf("Low available memory: %v MB", avail)
		}
	}
	return check
}

func unknownMemoryInfo() map[string]any {
	return map[string]any{"available": false, "total_mb": nil, "available_mb": nil, "used_mb": nil}
}

func getMemoryInfo() map[string]any {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return unknownMemoryInfo()
	}
	defer f.Close()
	return parseMemoryInfo(f)
}

func parseMemoryInfo(r io.Reader) map[string]any {
	var totalKB, availKB uint64
	var haveTotal, haveAvailable bool
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		key, value, _ := strings.Cut(scanner.Text(), ":")
		if key != "MemTotal" && key != "MemAvailable" {
			continue
		}
		fields := strings.Fields(value)
		if len(fields) != 2 || fields[1] != "kB" {
			return unknownMemoryInfo()
		}
		n, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil || n/1024 > uint64(math.MaxInt) {
			return unknownMemoryInfo()
		}
		switch key {
		case "MemTotal":
			if haveTotal {
				return unknownMemoryInfo()
			}
			totalKB, haveTotal = n, true
		case "MemAvailable":
			if haveAvailable {
				return unknownMemoryInfo()
			}
			availKB, haveAvailable = n, true
		}
	}
	if scanner.Err() != nil || !haveTotal || !haveAvailable || totalKB == 0 || availKB > totalKB {
		return unknownMemoryInfo()
	}
	return map[string]any{
		"available": true, "total_mb": int(totalKB / 1024),
		"available_mb": int(availKB / 1024), "used_mb": int((totalKB - availKB) / 1024),
	}
}

// Observe zram0, not all swap devices. Linux exports allocator-inclusive
// memory usage in mm_stat; missing/invalid observations are not zero usage.
type zramStats struct {
	Available          bool    `json:"available"`
	OriginalBytes      uint64  `json:"original_bytes"`
	CompressedBytes    uint64  `json:"compressed_bytes"`
	AllocatedBytes     uint64  `json:"allocated_bytes"`
	PeakAllocatedBytes uint64  `json:"peak_allocated_bytes"`
	AllocatedMiB       float64 `json:"allocated_mib"`
	OriginalMiB        float64 `json:"original_mib"`
	PeakMiB            float64 `json:"peak_mib"`
	Algorithm          string  `json:"algorithm,omitempty"`
}

func readZRAMStats(dir string) zramStats {
	data, err := os.ReadFile(filepath.Join(dir, "mm_stat"))
	if err != nil {
		return zramStats{}
	}
	fields := strings.Fields(string(data))
	if len(fields) < 5 {
		return zramStats{}
	}
	var values [5]uint64
	for i := range values {
		n, err := strconv.ParseUint(fields[i], 10, 64)
		if err != nil {
			return zramStats{}
		}
		values[i] = n
	}
	out := zramStats{Available: true, OriginalBytes: values[0], CompressedBytes: values[1], AllocatedBytes: values[2], PeakAllocatedBytes: values[4],
		AllocatedMiB: round2(float64(values[2]) / (1024 * 1024)), OriginalMiB: round2(float64(values[0]) / (1024 * 1024)), PeakMiB: round2(float64(values[4]) / (1024 * 1024))}
	if algorithms, err := os.ReadFile(filepath.Join(dir, "comp_algorithm")); err == nil {
		for _, field := range strings.Fields(string(algorithms)) {
			if len(field) > 2 && strings.HasPrefix(field, "[") && strings.HasSuffix(field, "]") {
				if out.Algorithm != "" {
					out.Algorithm = ""
					break
				}
				out.Algorithm = field[1 : len(field)-1]
			}
		}
	}
	return out
}

func getDiskInfo(path string) map[string]any {
	var stat syscall.Statfs_t
	err := syscall.Statfs(path, &stat)
	return diskInfoFromStat(stat, err)
}

func diskInfoFromStat(stat syscall.Statfs_t, err error) map[string]any {
	if err != nil || stat.Bsize <= 0 || stat.Blocks == 0 || stat.Bavail > stat.Blocks || stat.Blocks > math.MaxUint64/uint64(stat.Bsize) {
		return map[string]any{
			"available":       false,
			"root_total_gb":   nil,
			"root_used_gb":    nil,
			"root_free_gb":    nil,
			"root_used_pct":   nil,
			"root_free_bytes": nil,
		}
	}
	bsize := uint64(stat.Bsize)
	totalBytes := stat.Blocks * bsize
	freeBytes := stat.Bavail * bsize
	usedBytes := totalBytes - freeBytes

	gb := 1024.0 * 1024.0 * 1024.0
	totalGB := round2(float64(totalBytes) / gb)
	freeGB := round2(float64(freeBytes) / gb)
	usedGB := round2(float64(usedBytes) / gb)
	pct := round1((float64(usedBytes) / float64(totalBytes)) * 100.0)

	return map[string]any{
		"available":       true,
		"root_free_bytes": freeBytes,
		"root_total_gb":   totalGB,
		"root_used_gb":    usedGB,
		"root_free_gb":    freeGB,
		"root_used_pct":   pct,
	}
}

func diskResourceCheck(disk map[string]any) DoctorCheck {
	check := DoctorCheck{Name: "Storage Space", Severity: "warning", Required: false}
	free, ok := disk["root_free_bytes"].(uint64)
	if disk["available"] != true || !ok {
		check.Message = "Root storage observation unavailable"
	} else if free < 512*1024*1024 {
		check.Message = fmt.Sprintf("Low root disk space: %d MiB available (minimum 512 MiB)", free/(1024*1024))
	} else {
		check.Passed = true
		check.Message = fmt.Sprintf("Root storage available: %v GiB free (%.1f%% unavailable to unprivileged users)", disk["root_free_gb"], disk["root_used_pct"])
	}
	return check
}

func getTemperature(path string) any {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	val, err := strconv.ParseFloat(strings.TrimSpace(string(data)), 64)
	if err != nil || !finiteObservation(val) {
		return nil
	}
	return round1(val / 1000.0)
}

const (
	firmwareObservationLimit = 128
	serviceObservationLimit  = 16 * 1024
	observationStderrLimit   = 4 * 1024
)

// localObservationOutput requires a complete bounded transcript within the
// same command context. A direct child exiting is not enough: descendants
// may still hold its pipes, and successful exit must not mask truncation.
func localObservationOutput(parent context.Context, timeout time.Duration, stdoutLimit int, name string, args ...string) ([]byte, bool) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	if cmd.Err != nil || ctx.Err() != nil {
		return nil, false
	}
	stdout := processcapture.Buffer{Limit: stdoutLimit, OnTruncate: cancel}
	stderr := processcapture.Buffer{Limit: observationStderrLimit, OnTruncate: cancel}
	err := processcapture.Run(ctx, cmd, nil, &stdout, &stderr)
	if err != nil || ctx.Err() != nil || stdout.Truncated || stderr.Truncated {
		return nil, false
	}
	return stdout.Bytes(), true
}

func getThrottled(ctx context.Context) string {
	out, ok := localObservationOutput(ctx, 2*time.Second, firmwareObservationLimit, "vcgencmd", "get_throttled")
	if !ok {
		return "unknown"
	}
	// vcgencmd emits one named hexadecimal bitfield. Keep the measured
	// value (including historical flags) without interpreting arbitrary text.
	raw := string(out)
	if strings.HasSuffix(raw, "\r\n") {
		raw = strings.TrimSuffix(raw, "\r\n")
	} else {
		raw = strings.TrimSuffix(raw, "\n")
	}
	hexDigits, ok := strings.CutPrefix(raw, "throttled=0x")
	if !ok || len(hexDigits) == 0 || len(hexDigits) > 8 {
		return "unknown"
	}
	if _, err := strconv.ParseUint(hexDigits, 16, 32); err != nil {
		return "unknown"
	}
	return "0x" + hexDigits
}

func getServiceStates(ctx context.Context, services []string) map[string]string {
	if len(services) == 0 || !systemdAvailable() {
		return unknownServiceStates(services)
	}
	return observeServiceStates(ctx, services)
}

func observeServiceStates(ctx context.Context, services []string) map[string]string {
	output, ok := queryServiceStates(ctx, services)
	if !ok {
		return unknownServiceStates(services)
	}
	return parseServiceStates(string(output), services)
}

func queryServiceStates(ctx context.Context, services []string) ([]byte, bool) {
	args := append([]string{"show", "--no-pager", "--property=Id", "--property=ActiveState", "--property=LoadState", "--"}, services...)
	return localObservationOutput(ctx, 5*time.Second, serviceObservationLimit, "systemctl", args...)
}

func unknownServiceStates(services []string) map[string]string {
	states := make(map[string]string, len(services))
	for _, service := range services {
		states[service] = "unknown"
	}
	return states
}

func parseServiceStates(output string, services []string) map[string]string {
	return parseServiceStatesWithQuiescence(output, services, false)
}

func parseServiceStatesWithQuiescence(output string, services []string, quiescence bool) map[string]string {
	states := unknownServiceStates(services)
	for id, unit := range parseUnitObservations(output, services, false) {
		states[id] = unit.state(quiescence)
	}
	return states
}

type unitObservation struct {
	load, active, fileState string
}

func (u unitObservation) state(quiescence bool) string {
	if quiescence && u.load == "not-found" && u.active == "inactive" {
		return "inactive"
	}
	if u.load != "loaded" && !(quiescence && u.load == "masked") {
		return "unknown"
	}
	switch u.active {
	case "active", "reloading":
		return "active"
	case "failed", "inactive":
		return u.active
	default:
		return "unknown"
	}
}

// Parse the selected properties without conflating unknown with inactive.
// A malformed record may name a previously observed unit: scan the complete
// record to invalidate its prior evidence, even after an earlier bad line.
func parseUnitObservations(output string, services []string, includeFileState bool) map[string]unitObservation {
	wanted := make(map[string]bool, len(services))
	for _, service := range services {
		wanted[service] = true
	}
	states := make(map[string]unitObservation, len(services))
	seen := make(map[string]bool, len(services))
	output = strings.ReplaceAll(output, "\r\n", "\n")
	for _, block := range strings.Split(strings.Trim(output, "\n"), "\n\n") {
		if block == "" {
			continue
		}
		var id string
		var unit unitObservation
		var idSeen, loadSeen, activeSeen, fileSeen, attributed bool
		valid := true
		for _, line := range strings.Split(block, "\n") {
			key, value, ok := strings.Cut(line, "=")
			if !ok || (value == "" && key != "UnitFileState") {
				valid = false
				continue
			}
			switch key {
			case "Id":
				if wanted[value] {
					attributed = true
					if seen[value] {
						valid = false
					}
					seen[value] = true
					delete(states, value)
				}
				if idSeen {
					valid = false
				}
				idSeen, id = true, value
			case "LoadState":
				if loadSeen {
					valid = false
				}
				loadSeen, unit.load = true, value
			case "ActiveState":
				if activeSeen {
					valid = false
				}
				activeSeen, unit.active = true, value
			case "UnitFileState":
				if !includeFileState || fileSeen {
					valid = false
				}
				fileSeen, unit.fileState = true, value
			default:
				valid = false
			}
		}
		if !valid || !idSeen || !loadSeen || !activeSeen || (includeFileState && !fileSeen) {
			if !attributed {
				return nil
			}
			continue
		}
		if wanted[id] {
			states[id] = unit
		}
	}
	return states
}

func systemdAvailable() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return false
	}
	_, err := exec.LookPath("systemctl")
	return err == nil
}

func applianceSystemdAvailable() bool {
	if !systemdAvailable() {
		return false
	}
	for _, path := range []string{
		"/etc/systemd/system/mcp-gateway-admin.service",
		"/etc/systemd/system/mcp-gateway-mcp.service",
	} {
		if _, err := os.Stat(path); err != nil {
			return false
		}
	}
	return true
}

// SecurityUpdatesEvidence describes only the observed local files. These
// fields never imply installation, runtime status or effective apt policy;
// those would require independent observations of the relevant authorities.
type SecurityUpdatesEvidence struct {
	Summary                     string `json:"-"`
	LogState                    string `json:"log_state"`
	ConfigurationState          string `json:"configuration_state"`
	EffectivePolicyVerified     bool   `json:"effective_policy_verified"`
	AutomaticRebootVerified     bool   `json:"automatic_reboot_verified"`
	ServiceStateVerified        bool   `json:"service_state_verified"`
	PackageInstallationVerified bool   `json:"package_installation_verified"`
}

func getSecurityUpdatesStatus(ctx context.Context) SecurityUpdatesEvidence {
	return securityUpdatesStatus(ctx, "/var/log/unattended-upgrades/unattended-upgrades.log", "/etc/apt/apt.conf.d/50unattended-upgrades")
}

// Limit maintenance's optional status observation on the memory-constrained appliance.
const securityUpdatesLogTailBytes = 64 * 1024

func securityUpdateFileState(path string) (string, os.FileInfo) {
	fi, err := os.Lstat(path)
	switch {
	case os.IsNotExist(err):
		return "absent", nil
	case err != nil:
		return "unavailable", nil
	case !fi.Mode().IsRegular():
		return "non_regular", nil
	default:
		return "present", fi
	}
}

func securityUpdatesStatus(ctx context.Context, logPath, confPath string) (evidence SecurityUpdatesEvidence) {
	evidence.LogState, evidence.ConfigurationState = "unavailable", "unavailable"
	// A human-readable legacy string is kept; the structured evidence
	// distinguishes absent, unreadable, nonregular, blank and observed logs.
	const limit = "; effective update policy, automatic reboot, service state and installation not verified"
	defer func() { evidence.Summary += limit }()
	if ctx.Err() != nil {
		evidence.Summary = "Security update file observation unavailable"
		return
	}
	var fi os.FileInfo
	evidence.ConfigurationState, _ = securityUpdateFileState(confPath)
	evidence.LogState, fi = securityUpdateFileState(logPath)
	if evidence.LogState != "present" {
		evidence.Summary = "Security update log " + evidence.LogState + "; configuration file " + evidence.ConfigurationState
		return
	}
	unavailable := func() {
		evidence.LogState = "unavailable"
		evidence.Summary = "Security update log could not be read consistently"
	}
	file, err := openObservedRegularFile(logPath, fi)
	if err != nil {
		unavailable()
		return
	}
	// One extra byte permits recognising a line boundary at the window edge.
	offset := max(int64(0), fi.Size()-securityUpdatesLogTailBytes-1)
	data := make([]byte, fi.Size()-offset)
	var readErr error
	if len(data) > 0 {
		_, readErr = file.ReadAt(data, offset)
	}
	stateErr := verifyObservedRegularFile(logPath, file, fi)
	closeErr := file.Close()
	if readErr != nil || stateErr != nil || closeErr != nil || ctx.Err() != nil {
		unavailable()
		return
	}
	lines := data
	if offset > 0 {
		// Do not present a leading fragment or stale entry outside the window.
		if i := bytes.IndexByte(lines, '\n'); i >= 0 {
			lines = lines[i+1:]
		} else {
			lines = nil
		}
	}
	lines = bytes.TrimSpace(lines)
	if len(lines) == 0 {
		if offset > 0 {
			evidence.LogState = "no_recent_entry"
			evidence.Summary = "No complete recent security update log entry in the bounded observation"
		} else {
			evidence.LogState = "empty"
			evidence.Summary = "Security update log is blank"
		}
		return
	}
	if i := bytes.LastIndexByte(lines, '\n'); i >= 0 {
		lines = bytes.TrimSpace(lines[i+1:])
	}
	evidence.LogState = "observed_text"
	// A final unterminated record can be partial, so say text, not a completed
	// upgrade, current status or verification of security-only policy.
	evidence.Summary = "Last observed security update log text: " + string(lines)
	return
}

// Check cancellation between reads of the root-owned runtime binary; never
// infer a valid digest from an interrupted read or an earlier verification.
type deploymentContextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r deploymentContextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

// These are small installer-written metadata files, not runtime payloads.
// Bound reads even if a file grows after the initial metadata check.
func readDeploymentMetadata(path string, limit int64) ([]byte, os.FileInfo, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, nil, errors.New("invalid deployment metadata file")
	}
	f, err := openObservedRegularFile(path, info)
	if err != nil {
		return nil, nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	stateErr := verifyObservedRegularFile(path, f, info)
	closeErr := f.Close()
	if err != nil {
		return nil, nil, err
	}
	if int64(len(data)) > limit {
		return nil, nil, errors.New("deployment metadata exceeds size limit")
	}
	if int64(len(data)) != info.Size() || stateErr != nil || closeErr != nil {
		return nil, nil, errors.New("deployment metadata changed during observation")
	}
	return data, info, nil
}

// Deployment evidence must have one unambiguous value for every top-level
// member. The ordinary map decoder silently accepts the last duplicate.
func decodeDeploymentRecord(data []byte) (map[string]any, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("deployment record is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	first, err := dec.Token()
	if err != nil || first != json.Delim('{') {
		return nil, errors.New("deployment record is not a JSON object")
	}
	out := make(map[string]any)
	for dec.More() {
		token, err := dec.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return nil, errors.New("deployment record has an invalid member")
		}
		if _, exists := out[key]; exists {
			return nil, errors.New("deployment record contains duplicate members")
		}
		var value any
		if err := dec.Decode(&value); err != nil {
			return nil, errors.New("deployment record has an invalid value")
		}
		out[key] = value
	}
	if last, err := dec.Token(); err != nil || last != json.Delim('}') {
		return nil, errors.New("deployment record is incomplete")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("deployment record has trailing data")
	}
	return out, nil
}

func validDeploymentHex(value string, size int) bool {
	if len(value) != size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func loadDeploymentProvenance(ctx context.Context) map[string]any {
	home := os.Getenv("MCP_GATEWAY_HOME")
	if home == "" {
		home = "/home/mcp-gateway"
	}

	runtimeDir := filepath.Join(home, "mcp-gateway")
	paths := []string{
		filepath.Join(runtimeDir, ".deployment.json"),
		filepath.Join(home, ".config", "mcp-gateway", "deployment.json"),
	}
	for _, provPath := range paths {
		data, recordInfo, err := readDeploymentMetadata(provPath, 64*1024)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return map[string]any{"available": false, "verified": false, "verification_message": "deployment record is unreadable or exceeds size limit"}
		}
		out, err := decodeDeploymentRecord(data)
		if err != nil {
			return map[string]any{"available": false, "verified": false, "verification_message": err.Error()}
		}
		// This is a live observation, never a field supplied by the record.
		delete(out, "live_adapter_sha256")
		out["available"] = true

		recordedVerified, _ := out["verified"].(bool)
		out["recorded_verified"] = recordedVerified
		out["verified"] = false

		expectedCommit, _ := out["commit"].(string)
		expectedAdapter, _ := out["adapter_sha256"].(string)
		runtimeName, _ := out["runtime"].(string)
		if !recordedVerified || expectedCommit == "" || expectedAdapter == "" || runtimeName != "go-only" {
			out["verification_message"] = "deployment record is incomplete or was not previously accepted"
			return out
		}

		// The deployer records a full Git SHA-1 and SHA-256, never an
		// abbreviated commit or malformed expected digest. Reject before hashing.
		if !validDeploymentHex(expectedCommit, 20) || !validDeploymentHex(expectedAdapter, 32) {
			out["verification_message"] = "deployment record has an invalid commit or adapter SHA-256"
			return out
		}

		markerPath := filepath.Join(runtimeDir, ".deployed-git-sha")
		deployedSHA, markerInfo, err := readDeploymentMetadata(markerPath, 4096)
		if err != nil || strings.TrimSpace(string(deployedSHA)) != expectedCommit {
			out["verification_message"] = "live deployed commit does not match deployment record"
			return out
		}

		if ctx.Err() != nil {
			out["verification_message"] = "deployment verification budget exhausted; live adapter not verified"
			return out
		}
		adapterPath := filepath.Join(runtimeDir, "bin", "mcp-gateway-adapter")
		adapterInfo, err := os.Stat(adapterPath)
		if err != nil {
			out["verification_message"] = "live adapter is unavailable"
			return out
		}
		liveAdapter, err := fingerprintObservedFile(ctx, adapterPath, adapterInfo)
		if ctx.Err() != nil {
			out["verification_message"] = "deployment verification budget exhausted; live adapter not verified"
			return out
		}
		if err != nil {
			out["verification_message"] = "live adapter is invalid, changed or could not be hashed"
			return out
		}
		// Hashing can take seconds on the appliance. Recheck the complete
		// evidence set, including the precedence of the runtime record, before
		// publishing the digest as live. These are metadata checks, not another
		// full hash or a promise of atomic observation across files.
		recordNow, recordErr := os.Stat(provPath)
		markerNow, markerErr := os.Stat(markerPath)
		adapterNow, adapterErr := os.Stat(adapterPath)
		primaryUnchanged := true
		if provPath != paths[0] {
			_, primaryErr := os.Stat(paths[0])
			primaryUnchanged = errors.Is(primaryErr, os.ErrNotExist)
		}
		if ctx.Err() != nil {
			out["verification_message"] = "deployment verification budget exhausted; live adapter not verified"
			return out
		}
		if recordErr != nil || markerErr != nil || adapterErr != nil || !primaryUnchanged ||
			!sameObservedFile(recordInfo, recordNow) || !sameObservedFile(markerInfo, markerNow) ||
			!sameObservedFile(adapterInfo, adapterNow) {
			out["verification_message"] = "deployment record, commit marker, or live adapter changed during observation"
			return out
		}
		out["live_adapter_sha256"] = liveAdapter
		if !strings.EqualFold(liveAdapter, expectedAdapter) {
			out["verification_message"] = "live adapter SHA-256 does not match deployment record"
			return out
		}

		out["verified"] = true
		out["verification_message"] = "live commit, runtime, and adapter SHA-256 match deployment record"
		return out
	}
	return map[string]any{"available": false, "verified": false}
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}
