package policy

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"mcp-gateway-adapter/internal/registry"
)

const TargetPrivilegeCapability = "target_admin"

var reservedInternalClientIDs = map[string]struct{}{
	"local":  {},
	"admin":  {},
	"system": {},
	"test":   {},
}

func IsReservedInternalClientID(value string) bool {
	_, ok := reservedInternalClientIDs[strings.TrimSpace(value)]
	return ok
}

func GrantCapabilities() []string {
	seen := map[string]struct{}{
		TargetPrivilegeCapability: {},
		"*":                       {},
	}
	for _, capabilities := range ToolCapabilities {
		for _, capability := range capabilities {
			capability = strings.TrimSpace(capability)
			if capability != "" {
				seen[capability] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for capability := range seen {
		out = append(out, capability)
	}
	sort.Strings(out)
	return out
}

func IsGrantCapability(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" || strings.Contains(value, ",") {
		return false
	}
	for _, capability := range GrantCapabilities() {
		if value == capability {
			return true
		}
	}
	return false
}

var ToolCapabilities = map[string][]string{
	"android_status":      {"android_status"},
	"health":              {"health", "read", "*"},
	"list_targets":        {"read", "list_targets", "*"},
	"target_status":       {"read", "target_status", "*"},
	"list_directory":      {"read", "list_directory", "*"},
	"file_stat":           {"read", "file_stat", "*"},
	"read_file":           {"read", "read_file", "*"},
	"git_status":          {"read", "git_status", "*"},
	"run_task":            {"execute", "run_task", "tasks", "*"},
	"write_file":          {"write", "write_file", "*"},
	"append_file":         {"write", "append_file", "*"},
	"delete_file":         {"write", "delete_file", "*"},
	"copy_file":           {"write", "copy_file", "*"},
	"move_file":           {"write", "move_file", "*"},
	"mkdir":               {"write", "mkdir", "*"},
	"search":              {"read", "search", "*"},
	"run_command":         {"target_shell", "execute", "run_command", "environment_management", "system_package_management", "*"},
	"gateway_status":      {"admin", "status", "*"},
	"gateway_doctor":      {"admin", "doctor", "*"},
	"gateway_backup":      {"admin", "backup", "*"},
	"gateway_maintenance": {"admin", "maintenance", "*"},
	"gateway_reboot":      {"admin", "reboot", "*"},
}

var mutatingTools = map[string]bool{
	"write_file":  true,
	"append_file": true,
	"delete_file": true,
	"copy_file":   true,
	"move_file":   true,
	"mkdir":       true,
}

type Decision struct {
	Allowed bool
	Code    string
	Reason  string
}

func allow() Decision {
	return Decision{Allowed: true}
}

func deny(code, reason string) Decision {
	return Decision{Allowed: false, Code: code, Reason: code + ": " + reason}
}

func AuthorizeClient(
	ctx context.Context,
	store *registry.Store,
	clientID, targetID, projectID, toolName string,
	forCatalog bool,
) (Decision, error) {
	return authorizeClient(ctx, store, clientID, targetID, projectID, toolName, forCatalog, nil)
}

// AuthorizedScope is the exact scoped configuration read by ordinary policy.
// It is point-in-time evidence, not a reusable authorization token.
// Reserved internal Clients bypass ordinary policy and return an empty scope.
// AuthorizedScope contains scoped configuration; Task definitions are populated
// only for run_task, whose authorization requires the complete Task read.
type AuthorizedScope struct {
	Target  registry.Target
	Project registry.Project
}

func AuthorizeClientWithScope(ctx context.Context, store *registry.Store, clientID, targetID, projectID, toolName string) (Decision, AuthorizedScope, error) {
	var scope AuthorizedScope
	decision, err := authorizeClient(ctx, store, clientID, targetID, projectID, toolName, false, &scope)
	if err != nil || !decision.Allowed {
		return decision, AuthorizedScope{}, err
	}
	return decision, scope, err
}

func authorizeClient(ctx context.Context, store *registry.Store, clientID, targetID, projectID, toolName string, forCatalog bool, scope *AuthorizedScope) (Decision, error) {
	clientID = strings.TrimSpace(clientID)
	upperClientID := strings.ToUpper(clientID)
	if clientID == "" || upperClientID == "NONE" || upperClientID == "ANONYMOUS" {
		return deny("ANONYMOUS_CLIENT_DENIED", "Client identity required"), nil
	}

	if IsReservedInternalClientID(clientID) {
		return allow(), nil
	}

	allowedCaps, ok := ToolCapabilities[toolName]
	if !ok {
		return deny("TOOL_NOT_RECOGNIZED", fmt.Sprintf("Tool '%s' not in gateway catalog", toolName)), nil
	}

	client, err := store.GetClient(ctx, clientID)
	if err != nil {
		if registry.ErrorCode(err) == "CLIENT_NOT_FOUND" {
			return deny("CLIENT_NOT_FOUND", fmt.Sprintf("Client '%s' is not registered", clientID)), nil
		}
		return Decision{}, fmt.Errorf("load client: %w", err)
	}
	if !client.Enabled {
		return deny("CLIENT_DISABLED", fmt.Sprintf("Client '%s' is disabled", clientID)), nil
	}

	// Evaluate matching grants as they stream. Always consume the complete
	// typed scan: a later unreadable row must invalidate an earlier match.
	active, matched := false, false
	err = store.VisitGrants(ctx, clientID, func(grant registry.Grant) {
		if !grant.Enabled {
			return
		}
		active = true
		if !matched {
			matched = grantMatchesTool(grant, allowedCaps, toolName, targetID, projectID, forCatalog)
		}
	})
	if err != nil {
		return Decision{}, fmt.Errorf("load client grants: %w", err)
	}
	if !active {
		return deny("TOOL_NOT_ALLOWED", fmt.Sprintf("Client '%s' has no active grants", clientID)), nil
	}

	if !matched {
		return deny("TOOL_NOT_ALLOWED", fmt.Sprintf("Client '%s' lacks grant capability for tool '%s'", clientID, toolName)), nil
	}

	if forCatalog {
		return allow(), nil
	}

	gatewayEnabled, err := store.GetRequiredBoolSetting(ctx, "gateway_enabled")
	if err != nil {
		return Decision{}, err
	}
	if !gatewayEnabled && toolName != "health" {
		return deny("GATEWAY_DISABLED", "Global kill switch is active"), nil
	}

	if toolName == "run_command" {
		shellEnabled, err := store.GetSetting(ctx, "shell_enabled", "false")
		if err != nil {
			return Decision{}, err
		}
		if strings.ToLower(shellEnabled) != "true" {
			return deny("TARGET_SHELL_DISABLED", "Trusted target shell execution is disabled"), nil
		}
	}

	if targetID != "" {
		target, err := store.GetTargetRecord(ctx, targetID, false)
		if err != nil {
			switch registry.ErrorCode(err) {
			case "TARGET_DISABLED":
				return deny("TARGET_DISABLED", fmt.Sprintf("Target '%s' is disabled", targetID)), nil
			case "UNKNOWN_TARGET":
				return deny("TARGET_NOT_FOUND", fmt.Sprintf("Target '%s' is not configured", targetID)), nil
			default:
				return Decision{}, fmt.Errorf("load target: %w", err)
			}
		}
		if scope != nil {
			scope.Target = target
		}
		if target.Platform == registry.AndroidADBPlatform && toolName != "android_status" {
			return deny("TRANSPORT_UNSUPPORTED", "ADB target permits only explicit android_status diagnostics"), nil
		}
		if toolName == "android_status" && !registry.IsAndroidPlatform(target.Platform) {
			return deny("TRANSPORT_UNSUPPORTED", "android_status requires an Android Target"), nil
		}
		if toolName == "android_status" && !target.ADBEnabled {
			return deny("ADB_DISABLED", "ADB access is disabled for this Target"), nil
		}
	}

	projectWriteAllowed := false
	if targetID != "" && projectID != "" {
		// Only task execution depends on Task definitions. Preserve its
		// complete-read contract; unrelated operations need the typed
		// Project record, not the entire task inventory.
		loadProject := store.GetProjectRecord
		if toolName == "run_task" {
			loadProject = store.GetProject
		}
		project, err := loadProject(ctx, targetID, projectID, false)
		if err != nil {
			switch registry.ErrorCode(err) {
			case "PROJECT_DISABLED":
				return deny("PROJECT_DISABLED", fmt.Sprintf("Project '%s' is disabled", projectID)), nil
			case "UNKNOWN_PROJECT":
				return deny("PROJECT_NOT_FOUND", fmt.Sprintf("Project '%s' not found in target '%s'", projectID, targetID)), nil
			case "TARGET_DISABLED":
				return deny("TARGET_DISABLED", fmt.Sprintf("Target '%s' is disabled", targetID)), nil
			case "UNKNOWN_TARGET":
				return deny("TARGET_NOT_FOUND", fmt.Sprintf("Target '%s' is not configured", targetID)), nil
			default:
				return Decision{}, fmt.Errorf("load project: %w", err)
			}
		}
		if scope != nil {
			scope.Project = project
		}
		projectWriteAllowed = project.Write
	}

	if mutatingTools[toolName] {
		writesEnabled, err := store.GetSetting(ctx, "writes_enabled", "false")
		if err != nil {
			return Decision{}, err
		}
		if strings.ToLower(writesEnabled) != "true" {
			return deny("WRITES_DISABLED", "Global writes are disabled"), nil
		}
		if targetID != "" && projectID != "" && !projectWriteAllowed {
			return deny("WRITE_NOT_ALLOWED", fmt.Sprintf("Write disabled for project '%s'", projectID)), nil
		}
	}

	return allow(), nil
}

func AuthorizePrivilegeRequest(
	ctx context.Context,
	store *registry.Store,
	clientID, targetID, projectID string,
) (Decision, error) {
	clientID = strings.TrimSpace(clientID)
	if clientID == "" {
		return deny("PRIVILEGE_GRANT_REQUIRED", "Explicit target_admin capability is required"), nil
	}

	client, err := store.GetClient(ctx, clientID)
	if err != nil {
		if registry.ErrorCode(err) == "CLIENT_NOT_FOUND" {
			return deny("PRIVILEGE_GRANT_REQUIRED", fmt.Sprintf("Client '%s' is not registered", clientID)), nil
		}
		return Decision{}, fmt.Errorf("load privilege client: %w", err)
	}
	if !client.Enabled {
		return deny("PRIVILEGE_GRANT_REQUIRED", fmt.Sprintf("Client '%s' is disabled", clientID)), nil
	}

	matched := false
	err = store.VisitGrants(ctx, clientID, func(grant registry.Grant) {
		if !matched && grantCapabilityMatches(grant, []string{TargetPrivilegeCapability}, false) && grantScopeMatches(grant, targetID, projectID) {
			matched = true
		}
	})
	if err != nil {
		return Decision{}, fmt.Errorf("load privilege grants: %w", err)
	}
	if matched {
		return allow(), nil
	}

	return deny(
		"PRIVILEGE_GRANT_REQUIRED",
		fmt.Sprintf("Client '%s' requires an explicit %s grant for %s/%s", clientID, TargetPrivilegeCapability, targetID, projectID),
	), nil
}

// The same predicate serves catalog and invocation; only the established
// catalog-mode scope deferral differs. ADB never inherits generic wildcard.
func grantMatchesTool(grant registry.Grant, allowedCaps []string, toolName, targetID, projectID string, forCatalog bool) bool {
	if toolName == "android_status" && (grant.TargetID == "" || grant.TargetID == "*" || grant.ProjectID != "*") {
		return false
	}
	return grantCapabilityMatches(grant, allowedCaps, toolName != "android_status") && (forCatalog || grantToolScopeMatches(toolName, grant, targetID, projectID))
}

func grantCapabilityMatches(
	grant registry.Grant,
	allowedCapabilities []string,
	allowCapabilityWildcard bool,
) bool {
	if !grant.Enabled {
		return false
	}

	capability := strings.TrimSpace(grant.Capability)
	for _, allowed := range allowedCapabilities {
		if capability == allowed {
			return true
		}
	}
	return allowCapabilityWildcard && capability == "*"
}

func grantToolScopeMatches(toolName string, grant registry.Grant, targetID, projectID string) bool {
	switch toolName {
	case "health", "list_targets", "gateway_status", "gateway_doctor":
		// These tools expose read-only gateway/target inventory and have no
		// resource scope in their request contract. Capability is still required,
		// but a Project-scoped capability must not make the advertised tool unusable.
		return true
	case "android_status":
		return targetID != "" && grant.TargetID == targetID && projectID == "" && grant.ProjectID == "*"
	case "target_status":
		// Target status has a Target dimension but no Project dimension.
		// Missing Target is left to argument validation instead of changing the
		// error into a scope denial.
		if strings.TrimSpace(targetID) == "" {
			return true
		}
		return grantTargetScopeMatches(grant, targetID)
	default:
		return grantScopeMatches(grant, targetID, projectID)
	}
}

func normalizedGrantScope(value string) string {
	scope := strings.TrimSpace(value)
	if scope == "" {
		return "*"
	}
	return scope
}

// BroadTargetAdminScope reports the normalized configured wildcard scope of
// an enabled explicit target_admin grant. Use the authorization semantics,
// including legacy whitespace and empty scopes, not raw Registry text.
// It does not prove effective Client access, which has additional gates.
func BroadTargetAdminScope(grant registry.Grant) (targetScope, projectScope string, broad bool) {
	if !grantCapabilityMatches(grant, []string{TargetPrivilegeCapability}, false) {
		return "", "", false
	}
	targetScope, projectScope = normalizedGrantScope(grant.TargetID), normalizedGrantScope(grant.ProjectID)
	return targetScope, projectScope, targetScope == "*" || projectScope == "*"
}

func grantTargetScopeMatches(grant registry.Grant, targetID string) bool {
	targetScope := normalizedGrantScope(grant.TargetID)
	if targetID == "" {
		return targetScope == "*"
	}
	return targetScope == "*" || targetScope == targetID
}

func grantScopeMatches(grant registry.Grant, targetID, projectID string) bool {
	if !grantTargetScopeMatches(grant, targetID) {
		return false
	}
	projectScope := normalizedGrantScope(grant.ProjectID)

	if projectID == "" {
		if projectScope != "*" {
			return false
		}
	} else if projectScope != "*" && projectScope != projectID {
		return false
	}
	return true
}

func CatalogForClient(ctx context.Context, store *registry.Store, clientID string, tools []string) ([]string, error) {
	if strings.TrimSpace(clientID) == "" || strings.EqualFold(strings.TrimSpace(clientID), "NONE") ||
		strings.EqualFold(strings.TrimSpace(clientID), "ANONYMOUS") {
		return []string{}, nil
	}
	if IsReservedInternalClientID(clientID) {
		return append([]string(nil), tools...), nil
	}

	out := make([]string, 0, len(tools))
	known := false
	for _, tool := range tools {
		if _, ok := ToolCapabilities[tool]; ok {
			known = true
			break
		}
	}
	// Preserve empty/unknown-only precedence without touching Registry.
	if !known {
		return out, nil
	}
	clientID = strings.TrimSpace(clientID)
	client, err := store.GetClient(ctx, clientID)
	if err != nil {
		if registry.ErrorCode(err) == "CLIENT_NOT_FOUND" {
			return out, nil
		}
		return nil, fmt.Errorf("load client: %w", err)
	}
	if !client.Enabled {
		return out, nil
	}
	// A catalog is one ephemeral grant observation, not a per-tool database
	// query or persistent authorization cache. Invocation still rechecks.
	matched := make([]bool, len(tools))
	err = store.VisitGrants(ctx, clientID, func(grant registry.Grant) {
		if !grant.Enabled {
			return
		}
		for i, tool := range tools {
			if matched[i] {
				continue
			}
			if caps, ok := ToolCapabilities[tool]; ok {
				matched[i] = grantMatchesTool(grant, caps, tool, "", "", true)
			}
		}
	})
	if err != nil {
		return nil, fmt.Errorf("load client grants: %w", err)
	}
	// Keep caller ordering and duplicates exactly as before.
	for i, tool := range tools {
		if matched[i] {
			out = append(out, tool)
		}
	}
	return out, nil
}
