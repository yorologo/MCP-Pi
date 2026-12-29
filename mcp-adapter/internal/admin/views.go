package admin

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/flosch/pongo2/v6"
	"golang.org/x/sys/unix"
	"mcp-gateway-adapter/internal/buildinfo"
	"mcp-gateway-adapter/internal/core"
	"mcp-gateway-adapter/internal/discovery"
	"mcp-gateway-adapter/internal/policy"
	"mcp-gateway-adapter/internal/registry"
	"mcp-gateway-adapter/internal/remote"
)

func parseProjectTaskForm(r *http.Request) (string, registry.Task, error) {
	name := strings.TrimSpace(r.FormValue("task_name"))
	if name == "" {
		return "", registry.Task{}, fmt.Errorf("Task name is required")
	}
	argv, err := registry.DecodeTaskArgv(r.FormValue("argv_json"))
	if err != nil {
		return "", registry.Task{}, err
	}
	timeout := 30
	if rawTimeout := strings.TrimSpace(r.FormValue("timeout")); rawTimeout != "" {
		parsed, err := strconv.Atoi(rawTimeout)
		if err != nil || parsed < 1 || parsed > 3600 {
			return "", registry.Task{}, fmt.Errorf("Task timeout must be between 1 and 3600 seconds")
		}
		timeout = parsed
	}
	task := registry.Task{
		Argv:    argv,
		Timeout: timeout,
		Enabled: r.FormValue("task_enabled") == "on",
	}
	if err := task.ValidateDefinition(); err != nil {
		return "", registry.Task{}, err
	}
	return name, task, nil
}

func projectTaskRows(project registry.Project) []map[string]interface{} {
	names := make([]string, 0, len(project.Tasks))
	for name := range project.Tasks {
		names = append(names, name)
	}
	sort.Strings(names)
	rows := make([]map[string]interface{}, 0, len(names))
	for _, name := range names {
		task := project.Tasks[name]
		rawArgv, _ := json.Marshal(task.Argv)
		validationError := ""
		if err := task.ValidateDefinition(); err != nil {
			validationError = err.Error()
		}
		rows = append(rows, map[string]interface{}{
			"name":             name,
			"argv_json":        string(rawArgv),
			"timeout":          task.Timeout,
			"enabled":          task.Enabled,
			"validation_error": validationError,
			"task_revision":    task.ConfigRevision(project.TargetID, project.ID, name),
		})
	}
	return rows
}

func (s *Server) failStoreMutation(w http.ResponseWriter, r *http.Request, action, targetID, projectID string, err error) bool {
	if err == nil {
		return false
	}
	s.RecordAudit(r, action, targetID, projectID, false, "STORE_ERROR", err.Error(), false)
	http.Error(w, "Failed to persist requested change.", http.StatusInternalServerError)
	return true
}

func (s *Server) failStoreRead(w http.ResponseWriter, r *http.Request, action string, err error) bool {
	if err == nil {
		return false
	}
	s.RecordAudit(r, action, "", "", false, "STORE_ERROR", err.Error(), false)
	http.Error(w, "Required administrative data is unavailable.", http.StatusInternalServerError)
	return true
}

func parseTargetForm(r *http.Request, targetID string) (registry.Target, error) {
	if err := r.ParseForm(); err != nil {
		return registry.Target{}, fmt.Errorf("parse target form: %w", err)
	}
	id := strings.TrimSpace(targetID)
	if id == "" {
		id = strings.TrimSpace(r.FormValue("id"))
	}
	target := registry.Target{
		ID:              id,
		DisplayName:     strings.TrimSpace(r.FormValue("display_name")),
		Platform:        strings.ToLower(strings.TrimSpace(r.FormValue("platform"))),
		Host:            strings.TrimSpace(r.FormValue("host")),
		User:            strings.TrimSpace(r.FormValue("user")),
		SSHAlias:        strings.TrimSpace(r.FormValue("ssh_alias")),
		PrivilegeUser:   strings.TrimSpace(r.FormValue("privilege_user")),
		PrivilegePolicy: strings.TrimSpace(r.FormValue("privilege_policy")),
		Enabled:         r.FormValue("enabled") == "on",
	}
	if r.Form.Has("adb_serial") || r.Form.Has("adb_enabled") {
		return target, fmt.Errorf("Use the dedicated Android ADB configuration form")
	}
	var portErr error
	if target.Platform != registry.AndroidADBPlatform {
		target.Port, portErr = parseBoundedFormInt(r, "port", 1, 65535)
	}
	if _, err := registry.ValidateStableID(target.ID); err != nil {
		return target, fmt.Errorf("invalid target id: %w", err)
	}
	if target.Platform == registry.AndroidADBPlatform {
		if target.User != "" && target.User != "shell" {
			return target, fmt.Errorf("ADB targets do not accept SSH usernames")
		}
		target.Port = 0
		target.User = "shell"
		if target.PrivilegePolicy == "" {
			target.PrivilegePolicy = "never"
		}
		return target, registry.ValidateADBTarget(target)
	}
	if err := registry.ValidateADBTarget(target); err != nil {
		return target, err
	}
	if portErr != nil {
		return target, portErr
	}
	if target.Host == "" || target.User == "" {
		return target, fmt.Errorf("host and user are required")
	}
	switch target.Platform {
	case "linux", "windows", "android-termux":
	default:
		return target, fmt.Errorf("unsupported platform %q", r.FormValue("platform"))
	}

	privilegePolicy, err := policy.NormalizePrivilegePolicy(target.PrivilegePolicy)
	if err != nil {
		return target, err
	}
	target.PrivilegePolicy = privilegePolicy
	return target, nil
}

func parseBoundedFormInt(r *http.Request, key string, minValue, maxValue int) (int, error) {
	raw := strings.TrimSpace(r.FormValue(key))
	value, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer", key)
	}
	if value < minValue || value > maxValue {
		return 0, fmt.Errorf("%s must be between %d and %d", key, minValue, maxValue)
	}
	return value, nil
}

func parseIntSetting(raw, key string) (int, error) {
	value, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("setting %s has invalid integer value %q", key, raw)
	}
	return value, nil
}

// Invalid persisted file limits must not make the settings form inaccessible.
func fileLimitView(raw string) any {
	value, valid := registry.ParseFileByteLimit(raw)
	if !valid {
		return ""
	}
	return value
}

func getUptimeSec() int {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	parts := strings.Fields(string(data))
	if len(parts) == 0 {
		return 0
	}
	f, err := strconv.ParseFloat(parts[0], 64)
	if err != nil {
		return 0
	}
	return int(f)
}

func coreResponseStatus(res core.Response) (bool, string) {
	if res.OK {
		return true, ""
	}
	if res.Error != nil && res.Error.Message != "" {
		return false, res.Error.Message
	}
	return false, "unknown error"
}

func safeLocalRedirect(val string) string {
	val = strings.TrimSpace(val)
	if val == "" || strings.ContainsAny(val, "\\\r\n") {
		return "/dashboard"
	}
	u, err := url.Parse(val)
	if err != nil || u.Scheme != "" || u.Host != "" || !strings.HasPrefix(u.Path, "/") || strings.HasPrefix(u.Path, "//") {
		return "/dashboard"
	}
	return val
}

// ---------------------------------------------------------------------------
// Authentication Handlers
// ---------------------------------------------------------------------------

const (
	bootstrapTokenTTL      = 15 * time.Minute
	maxBootstrapTokenBytes = 4096
)

func (s *Server) readBootstrapToken() (string, error) {
	// Like the session signing key, validate the opened inode rather than a
	// path stat followed by an unbounded read. A substituted FIFO cannot
	// stall the anonymous setup/login handler.
	path := s.cfg.BootstrapTokenFile
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 ||
		info.Size() <= 0 || info.Size() > maxBootstrapTokenBytes {
		return "", errors.New("bootstrap token must be a bounded private regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBootstrapTokenBytes+1))
	if err != nil || int64(len(data)) != info.Size() {
		return "", errors.New("bootstrap token read incomplete")
	}
	// A stable, fresh file must still be present at the configured path.
	current, err := os.Lstat(path)
	if err != nil || !os.SameFile(info, current) || info.Mode() != current.Mode() ||
		info.Size() != current.Size() || !info.ModTime().Equal(current.ModTime()) {
		return "", errors.New("bootstrap token changed during observation")
	}
	age := time.Since(current.ModTime())
	if age < 0 || age >= bootstrapTokenTTL {
		return "", errors.New("bootstrap token timestamp is outside its validity window")
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", errors.New("bootstrap token is empty")
	}
	return token, nil
}

func (s *Server) renderBootstrapUnavailable(w http.ResponseWriter, r *http.Request) {
	s.renderStatus(w, r, "setup.html", pongo2.Context{"bootstrap_unavailable": true}, http.StatusServiceUnavailable)
}

const adminEnrollmentRecoveryMessage = "Admin enrollment could not be verified. Use explicit local Admin recovery or a verified Registry backup."

func (s *Server) renderAdminEnrollmentError(w http.ResponseWriter, r *http.Request, err error, fallback string) {
	if errors.Is(err, registry.ErrInvalidRegistryFlag) {
		http.Error(w, translateAdmin(s.displayLanguage(r), adminEnrollmentRecoveryMessage), http.StatusServiceUnavailable)
		return
	}
	http.Error(w, fallback, http.StatusInternalServerError)
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	hasAdmin, err := s.cfg.Store.HasEnabledAdmin(r.Context())
	if err != nil {
		s.renderAdminEnrollmentError(w, r, err, "Failed to inspect Admin bootstrap state.")
		return
	}
	if hasAdmin {
		getSession(r).Flash("Admin is already configured. Sign in instead of repeating initial setup.", "info")
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}

	expectedToken, err := s.readBootstrapToken()
	if err != nil {
		s.renderBootstrapUnavailable(w, r)
		return
	}

	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		s.render(w, r, "setup.html", nil)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form data.", http.StatusBadRequest)
		return
	}

	providedToken := strings.TrimSpace(r.FormValue("bootstrap_token"))
	if len(providedToken) != len(expectedToken) || subtle.ConstantTimeCompare([]byte(providedToken), []byte(expectedToken)) != 1 {
		s.RecordAudit(r, "admin_bootstrap_denied", "", "", false, "INVALID_BOOTSTRAP_TOKEN", "Initial Admin bootstrap token rejected", false)
		s.renderStatus(w, r, "setup.html", pongo2.Context{"error": "Bootstrap token is invalid or expired."}, http.StatusForbidden)
		return
	}

	password := r.FormValue("password")
	confirmation := r.FormValue("password_confirm")
	if password == "" || len(password) > 1024 || password != confirmation {
		s.renderStatus(w, r, "setup.html", pongo2.Context{"error": "Passwords must be non-empty, at most 1024 bytes and match."}, http.StatusUnprocessableEntity)
		return
	}

	if !s.beginCredentialWork(w, r) {
		return
	}
	defer s.credentialWorkMu.Unlock()
	hash, err := GeneratePasswordHash(password)
	if err != nil {
		http.Error(w, "Failed to prepare Admin credentials.", http.StatusInternalServerError)
		return
	}
	// Password derivation is deliberately expensive. Recheck the credential
	// before committing so expiry or replacement observed during that work
	// does not authorize setup with stale evidence.
	currentToken, err := s.readBootstrapToken()
	if err != nil || subtle.ConstantTimeCompare([]byte(currentToken), []byte(expectedToken)) != 1 {
		s.RecordAudit(r, "admin_bootstrap_denied", "", "", false, "INVALID_BOOTSTRAP_TOKEN", "Initial Admin bootstrap token changed or expired", false)
		s.renderBootstrapUnavailable(w, r)
		return
	}
	activity := s.auditEntry(r, "admin_bootstrap", "", "", true, "", "Initial Admin user configured")
	if err := s.cfg.Store.BootstrapAdminAudited(r.Context(), hash, activity); err != nil {
		if errors.Is(err, registry.ErrBootstrapComplete) {
			getSession(r).Flash("Admin is already configured. Sign in instead of repeating initial setup.", "info")
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		s.renderStatus(w, r, "setup.html", pongo2.Context{"error": "Initial setup could not be confirmed. Open Login to check the current state before repeating."}, http.StatusServiceUnavailable)
		return
	}
	if err := os.Remove(s.cfg.BootstrapTokenFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.RecordAudit(r, "admin_bootstrap_token_cleanup", "", "", false, "TOKEN_CLEANUP_FAILED", err.Error(), false)
	}
	getSession(r).Flash("Initial Admin account configured. Sign in to continue.", "success")
	http.Redirect(w, r, "/login", http.StatusFound)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	sess := getSession(r)
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		if sess.Username == "" {
			hasAdmin, err := s.cfg.Store.HasEnabledAdmin(r.Context())
			if err != nil {
				s.renderAdminEnrollmentError(w, r, err, "Failed to inspect Admin state.")
				return
			}
			if !hasAdmin {
				// Setup owns the validity check and local recovery guidance.
				http.Redirect(w, r, "/setup", http.StatusFound)
				return
			}
		}
		if sess.Username != "" {
			http.Redirect(w, r, "/dashboard", http.StatusFound)
			return
		}
		next := r.URL.Query().Get("next")
		s.render(w, r, "login.html", pongo2.Context{
			"next": next,
		})
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form data.", http.StatusBadRequest)
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")
	next := r.URL.Query().Get("next")
	if next == "" {
		next = r.FormValue("next")
	}

	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}

	// Rate limiting
	if s.loginLimiter.IsRateLimited(ip) || s.loginLimiter.IsRateLimited(username) {
		s.RecordAudit(r, "admin_login_rate_limited", "", "", false, "RATE_LIMITED", fmt.Sprintf("IP %s or user %s locked out", loginAuditIdentity(ip), loginAuditIdentity(username)), false)
		sess.Flash("Too many failed login attempts. Please wait 1 minute.", "danger")
		s.render(w, r, "login.html", pongo2.Context{
			"error": "Too many failed login attempts. Please wait 1 minute.",
			"next":  next,
		})
		return
	}

	adminUser, err := s.cfg.Store.GetAdminUser(r.Context(), username)
	if err != nil || adminUser == nil || !adminUser.Enabled {
		s.loginLimiter.RecordFailure(ip)
		s.loginLimiter.RecordFailure(username)
		s.RecordAudit(r, "admin_login_failed", "", "", false, "AUTH_FAILED", fmt.Sprintf("User %s not found or disabled", loginAuditIdentity(username)), false)
		s.render(w, r, "login.html", pongo2.Context{
			"error": "Invalid username or password.",
			"next":  next,
		})
		return
	}

	if !s.beginCredentialWork(w, r) {
		return
	}
	defer s.credentialWorkMu.Unlock()
	if len(password) == 0 || len(password) > 1024 || !CheckPasswordHash(adminUser.PasswordHash, password) {
		s.loginLimiter.RecordFailure(ip)
		s.loginLimiter.RecordFailure(username)
		s.RecordAudit(r, "admin_login_failed", "", "", false, "AUTH_FAILED", fmt.Sprintf("Bad password for user %s", loginAuditIdentity(username)), false)
		s.render(w, r, "login.html", pongo2.Context{
			"error": "Invalid username or password.",
			"next":  next,
		})
		return
	}

	// Login successful
	s.loginLimiter.ResetFailures(ip)
	s.loginLimiter.ResetFailures(username)

	sess.Username = username
	sess.CredentialBinding = s.sessionMgr.CredentialBinding(username, adminUser.PasswordHash)
	sess.LastActive = time.Now()
	sess.CSRFToken = GenerateCSRFToken()

	if err := s.cfg.Store.UpdateAdminLogin(r.Context(), username); err != nil {
		s.RecordAudit(r, "admin_login_metadata", "", "", false, "STORE_ERROR", err.Error(), false)
	}
	s.RecordAudit(r, "admin_login_success", "", "", true, "", fmt.Sprintf("Admin %s logged in", loginAuditIdentity(username)), false)
	s.persistLoginLanguage(r)

	http.Redirect(w, r, safeLocalRedirect(next), http.StatusFound)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	sess := getSession(r)
	user := sess.Username
	s.RecordAudit(r, "admin_logout", "", "", true, "", fmt.Sprintf("User '%s' logged out", user), false)

	s.sessionMgr.ClearCookie(w)
	*sess = SessionData{CSRFToken: GenerateCSRFToken()}
	sess.Flash("You have been successfully logged out.", "info")

	http.Redirect(w, r, "/login", http.StatusFound)
}

// ---------------------------------------------------------------------------
// Dashboard
// ---------------------------------------------------------------------------

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/dashboard", http.StatusFound)
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	gatewayEnabled, err := s.cfg.Store.GetRequiredBoolSetting(ctx, "gateway_enabled")
	if err != nil {
		http.Error(w, "Failed to load gateway state.", http.StatusInternalServerError)
		return
	}
	writesEnabledStr, err := s.cfg.Store.GetSetting(ctx, "writes_enabled", "false")
	if err != nil {
		http.Error(w, "Failed to load writes state.", http.StatusInternalServerError)
		return
	}

	// Inventory counts are not access checks, and the dashboard does not
	// display task definitions, client notes or audit detail payloads.
	totalTargets, enabledTargets, targetsErr := s.cfg.Store.TargetCounts(ctx)
	totalProjects, projectsErr := s.cfg.Store.ProjectCount(ctx)
	totalClients, _, clientsErr := s.cfg.Store.ClientCounts(ctx)
	totalRequests, activityCountErr := s.cfg.Store.GetActivityCount(ctx)
	recentActivity, recentActivityErr := s.cfg.Store.ListActivityMetadata(ctx, 8, 0, registry.ActivityFilter{})

	loc, timezoneName, err := loadAdminLocation(ctx, s.cfg.Store)
	if err != nil {
		http.Error(w, "Failed to load display time zone.", http.StatusInternalServerError)
		return
	}
	if recentActivityErr == nil {
		recentActivity, err = localizeActivity(recentActivity, loc)
		if err != nil {
			http.Error(w, "Failed to render activity timestamps.", http.StatusInternalServerError)
			return
		}
	}

	coreReady := s.cfg.Core.Health(ctx, "").OK

	s.render(w, r, "dashboard.html", pongo2.Context{
		"gateway_enabled":          gatewayEnabled,
		"writes_enabled":           writesEnabledStr == "true",
		"gateway_version":          s.cfg.Version,
		"total_targets":            totalTargets,
		"enabled_targets":          enabledTargets,
		"targets_available":        targetsErr == nil,
		"total_projects":           totalProjects,
		"projects_available":       projectsErr == nil,
		"total_clients":            totalClients,
		"show_first_steps":         targetsErr == nil && projectsErr == nil && clientsErr == nil && (enabledTargets == 0 || totalProjects == 0 || totalClients == 0),
		"clients_available":        clientsErr == nil,
		"total_requests":           totalRequests,
		"activity_count_available": activityCountErr == nil,
		"recent_activity":          recentActivity,
		"activity_available":       recentActivityErr == nil,
		"timezone":                 timezoneName,
		"uptime_sec":               getUptimeSec(),
		"core_ready":               coreReady,
		"mcp_protocol":             buildinfo.MCPProtocol,
		"section":                  "dashboard",
	})
}

// ---------------------------------------------------------------------------
// Targets Management
// ---------------------------------------------------------------------------

func (s *Server) handleTargetsList(w http.ResponseWriter, r *http.Request) {
	targets, err := s.cfg.Store.ListTargetsWithConfigRevision(r.Context())
	if s.failStoreRead(w, r, "list_targets", err) {
		return
	}

	// The inventory already contains each configured project's count from
	// the same Registry statement. Do not hydrate tasks just to count rows.
	var viewTargets []map[string]interface{}
	for _, t := range targets {
		viewTargets = append(viewTargets, map[string]interface{}{
			"id":               t.ID,
			"display_name":     t.DisplayName,
			"platform":         t.Platform,
			"privilege_policy": t.PrivilegePolicy,
			"enabled":          t.Enabled,
			"adb_enabled":      t.ADBEnabled,
			"project_count":    t.ProjectCount,
			"target_revision":  t.ConfigRevision,
		})
	}

	s.render(w, r, "targets.html", pongo2.Context{
		"targets": viewTargets,
		"section": "targets",
	})
}

func (s *Server) handleTargetAdd(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		s.render(w, r, "target_form.html", pongo2.Context{
			"is_edit": false,
			"target":  nil,
			"section": "targets",
		})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	target, err := parseTargetForm(r, "")
	if err != nil {
		getSession(r).Flash(fmt.Sprintf("Invalid Target configuration: %v", err), "danger")
		s.renderStatus(w, r, "target_form.html", pongo2.Context{
			"is_edit": false,
			"target":  target,
			"section": "targets",
		}, http.StatusUnprocessableEntity)
		return
	}
	if target.PrivilegePolicy == "always_allow" {
		sess := getSession(r)
		sess.Flash("Create the Target with a safer privilege policy, then enable Always allow from Edit Target with the required second confirmation.", "danger")
		s.renderStatus(w, r, "target_form.html", pongo2.Context{
			"is_edit": false,
			"target":  target,
			"section": "targets",
		}, http.StatusUnprocessableEntity)
		return
	}
	s.RecordAudit(r, "add_target_attempt", target.ID, "", true, "", fmt.Sprintf("Add target '%s'", target.ID), true)
	activity := s.auditEntry(r, "add_target", target.ID, "", true, "", fmt.Sprintf("Added target '%s'", target.ID))
	if err := s.cfg.Store.AddTargetAudited(r.Context(), target, activity); err != nil {
		sess := getSession(r)
		s.RecordAudit(r, "add_target", target.ID, "", false, "STORE_ERROR", "Target creation failed", false)
		sess.Flash("Target could not be saved. Check whether the identifier already exists and review diagnostics.", "danger")
		s.renderStatus(w, r, "target_form.html", pongo2.Context{
			"is_edit": false,
			"target":  target,
			"section": "targets",
		}, http.StatusInternalServerError)
		return
	}
	sess := getSession(r)
	if target.Platform == registry.AndroidADBPlatform {
		sess.Flash("Android Wi-Fi Target created. Configure the paired Wi-Fi service selector and enable ADB in Edit Target, then Check ADB Connection. Grant android_status for this exact Target only.", "success")
	} else {
		sess.Flash(
			fmt.Sprintf("Target '%s' created. Next: verify its pinned SSH host identity, install the gateway public key on the Target account, then Check Connection.", target.ID),
			"success",
		)
	}
	http.Redirect(w, r, fmt.Sprintf("/targets/%s/edit", target.ID), http.StatusFound)
}

func (s *Server) handleTargetSubroutes(w http.ResponseWriter, r *http.Request) {
	relPath := strings.TrimPrefix(r.URL.Path, "/targets/")
	parts := strings.Split(relPath, "/")
	if len(parts) == 0 || parts[0] == "" {
		http.Redirect(w, r, "/targets", http.StatusFound)
		return
	}
	targetID := parts[0]
	if len(parts) == 2 && parts[1] == "adb" {
		s.handleTargetADB(w, r, targetID)
		return
	}
	if len(parts) == 3 && parts[1] == "adb" && parts[2] == "inventory" {
		s.handleADBInventory(w, r, targetID, remote.AndroidCandidates)
		return
	}
	if len(parts) == 3 && parts[1] == "adb" && parts[2] == "test" {
		s.testTargetConnection(w, r, targetID, true)
		return
	}
	if len(parts) >= 2 && parts[1] != "edit" && parts[1] != "toggle" && parts[1] != "test" {
		target, err := s.cfg.Store.GetTargetRecord(r.Context(), targetID, true)
		if err != nil {
			if registry.ErrorCode(err) == "UNKNOWN_TARGET" {
				http.NotFound(w, r)
			} else {
				http.Error(w, "Unable to verify Target transport", http.StatusServiceUnavailable)
			}
			return
		}
		if target.Platform == registry.AndroidADBPlatform {
			http.Error(w, "ADB Target does not support SSH discovery or privilege controls", http.StatusBadRequest)
			return
		}
	}

	if len(parts) == 2 && parts[1] == "edit" {
		s.handleTargetEdit(w, r, targetID)
		return
	}
	if len(parts) == 2 && parts[1] == "toggle" {
		s.handleTargetToggle(w, r, targetID)
		return
	}
	if len(parts) == 2 && parts[1] == "test" {
		s.handleTargetTest(w, r, targetID)
		return
	}
	if len(parts) == 2 && parts[1] == "rediscover" {
		s.handleTargetRediscover(w, r, targetID)
		return
	}
	if len(parts) == 3 && parts[1] == "ssh" && parts[2] == "inspect" {
		s.handleTargetSSHInspect(w, r, targetID)
		return
	}
	if len(parts) == 3 && parts[1] == "ssh" && parts[2] == "trust" {
		s.handleTargetSSHTrust(w, r, targetID)
		return
	}
	if len(parts) == 3 && parts[1] == "ssh" && parts[2] == "untrust" {
		s.handleTargetSSHUntrust(w, r, targetID)
		return
	}
	if len(parts) == 3 && parts[1] == "privileges" && parts[2] == "approve" {
		s.handleTargetPrivilegeApprove(w, r, targetID)
		return
	}
	if len(parts) == 3 && parts[1] == "privileges" && parts[2] == "revoke" {
		s.handleTargetPrivilegeRevoke(w, r, targetID)
		return
	}
	if len(parts) == 3 && parts[1] == "privileges" && parts[2] == "always-allow" {
		s.handleTargetPrivilegeAlwaysAllow(w, r, targetID)
		return
	}

	http.NotFound(w, r)
}

func targetStatusFacts(res core.Response) (map[string]any, error) {
	if !res.OK {
		_, message := coreResponseStatus(res)
		return nil, fmt.Errorf("%s", message)
	}
	result, ok := res.Result.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("Target status result has unexpected type %T", res.Result)
	}
	facts, ok := result["facts"].(map[string]any)
	if !ok || facts == nil {
		return nil, fmt.Errorf("Target privilege facts are unavailable")
	}
	if status, _ := facts["probe_status"].(string); status != "ok" {
		reason, _ := facts["reason"].(string)
		if strings.TrimSpace(reason) == "" {
			reason = "Target privilege probe is unavailable"
		}
		return nil, fmt.Errorf("%s", reason)
	}
	return facts, nil
}

func targetApprovalBootID(policyName string, status core.Response) (string, error) {
	if policyName != "ask_once_per_boot" {
		return "", nil
	}
	facts, err := targetStatusFacts(status)
	if err != nil {
		return "", err
	}
	bootID, _ := facts["boot_id"].(string)
	bootID = strings.TrimSpace(bootID)
	if bootID == "" {
		return "", fmt.Errorf("Target boot identity is unavailable")
	}
	return bootID, nil
}

func privilegeScopeAllowed(scopes []map[string]interface{}, clientID, projectID string) bool {
	for _, scope := range scopes {
		if fmt.Sprint(scope["client_id"]) == clientID && fmt.Sprint(scope["project_id"]) == projectID {
			return true
		}
	}
	return false
}

func targetApprovalValid(target registry.Target, approval *registry.PrivilegeApproval, scopes []map[string]interface{}, facts map[string]any) bool {
	if approval == nil || approval.Policy != target.PrivilegePolicy ||
		!privilegeScopeAllowed(scopes, approval.ClientID, approval.ProjectID) {
		return false
	}

	switch target.PrivilegePolicy {
	case "ask_always":
		age := float64(time.Now().UnixNano())/1e9 - approval.ApprovedAt
		return age >= 0 && age <= 300
	case "ask_once_per_boot":
		bootID, _ := facts["boot_id"].(string)
		return strings.TrimSpace(bootID) != "" && approval.BootID == bootID
	default:
		return false
	}
}

func targetPrivilegeStatusView(target registry.Target, approval *registry.PrivilegeApproval, scopes []map[string]interface{}, status core.Response) map[string]interface{} {
	facts, err := targetStatusFacts(status)
	if err != nil {
		return map[string]interface{}{
			"ok": false,
			"error": map[string]string{
				"message": err.Error(),
			},
		}
	}
	privilege, ok := facts["privilege"].(map[string]any)
	if !ok || privilege == nil {
		return map[string]interface{}{
			"ok": false,
			"error": map[string]string{
				"message": "Target privilege facts are unavailable",
			},
		}
	}

	result := make(map[string]interface{}, len(privilege)+5)
	for key, value := range privilege {
		result[key] = value
	}
	result["policy"] = target.PrivilegePolicy
	result["backend_user"] = target.PrivilegeUser
	result["approval"] = approval
	result["approval_valid"] = targetApprovalValid(target, approval, scopes, facts)
	result["boot_id"] = facts["boot_id"]

	return map[string]interface{}{
		"ok":     true,
		"result": result,
	}
}

type targetEditObservation struct {
	identityChecked bool
	identity        *discovery.TargetIdentityResult
	identityErr     error
	status          *core.Response
}

func targetDiscoveryConfig(t registry.Target) discovery.TargetConfig {
	return discovery.TargetConfig{ID: t.ID, Host: t.Host, Port: t.Port, SSHAlias: t.SSHAlias, User: t.User, Platform: t.Platform, Enabled: t.Enabled}
}

func (s *Server) renderTargetEdit(w http.ResponseWriter, r *http.Request, formTarget, persistedTarget registry.Target, status int) bool {
	return s.renderTargetEditObserved(w, r, formTarget, persistedTarget, status, targetEditObservation{})
}

// Ordinary configuration rendering never contacts a Target. Live observations
// are produced only by an explicit POST and rendered without a second probe.
func (s *Server) renderTargetEditObserved(w http.ResponseWriter, r *http.Request, formTarget, persistedTarget registry.Target, status int, observed targetEditObservation) bool {
	formTarget.ADBSerial = persistedTarget.ADBSerial
	formTarget.ADBEnabled = persistedTarget.ADBEnabled
	formTarget.Platform = persistedTarget.Platform

	if persistedTarget.Platform == registry.AndroidADBPlatform {
		adbStates := adbPrerequisites(r.Context())
		s.renderStatus(w, r, "target_form.html", pongo2.Context{"target": formTarget, "target_revision": persistedTarget.ConfigRevision(), "is_edit": true, "section": "targets", "adb_prerequisites": adbStates, "adb_guide_phase": adbGuidePhase(adbStates)}, status)
		return true
	}
	sshIdent, identErr := observed.identity, observed.identityErr
	if !observed.identityChecked {
		sshIdent, identErr = s.cfg.Discovery.InspectPinnedIdentity(targetDiscoveryConfig(persistedTarget))
	} else if sshIdent == nil {
		// A failed live scan must not hide independently readable local
		// pins or the operator's ability to revoke them.
		if local, localErr := s.cfg.Discovery.InspectPinnedIdentity(targetDiscoveryConfig(persistedTarget)); localErr == nil {
			local.Status = "UNAVAILABLE"
			sshIdent = local
		}
	}
	identityView := map[string]interface{}{"ok": sshIdent != nil, "result": sshIdent}
	if identErr != nil {
		identityView["error"] = map[string]string{"message": identErr.Error()}
	}
	approval, err := s.cfg.Store.GetPrivilegeApproval(r.Context(), persistedTarget.ID)
	if s.failStoreRead(w, r, "load_target_privilege_approval", err) {
		return false
	}
	var privScopes []map[string]interface{}
	var privilegeStatus map[string]interface{}
	if observed.status != nil {
		if observed.status.OK {
			privScopes, err = s.targetPrivilegeScopes(r.Context(), persistedTarget.ID)
			if s.failStoreRead(w, r, "load_target_privilege_scopes", err) {
				return false
			}
		}
		privilegeStatus = targetPrivilegeStatusView(persistedTarget, approval, privScopes, *observed.status)
	}
	var adbStates []connectionPrerequisite
	if registry.IsAndroidPlatform(persistedTarget.Platform) {
		adbStates = adbPrerequisites(r.Context())
	}
	s.renderStatus(w, r, "target_form.html", pongo2.Context{
		"adb_prerequisites":  adbStates,
		"adb_guide_phase":    adbGuidePhase(adbStates),
		"target":             formTarget,
		"target_revision":    persistedTarget.ConfigRevision(),
		"is_edit":            true,
		"ssh_identity":       identityView,
		"gateway_public_key": remote.NewSSHTransport().PublicKeySetup(persistedTarget.Platform),
		"privilege_status":   privilegeStatus,
		"privilege_scopes":   privScopes,
		"cached_approval":    approval,
		"section":            "targets",
	}, status)
	return true
}

// Target configuration controls share a stale-form precondition. It is not
// an authorization token; authentication, CSRF and separate privilege
// confirmation remain mandatory.
func (s *Server) targetConfigConflict(w http.ResponseWriter, r *http.Request, targetID, action, reloadURL string) {
	s.RecordAudit(r, action, targetID, "", false, "TARGET_CONFIG_CONFLICT", "Target configuration changed before saving", false)
	getSession(r).Flash("Target configuration changed in another request. Review current values before retrying.", "warning")
	http.Redirect(w, r, reloadURL, http.StatusFound)
}

// A revision must be one canonical digest in the POST body, not a query
// parameter or an ambiguous duplicate.
func postConfigRevision(r *http.Request, field string) (string, bool) {
	value := r.PostForm.Get(field)
	if len(r.PostForm[field]) != 1 || !validConfigRevision(value) {
		return "", false
	}
	return value, true
}

func validConfigRevision(value string) bool {
	if len(value) != 64 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func (s *Server) requireTargetRevision(w http.ResponseWriter, r *http.Request, target registry.Target, action, reloadURL string) (string, bool) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form data.", http.StatusBadRequest)
		return "", false
	}
	expected, valid := postConfigRevision(r, "target_revision")
	if !valid {
		http.Error(w, "Target revision required. Refresh Targets before retrying.", http.StatusBadRequest)
		return "", false
	}
	if target.ConfigRevision() != expected {
		s.targetConfigConflict(w, r, target.ID, action, reloadURL)
		return "", false
	}
	return expected, true
}

func (s *Server) saveTargetConfiguration(w http.ResponseWriter, r *http.Request, target registry.Target, expected, action, reloadURL string, activity registry.Activity) bool {
	err := s.cfg.Store.UpdateTargetAudited(r.Context(), target, expected, activity)
	if registry.ErrorCode(err) == "TARGET_CONFIG_CONFLICT" {
		s.targetConfigConflict(w, r, target.ID, action, reloadURL)
		return false
	}
	return !s.failStoreMutation(w, r, action, target.ID, "", err)
}

func (s *Server) handleTargetEdit(w http.ResponseWriter, r *http.Request, targetID string) {
	if r.Method == http.MethodGet {
		target, err := s.cfg.Store.GetTargetRecord(r.Context(), targetID, true)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		s.renderTargetEdit(w, r, target, target, http.StatusOK)
		return
	}
	target, err := s.cfg.Store.GetTarget(r.Context(), targetID, true)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	reloadURL := fmt.Sprintf("/targets/%s/edit", targetID)
	expected, ok := s.requireTargetRevision(w, r, target, "update_target", reloadURL)
	if !ok {
		return
	}
	updated, err := parseTargetForm(r, targetID)
	if err != nil {
		getSession(r).Flash(fmt.Sprintf("Invalid Target configuration: %v", err), "danger")
		s.renderTargetEdit(w, r, updated, target, http.StatusUnprocessableEntity)
		return
	}
	updated.ADBSerial = target.ADBSerial
	updated.ADBEnabled = target.ADBEnabled
	if (target.Platform == registry.AndroidADBPlatform || updated.Platform == registry.AndroidADBPlatform || target.ADBSerial != "") && target.Platform != updated.Platform {
		getSession(r).Flash("Linked Android identity and transport cannot be changed; create a separate Target.", "danger")
		s.renderTargetEdit(w, r, target, target, http.StatusUnprocessableEntity)
		return
	}

	if target.PrivilegePolicy != "always_allow" && updated.PrivilegePolicy == "always_allow" {
		sess := getSession(r)
		if sess.Pending == nil {
			sess.Pending = make(map[string]interface{})
		}
		sess.Pending["always_allow_target"] = targetID
		sess.Flash("Always allow requires a separate risk confirmation and Admin password re-authentication. Other Target edits were not saved; save them separately first if needed.", "warning")
		http.Redirect(w, r, fmt.Sprintf("/targets/%s/privileges/always-allow", targetID), http.StatusFound)
		return
	}

	s.RecordAudit(r, "update_target_attempt", targetID, "", true, "", fmt.Sprintf("Update Target security context for '%s'", targetID), true)
	activity := s.auditEntry(r, "update_target", targetID, "", true, "", fmt.Sprintf("Updated target '%s'", targetID))
	if !s.saveTargetConfiguration(w, r, updated, expected, "update_target", reloadURL, activity) {
		return
	}

	sess := getSession(r)
	sess.Flash(fmt.Sprintf("Target '%s' updated successfully.", targetID), "success")
	http.Redirect(w, r, "/targets", http.StatusFound)
}

func (s *Server) targetPrivilegeScopes(ctx context.Context, targetID string) ([]map[string]interface{}, error) {
	clients, err := s.cfg.Store.ListClients(ctx)
	if err != nil {
		return nil, err
	}
	projects, err := s.cfg.Store.ListProjectRecords(ctx, targetID)
	if err != nil {
		return nil, err
	}
	var scopes []map[string]interface{}
	for _, c := range clients {
		var eligible []string
		for _, p := range projects {
			ordinary, err := policy.AuthorizeClient(ctx, s.cfg.Store, c.ID, targetID, p.ID, "run_command", false)
			if err != nil {
				return nil, err
			}
			if !ordinary.Allowed {
				continue
			}
			privileged, err := policy.AuthorizePrivilegeRequest(ctx, s.cfg.Store, c.ID, targetID, p.ID)
			if err != nil {
				return nil, err
			}
			if !privileged.Allowed {
				continue
			}
			eligible = append(eligible, p.ID)
		}
		if len(eligible) == 0 {
			continue
		}
		revisions, err := s.cfg.Store.PrivilegeApprovalScopes(ctx, targetID, c.ID, eligible)
		if err != nil {
			return nil, err
		}
		for _, projectID := range eligible {
			scope := revisions[projectID]
			jsonVal, err := json.Marshal([]string{c.ID, projectID, scope.Revision})
			if err != nil {
				return nil, err
			}
			scopes = append(scopes, map[string]interface{}{
				"client_id":    c.ID,
				"project_id":   projectID,
				"project_root": scope.ProjectRoot,
				"value":        string(jsonVal),
			})
		}
	}
	return scopes, nil
}

func (s *Server) handleTargetToggle(w http.ResponseWriter, r *http.Request, targetID string) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	target, err := s.cfg.Store.GetTargetRecord(r.Context(), targetID, true)
	if err != nil {
		if registry.ErrorCode(err) == "UNKNOWN_TARGET" {
			http.NotFound(w, r)
		} else {
			s.failStoreRead(w, r, "get_target", err)
		}
		return
	}
	expected, ok := s.requireTargetRevision(w, r, target, "toggle_target", "/targets")
	if !ok {
		return
	}
	// A restriction may proceed despite unreadable independent Project/Task
	// data. Turning the Target on still requires the full existing read.
	if !target.Enabled {
		full, err := s.cfg.Store.GetTarget(r.Context(), targetID, true)
		if s.failStoreRead(w, r, "get_target", err) {
			return
		}
		if full.ConfigRevision() != expected {
			s.targetConfigConflict(w, r, targetID, "toggle_target", "/targets")
			return
		}
	}
	target.Enabled = !target.Enabled
	action := "enabled"
	if !target.Enabled {
		action = "disabled"
	}
	s.RecordAudit(r, "toggle_target_attempt", targetID, "", true, "", fmt.Sprintf("Target '%s' -> %s", targetID, action), true)
	activity := s.auditEntry(r, "toggle_target", targetID, "", true, "", fmt.Sprintf("Target '%s' %s", targetID, action))
	if !s.saveTargetConfiguration(w, r, target, expected, "toggle_target", "/targets", activity) {
		return
	}
	sess := getSession(r)
	sess.Flash(fmt.Sprintf("Target '%s' %s.", targetID, action), "success")
	http.Redirect(w, r, "/targets", http.StatusFound)
}

// Inventory is an explicit authenticated POST, never an automatic page-load
// probe. Return only filtered choices in a no-store response, not session or
// Activity payloads. Selecting one is a separate configuration operation.
func (s *Server) handleADBInventory(w http.ResponseWriter, r *http.Request, targetID string, probe func(context.Context) ([]remote.ADBCandidate, error)) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if getSession(r).Username == "" {
		http.Error(w, "Admin authentication required", http.StatusUnauthorized)
		return
	}
	target, err := s.cfg.Store.GetTarget(r.Context(), targetID, false)
	if err != nil {
		http.Error(w, "Target unavailable or disabled", http.StatusBadRequest)
		return
	}
	if !registry.IsAndroidPlatform(target.Platform) || target.ADBSerial != "" {
		http.Error(w, "Inventory selection requires an unlinked Android Target", http.StatusBadRequest)
		return
	}
	enabled, err := s.cfg.Store.GetRequiredBoolSetting(r.Context(), "gateway_enabled")
	if err != nil || !enabled {
		http.Error(w, "Gateway unavailable or disabled", http.StatusServiceUnavailable)
		return
	}
	if err := s.cfg.Store.RecordActivity(r.Context(), s.auditEntry(r, "adb_inventory_attempt", targetID, "", true, "", "Read local ADB inventory for explicit device selection")); err != nil {
		http.Error(w, "Required audit unavailable", http.StatusServiceUnavailable)
		return
	}
	candidates, err := probe(r.Context())
	var reserved map[string]bool
	if err == nil {
		reserved, err = s.cfg.Store.RegisteredADBSelectors(r.Context())
	}
	// Recheck the conditions after inventory I/O. Do not disclose observations
	// if the operator's Target or the gateway was disabled during the read.
	current, targetErr := s.cfg.Store.GetTarget(r.Context(), targetID, false)
	enabled, settingErr := s.cfg.Store.GetRequiredBoolSetting(r.Context(), "gateway_enabled")
	if targetErr != nil || !registry.IsAndroidPlatform(current.Platform) || current.ADBSerial != "" || current.ConfigRevision() != target.ConfigRevision() || settingErr != nil || !enabled {
		err = remote.NewError("ADB_ACCESS_CHANGED", "Inventory access no longer verified", -1)
	}
	code := ""
	if err != nil {
		code = remote.ErrorCode(err)
		if code == "" {
			code = "ADB_FAILED"
		}
	}
	if err := s.cfg.Store.RecordActivity(r.Context(), s.auditEntry(r, "adb_inventory", targetID, "", code == "", code, "Local ADB inventory selection; contents not retained")); err != nil {
		http.Error(w, "Required audit unavailable", http.StatusServiceUnavailable)
		return
	}
	if code != "" {
		s.renderStatus(w, r, "target_adb_inventory.html", pongo2.Context{"target": target, "inventory_failed": true, "identity_ambiguous": code == "ADB_IDENTITY_AMBIGUOUS", "access_changed": code == "ADB_ACCESS_CHANGED", "section": "targets"}, http.StatusServiceUnavailable)
		return
	}
	// Candidate structs are rendered through existing template conversion.
	// The database unique index also prevents a race at registration.
	choices := make([]map[string]string, 0, len(candidates))
	for _, item := range candidates {
		if reserved[item.Selector] {
			continue
		}
		choices = append(choices, map[string]string{"selector": item.Selector, "model": item.Model})
	}
	s.render(w, r, "target_adb_inventory.html", pongo2.Context{"target": target, "choices": choices, "target_revision": target.ConfigRevision(), "section": "targets"})
}

func (s *Server) handleTargetADB(w http.ResponseWriter, r *http.Request, targetID string) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	target, err := s.cfg.Store.GetTargetRecord(r.Context(), targetID, true)
	if s.failStoreRead(w, r, "load_adb_target", err) {
		return
	}
	if !registry.IsAndroidPlatform(target.Platform) {
		http.Error(w, "ADB is available only for Android Targets", http.StatusBadRequest)
		return
	}
	reloadURL := fmt.Sprintf("/targets/%s/edit", targetID)
	expected, ok := s.requireTargetRevision(w, r, target, "configure_adb", reloadURL)
	if !ok {
		return
	}
	selector := strings.TrimSpace(r.PostForm.Get("adb_serial"))
	enabled := r.PostForm.Get("adb_enabled") == "on"
	if (selector != "" && !registry.ValidADBSerial(selector)) || (enabled && selector == "") || (target.ADBSerial != "" && target.ADBSerial != selector) {
		getSession(r).Flash("Use the exact paired Wi-Fi service selector. Existing device identity cannot be replaced.", "danger")
		s.renderTargetEdit(w, r, target, target, http.StatusUnprocessableEntity)
		return
	}
	// A revocation must remain possible if unrelated Project/Task data is
	// damaged. Preserve the pre-existing full read for enabling or linking.
	if enabled || (selector != "" && target.ADBSerial == "") {
		full, err := s.cfg.Store.GetTarget(r.Context(), targetID, true)
		if s.failStoreRead(w, r, "load_adb_target", err) {
			return
		}
		if full.ConfigRevision() != expected {
			s.targetConfigConflict(w, r, targetID, "configure_adb", reloadURL)
			return
		}
	}
	detail := "ADB access disabled; selector retained if configured"
	if enabled {
		detail = "ADB access enabled for registered selector"
	}
	activity := s.auditEntry(r, "configure_adb", targetID, "", true, "", detail)
	err = s.cfg.Store.ConfigureADBAudited(r.Context(), targetID, selector, enabled, expected, activity)
	if registry.ErrorCode(err) == "TARGET_CONFIG_CONFLICT" {
		s.targetConfigConflict(w, r, targetID, "configure_adb", reloadURL)
		return
	}
	if s.failStoreMutation(w, r, "configure_adb", targetID, "", err) {
		return
	}
	getSession(r).Flash(detail+". This does not start or stop the underlying ADB daemon.", "success")
	http.Redirect(w, r, fmt.Sprintf("/targets/%s/edit", targetID), http.StatusFound)
}

func (s *Server) handleTargetTest(w http.ResponseWriter, r *http.Request, targetID string) {
	s.testTargetConnection(w, r, targetID, false)
}

func (s *Server) testTargetConnection(w http.ResponseWriter, r *http.Request, targetID string, adb bool) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid diagnostic request", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	sess := getSession(r)
	target, err := s.cfg.Store.GetTarget(ctx, targetID, false)
	if err != nil {
		sess.Flash("Target unavailable or disabled", "danger")
		http.Redirect(w, r, "/targets", http.StatusFound)
		return
	}
	fromEdit := r.PostForm.Get("return_to") == "edit" && !adb && target.Platform != registry.AndroidADBPlatform
	reloadURL := "/targets"
	if fromEdit || adb {
		reloadURL = fmt.Sprintf("/targets/%s/edit", targetID)
	}
	if _, ok := s.requireTargetRevision(w, r, target, "test_target_connection", reloadURL); !ok {
		return
	}
	var res core.Response
	if adb && !registry.IsAndroidPlatform(target.Platform) {
		http.Error(w, "ADB is available only for Android Targets", http.StatusBadRequest)
		return
	}
	if adb || target.Platform == registry.AndroidADBPlatform {
		res = s.cfg.Core.AndroidStatusForAdmin(ctx, "", sess.Username, targetID, target.ConfigRevision())
	} else {
		res = s.cfg.Core.TargetStatusForRevision(ctx, "", targetID, target.ConfigRevision())
	}

	returnTo := r.PostForm.Get("return_to")
	dest := "/targets"
	if adb || returnTo == "edit" {
		dest = fmt.Sprintf("/targets/%s/edit", targetID)
	}

	var current registry.Target
	if fromEdit {
		// Revalidate the form's current configuration before presenting live
		// evidence alongside it.
		w.Header().Set("Cache-Control", "no-store")
		current, err = s.cfg.Store.GetTargetRecord(r.Context(), targetID, true)
		if s.failStoreRead(w, r, "test_target_connection", err) {
			return
		}
		if current.ConfigRevision() != target.ConfigRevision() {
			s.targetConfigConflict(w, r, targetID, "test_target_connection", reloadURL)
			return
		}
	}
	if ok, errMsg := coreResponseStatus(res); ok {
		if adb || target.Platform == registry.AndroidADBPlatform {
			sess.Flash(fmt.Sprintf(translateAdmin(s.displayLanguage(r), "ADB daemon reports Wi-Fi transport for Target '%s'. Peer identity, TLS and boot are not independently verified."), targetID), "success")
		} else {
			sess.Flash(fmt.Sprintf(translateAdmin(s.displayLanguage(r), "Connection test passed for Target '%s'."), targetID), "success")
		}
	} else {
		language := s.displayLanguage(r)
		message := fmt.Sprintf(translateAdmin(language, "Connection test failed for Target '%s': %s"), targetID, translateAdmin(language, errMsg))
		if (adb || target.Platform == registry.AndroidADBPlatform) && res.Error != nil && res.Error.NotStarted {
			message += " " + translateAdmin(language, "No ADB inventory request was started.")
		}
		sess.Flash(message, "danger")
	}

	if fromEdit {
		// A successful or failed explicit observation is shown once, not
		// redirected into a second live probe. Its rendered forms use
		// explicit canonical action URLs.
		s.renderTargetEditObserved(w, r, current, current, http.StatusOK, targetEditObservation{status: &res})
		return
	}
	http.Redirect(w, r, dest, http.StatusFound)
}

func (s *Server) handleTargetRediscover(w http.ResponseWriter, r *http.Request, targetID string) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	target, err := s.cfg.Store.GetTarget(r.Context(), targetID, true)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	sess := getSession(r)

	result, err := s.cfg.Discovery.FindMovedTarget(r.Context(), discovery.TargetConfig{
		ID:       target.ID,
		Host:     target.Host,
		Port:     target.Port,
		SSHAlias: target.SSHAlias,
		User:     target.User,
		Platform: target.Platform,
		Enabled:  target.Enabled,
	})
	if err != nil {
		s.RecordAudit(r, "rediscover_target", targetID, "", false, "TARGET_REDISCOVERY_FAILED", err.Error(), false)
		sess.Flash(fmt.Sprintf("Target rediscovery failed: %v", err), "danger")
		http.Redirect(w, r, fmt.Sprintf("/targets/%s/edit", targetID), http.StatusFound)
		return
	}

	switch result.Status {
	case "IDENTITY_MATCH":
		s.RecordAudit(r, "rediscover_target", targetID, "", true, "", fmt.Sprintf("Pinned SSH identity found at %s:%d", result.NewHost, result.NewPort), false)
		sess.Flash(
			fmt.Sprintf("Pinned SSH identity found at %s:%d (%s). The Target was not changed. Review the endpoint, then update Host IP / FQDN and Save Target if appropriate.", result.NewHost, result.NewPort, result.Fingerprint),
			"success",
		)
	case "AMBIGUOUS_TARGET_IDENTITY":
		s.RecordAudit(r, "rediscover_target", targetID, "", false, "AMBIGUOUS_TARGET_IDENTITY", result.Error, false)
		sess.Flash("Rediscovery found more than one endpoint presenting the pinned SSH identity. No Target change was made.", "danger")
	default:
		s.RecordAudit(r, "rediscover_target", targetID, "", false, "TARGET_NOT_FOUND", "Pinned SSH identity not found among known neighbors or eligible bounded local subnets", false)
		sess.Flash("Pinned SSH identity was not found among known neighbors or eligible bounded local subnets. No Target change was made.", "warning")
	}

	http.Redirect(w, r, fmt.Sprintf("/targets/%s/edit", targetID), http.StatusFound)
}

func (s *Server) handleTargetSSHInspect(w http.ResponseWriter, r *http.Request, targetID string) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	target, err := s.cfg.Store.GetTargetRecord(r.Context(), targetID, true)
	if s.failStoreRead(w, r, "inspect_target_ssh_identity", err) {
		return
	}
	if target.Platform == registry.AndroidADBPlatform {
		http.Error(w, "ADB Target does not support SSH identity inspection", http.StatusBadRequest)
		return
	}
	reloadURL := fmt.Sprintf("/targets/%s/edit", targetID)
	expected, ok := s.requireTargetRevision(w, r, target, "inspect_target_ssh_identity", reloadURL)
	if !ok {
		return
	}
	result, probeErr := s.cfg.Discovery.InspectTargetIdentityContext(r.Context(), targetDiscoveryConfig(target))
	current, err := s.cfg.Store.GetTargetRecord(r.Context(), targetID, true)
	if s.failStoreRead(w, r, "inspect_target_ssh_identity", err) {
		return
	}
	if current.ConfigRevision() != expected {
		s.targetConfigConflict(w, r, targetID, "inspect_target_ssh_identity", reloadURL)
		return
	}
	s.renderTargetEditObserved(w, r, current, current, http.StatusOK, targetEditObservation{identityChecked: true, identity: result, identityErr: probeErr})
}

func (s *Server) handleTargetSSHTrust(w http.ResponseWriter, r *http.Request, targetID string) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form data.", http.StatusBadRequest)
		return
	}
	target, err := s.cfg.Store.GetTarget(r.Context(), targetID, true)
	sess := getSession(r)
	if err != nil {
		sess.Flash("Target not found", "danger")
		http.Redirect(w, r, "/targets", http.StatusFound)
		return
	}
	reloadURL := fmt.Sprintf("/targets/%s/edit", targetID)
	expectedTarget, ok := s.requireTargetRevision(w, r, target, "trust_target_ssh_identity", reloadURL)
	if !ok {
		return
	}
	expectedPins, ok := postConfigRevision(r, "pin_revision")
	if !ok {
		http.Error(w, "SSH pin revision required. Check SSH Host Identity before retrying.", http.StatusBadRequest)
		return
	}
	fingerprint := strings.TrimSpace(r.PostForm.Get("fingerprint"))
	replaceValue := r.PostForm.Get("replace")
	if len(r.PostForm["fingerprint"]) != 1 || !discovery.ValidSHA256Fingerprint(fingerprint) || len(r.PostForm["replace"]) > 1 || (replaceValue != "" && replaceValue != "1") {
		http.Error(w, "Invalid or ambiguous SSH trust confirmation.", http.StatusBadRequest)
		return
	}
	replace := replaceValue == "1"
	checkTarget := func() error {
		current, err := s.cfg.Store.GetTargetRecord(r.Context(), targetID, true)
		if registry.ErrorCode(err) == "UNKNOWN_TARGET" || (err == nil && current.ConfigRevision() != expectedTarget) {
			return &registry.LookupError{Code: "TARGET_CONFIG_CONFLICT", Message: "Target configuration changed before pinning the reviewed SSH identity."}
		}
		return err
	}

	if !s.RecordAudit(r, "trust_target_ssh_identity_attempt", targetID, "", true, "", fmt.Sprintf("Pin host fingerprint %s (replace=%v)", fingerprint, replace), false) {
		http.Error(w, "Required audit unavailable", http.StatusServiceUnavailable)
		return
	}
	result, err := s.cfg.Discovery.TrustPresentedKey(r.Context(), targetDiscoveryConfig(target), fingerprint, replace, expectedPins, checkTarget)

	if err != nil {
		code := "SSH_TRUST_FAILED"
		pinChanged := errors.Is(err, discovery.ErrPinRevisionChanged)
		targetChanged := registry.ErrorCode(err) == "TARGET_CONFIG_CONFLICT"
		if pinChanged {
			code = "SSH_PIN_CONFLICT"
		}
		if targetChanged {
			code = "TARGET_CONFIG_CONFLICT"
		}
		if !s.RecordAudit(r, "trust_target_ssh_identity", targetID, "", false, code, err.Error(), false) {
			http.Error(w, "Final audit unavailable; check current SSH identity before retrying.", http.StatusServiceUnavailable)
			return
		}
		if result != nil && result.Written {
			if targetChanged || pinChanged {
				sess.Flash("SSH pin was published, but the configuration changed. Review the current identity before retrying.", "danger")
			} else {
				sess.Flash("SSH pin was published, but local verification failed. Review the identity before retrying.", "danger")
			}
		} else if pinChanged {
			sess.Flash(discovery.ErrPinRevisionChanged.Error(), "danger")
		} else if targetChanged {
			sess.Flash("Target configuration changed in another request. Review current values before retrying.", "danger")
		} else {
			sess.Flash(fmt.Sprintf("Failed to pin host key: %v", err), "danger")
		}
	} else {
		if !s.RecordAudit(r, "trust_target_ssh_identity", targetID, "", true, "", fmt.Sprintf("Reviewed host fingerprint %s verified locally (written=%v)", fingerprint, result.Written), false) {
			http.Error(w, "Pinned SSH identity verified locally, but final audit is unavailable. Check current state before retrying.", http.StatusServiceUnavailable)
			return
		}
		sess.Flash("SSH host identity verified locally. Check Connection to verify reachability.", "success")
	}
	http.Redirect(w, r, reloadURL, http.StatusFound)
}

func (s *Server) handleTargetSSHUntrust(w http.ResponseWriter, r *http.Request, targetID string) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	target, err := s.cfg.Store.GetTargetRecord(r.Context(), targetID, true)
	sess := getSession(r)
	if err != nil {
		sess.Flash("Target not found", "danger")
		http.Redirect(w, r, "/targets", http.StatusFound)
		return
	}

	if !s.RecordAudit(r, "remove_trusted_key_attempt", targetID, "", true, "", "Remove pinned host identity", false) {
		http.Error(w, "Required audit unavailable", http.StatusServiceUnavailable)
		return
	}
	err = s.cfg.Discovery.RemoveTrustedKey(target.ID, target.SSHAlias)
	if err != nil {
		if !s.RecordAudit(r, "remove_trusted_key", targetID, "", false, "SSH_UNTRUST_FAILED", err.Error(), false) {
			http.Error(w, "Final audit unavailable; check current SSH identity before retrying.", http.StatusServiceUnavailable)
			return
		}
		sess.Flash(fmt.Sprintf("Failed to remove host key: %v", err), "danger")
	} else {
		if !s.RecordAudit(r, "remove_trusted_key", targetID, "", true, "", "Removed pinned host identity", false) {
			// Do not restore trust that the operator just revoked. Report the
			// known local outcome separately from the incomplete audit trail.
			http.Error(w, "Pinned SSH identity removed, but final audit is unavailable. Check current state before retrying.", http.StatusServiceUnavailable)
			return
		}
		sess.Flash(fmt.Sprintf("Pinned SSH identity removed for %s.", targetID), "info")
	}
	http.Redirect(w, r, fmt.Sprintf("/targets/%s/edit", targetID), http.StatusFound)
}

func (s *Server) privilegeApprovalConflict(w http.ResponseWriter, r *http.Request, targetID, projectID string) {
	s.RecordAudit(r, "approve_target_privilege", targetID, projectID, false, "PRIVILEGE_APPROVAL_CONFLICT", "Privilege approval context changed before saving", false)
	getSession(r).Flash("Privilege approval context changed. Review the current Target boot and authorized scope before approving again.", "warning")
	http.Redirect(w, r, fmt.Sprintf("/targets/%s/edit", targetID), http.StatusFound)
}

func (s *Server) handleTargetPrivilegeApprove(w http.ResponseWriter, r *http.Request, targetID string) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form data.", http.StatusBadRequest)
		return
	}

	target, err := s.cfg.Store.GetTarget(r.Context(), targetID, true)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	expectedTarget, valid := postConfigRevision(r, "target_revision")
	if !valid {
		http.Error(w, "Target revision required. Refresh Targets before retrying.", http.StatusBadRequest)
		return
	}
	if expectedTarget != target.ConfigRevision() {
		s.privilegeApprovalConflict(w, r, targetID, "")
		return
	}
	policyName := strings.ToLower(strings.TrimSpace(target.PrivilegePolicy))
	if policyName != "ask_always" && policyName != "ask_once_per_boot" {
		getSession(r).Flash("The current Target privilege policy does not accept cached approvals.", "danger")
		http.Redirect(w, r, fmt.Sprintf("/targets/%s/edit", targetID), http.StatusFound)
		return
	}

	scopeVal := r.PostForm.Get("scope")
	var pair []string
	if err := json.Unmarshal([]byte(scopeVal), &pair); len(r.PostForm["scope"]) != 1 || err != nil || len(pair) != 3 || !validConfigRevision(pair[2]) {
		http.Error(w, "Approval scope revision required. Refresh Targets before retrying.", http.StatusBadRequest)
		return
	}
	clientID := strings.TrimSpace(pair[0])
	projectID := strings.TrimSpace(pair[1])
	if clientID == "" || projectID == "" {
		getSession(r).Flash("Approval scope requires a client and project.", "danger")
		http.Redirect(w, r, fmt.Sprintf("/targets/%s/edit", targetID), http.StatusFound)
		return
	}

	scope, err := s.cfg.Store.PrivilegeApprovalScope(r.Context(), targetID, clientID, projectID)
	if registry.ErrorCode(err) == "PRIVILEGE_APPROVAL_CONFLICT" || (err == nil && (scope.Revision != pair[2] || scope.TargetRevision != expectedTarget)) {
		s.privilegeApprovalConflict(w, r, targetID, projectID)
		return
	}
	if s.failStoreRead(w, r, "load_privilege_approval_scope", err) {
		return
	}
	ordinary, err := policy.AuthorizeClient(r.Context(), s.cfg.Store, clientID, targetID, projectID, "run_command", false)
	if err != nil {
		http.Error(w, "Failed to evaluate approval scope.", http.StatusInternalServerError)
		return
	}
	privileged, err := policy.AuthorizePrivilegeRequest(r.Context(), s.cfg.Store, clientID, targetID, projectID)
	if err != nil {
		http.Error(w, "Failed to evaluate privilege grant.", http.StatusInternalServerError)
		return
	}
	if !ordinary.Allowed || !privileged.Allowed {
		getSession(r).Flash("Approval scope is not currently authorized for both Target shell and target_admin.", "danger")
		http.Redirect(w, r, fmt.Sprintf("/targets/%s/edit", targetID), http.StatusFound)
		return
	}

	bootID := ""
	if policyName == "ask_once_per_boot" {
		displayedBoot := r.PostForm.Get("approval_boot_id")
		if len(r.PostForm["approval_boot_id"]) != 1 || displayedBoot == "" {
			http.Error(w, "Target boot identity required. Refresh Targets before retrying.", http.StatusBadRequest)
			return
		}
		observation := s.cfg.Core.TargetStatusForRevision(r.Context(), "", targetID, expectedTarget)
		if !observation.OK && observation.Error != nil && observation.Error.Code == "TARGET_CONFIG_CONFLICT" {
			s.privilegeApprovalConflict(w, r, targetID, projectID)
			return
		}
		bootID, err = targetApprovalBootID(policyName, observation)
		if err != nil {
			getSession(r).Flash(fmt.Sprintf("Cannot approve current boot: %v", err), "danger")
			http.Redirect(w, r, fmt.Sprintf("/targets/%s/edit", targetID), http.StatusFound)
			return
		}
		if bootID != displayedBoot {
			s.privilegeApprovalConflict(w, r, targetID, projectID)
			return
		}
	}

	if !s.RecordAudit(r, "approve_target_privilege_attempt", targetID, projectID, true, "", fmt.Sprintf("Approve %s privilege lease for client %s", policyName, clientID), false) {
		http.Error(w, "Required audit unavailable", http.StatusServiceUnavailable)
		return
	}
	activity := s.auditEntry(r, "approve_target_privilege", targetID, projectID, true, "", fmt.Sprintf("Approved %s privilege lease for client %s", policyName, clientID))
	err = s.cfg.Store.SetPrivilegeApprovalAudited(r.Context(), targetID, policyName, clientID, projectID, bootID, scope.Revision, activity)
	if registry.ErrorCode(err) == "PRIVILEGE_APPROVAL_CONFLICT" {
		s.privilegeApprovalConflict(w, r, targetID, projectID)
		return
	}
	if s.failStoreMutation(w, r, "approve_target_privilege", targetID, projectID, err) {
		return
	}

	sess := getSession(r)
	if policyName == "ask_once_per_boot" {
		sess.Flash(fmt.Sprintf("Privilege approval granted for %s on project %s for the current Target boot.", clientID, projectID), "success")
	} else {
		sess.Flash(fmt.Sprintf("Privilege approval granted for %s on project %s for the next request (5m TTL).", clientID, projectID), "success")
	}
	http.Redirect(w, r, fmt.Sprintf("/targets/%s/edit", targetID), http.StatusFound)
}

func (s *Server) handleTargetPrivilegeRevoke(w http.ResponseWriter, r *http.Request, targetID string) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	s.RecordAudit(r, "revoke_target_privilege_attempt", targetID, "", true, "", "Revoke cached privilege approval", true)
	activity := s.auditEntry(r, "revoke_target_privilege", targetID, "", true, "", "Revoked cached privilege approval")
	if s.failStoreMutation(w, r, "revoke_target_privilege", targetID, "", s.cfg.Store.ClearPrivilegeApprovalAudited(r.Context(), targetID, activity)) {
		return
	}
	sess := getSession(r)
	sess.Flash("Cached privilege approval revoked.", "info")
	http.Redirect(w, r, fmt.Sprintf("/targets/%s/edit", targetID), http.StatusFound)
}

func (s *Server) handleTargetPrivilegeAlwaysAllow(w http.ResponseWriter, r *http.Request, targetID string) {
	target, err := s.cfg.Store.GetTarget(r.Context(), targetID, true)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	if r.Method == http.MethodGet {
		s.render(w, r, "target_always_allow_confirm.html", pongo2.Context{
			"target":          target,
			"current_policy":  target.PrivilegePolicy,
			"target_revision": target.ConfigRevision(),
			"section":         "targets",
		})
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	reloadURL := fmt.Sprintf("/targets/%s/privileges/always-allow", targetID)
	expected, ok := s.requireTargetRevision(w, r, target, "target_privilege_policy_change", reloadURL)
	if !ok {
		return
	}
	confirmID := strings.TrimSpace(r.FormValue("confirm_target_id"))
	password := r.FormValue("password")
	sess := getSession(r)

	if confirmID != targetID {
		sess.Flash("Target ID confirmation mismatch.", "danger")
		http.Redirect(w, r, fmt.Sprintf("/targets/%s/privileges/always-allow", targetID), http.StatusFound)
		return
	}

	adminUser, err := s.cfg.Store.GetAdminUser(r.Context(), sess.Username)
	if !s.beginCredentialWork(w, r) {
		return
	}
	defer s.credentialWorkMu.Unlock()
	if err != nil || adminUser == nil || !adminUser.Enabled || len(password) == 0 || len(password) > 1024 || !CheckPasswordHash(adminUser.PasswordHash, password) {
		sess.Flash("Invalid admin password for confirmation.", "danger")
		http.Redirect(w, r, fmt.Sprintf("/targets/%s/privileges/always-allow", targetID), http.StatusFound)
		return
	}

	s.RecordAudit(r, "target_privilege_policy_change_attempt", targetID, "", true, "", fmt.Sprintf("{\"new_policy\":\"always_allow\",\"old_policy\":\"%s\"}", target.PrivilegePolicy), true)

	target.PrivilegePolicy = "always_allow"
	activity := s.auditEntry(r, "target_privilege_policy_change", targetID, "", true, "", "Enabled always_allow with re-authentication")
	if !s.saveTargetConfiguration(w, r, target, expected, "target_privilege_policy_change", reloadURL, activity) {
		return
	}
	sess.Flash(fmt.Sprintf("Privilege policy set to always_allow for Target '%s'.", targetID), "warning")
	http.Redirect(w, r, fmt.Sprintf("/targets/%s/edit", targetID), http.StatusFound)
}

// ---------------------------------------------------------------------------
// Projects Management
// ---------------------------------------------------------------------------

type projectListRow struct {
	registry.Project
	Revision string `json:"project_revision"`
}

func projectListRows(projects []registry.Project) []projectListRow {
	rows := make([]projectListRow, 0, len(projects))
	for _, project := range projects {
		project.Tasks = nil
		rows = append(rows, projectListRow{Project: project, Revision: project.ConfigRevision()})
	}
	return rows
}

func (s *Server) handleProjectsList(w http.ResponseWriter, r *http.Request) {
	targetFilter := r.URL.Query().Get("target")
	projects, err := s.cfg.Store.ListProjectRecords(r.Context(), targetFilter)
	if s.failStoreRead(w, r, "list_projects", err) {
		return
	}
	s.render(w, r, "projects.html", pongo2.Context{
		"projects":      projectListRows(projects),
		"target_filter": targetFilter,
		"section":       "projects",
	})
}

func (s *Server) handleProjectAdd(w http.ResponseWriter, r *http.Request) {
	targets, err := s.cfg.Store.ListTargets(r.Context())
	if s.failStoreRead(w, r, "list_targets_for_project", err) {
		return
	}
	if r.Method == http.MethodGet {
		s.render(w, r, "project_form.html", pongo2.Context{
			"is_edit": false,
			"project": nil,
			"targets": targets,
			"section": "projects",
		})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form data.", http.StatusBadRequest)
		return
	}
	project := registry.Project{
		TargetID:    strings.TrimSpace(r.FormValue("target_id")),
		ID:          strings.TrimSpace(r.FormValue("id")),
		DisplayName: strings.TrimSpace(r.FormValue("display_name")),
		Root:        strings.TrimSpace(r.FormValue("root")),
		Read:        r.FormValue("read") == "on",
		Write:       r.FormValue("write") == "on",
		Enabled:     r.FormValue("enabled") == "on",
	}
	sess := getSession(r)
	_, projectIDErr := registry.ValidateStableID(project.ID)
	_, targetIDErr := registry.ValidateStableID(project.TargetID)
	if projectIDErr != nil || targetIDErr != nil || project.Root == "" {
		sess.Flash("A valid Target, Project identifier and Root are required.", "danger")
		s.renderStatus(w, r, "project_form.html", pongo2.Context{
			"is_edit": false,
			"project": project,
			"targets": targets,
			"section": "projects",
		}, http.StatusUnprocessableEntity)
		return
	}
	s.RecordAudit(r, "add_project_attempt", project.TargetID, project.ID, true, "", fmt.Sprintf("Add project '%s'", project.ID), true)
	activity := s.auditEntry(r, "add_project", project.TargetID, project.ID, true, "", fmt.Sprintf("Added project '%s'", project.ID))
	if err := s.cfg.Store.AddProjectAudited(r.Context(), project, activity); err != nil {
		s.RecordAudit(r, "add_project", project.TargetID, project.ID, false, "STORE_ERROR", "Project creation failed", false)
		sess.Flash("Project could not be saved. Check the Target, identifier and diagnostics.", "danger")
		s.renderStatus(w, r, "project_form.html", pongo2.Context{"is_edit": false, "project": project, "targets": targets, "section": "projects"}, http.StatusInternalServerError)
		return
	}
	sess.Flash(fmt.Sprintf("Project '%s' created successfully.", project.ID), "success")
	http.Redirect(w, r, "/projects", http.StatusFound)
}

func (s *Server) handleProjectSubroutes(w http.ResponseWriter, r *http.Request) {
	relPath := strings.TrimPrefix(r.URL.Path, "/projects/")
	parts := strings.Split(relPath, "/")
	if len(parts) < 3 {
		http.NotFound(w, r)
		return
	}
	targetID := parts[0]
	projectID := parts[1]
	action := parts[2]

	// Quick restrictions remain possible even if an independent Task cannot
	// be decoded. All other routes still require the complete Project.
	toggle := action == "toggle" || action == "toggle-read" || action == "toggle-write"
	loadProject := s.cfg.Store.GetProject
	if toggle {
		loadProject = s.cfg.Store.GetProjectRecord
	}
	project, err := loadProject(r.Context(), targetID, projectID, true)
	if err != nil {
		if code := registry.ErrorCode(err); code == "UNKNOWN_PROJECT" || code == "UNKNOWN_TARGET" {
			http.NotFound(w, r)
		} else {
			s.failStoreRead(w, r, "get_project", err)
		}
		return
	}
	sess := getSession(r)

	if action == "task-add" || action == "task-update" || action == "task-delete" {
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "Invalid form data.", http.StatusBadRequest)
			return
		}
		editURL := fmt.Sprintf("/projects/%s/%s/edit", targetID, projectID)
		taskName := strings.TrimSpace(r.FormValue("task_name"))

		taskAuditAction := map[string]string{"task-add": "add_task", "task-update": "update_task", "task-delete": "delete_task"}[action]
		conflict := func() {
			s.RecordAudit(r, taskAuditAction, targetID, projectID, false, "TASK_CONFIG_CONFLICT", "Task configuration changed before saving", false)
			sess.Flash("Task configuration changed in another request. Review current values before retrying.", "warning")
			http.Redirect(w, r, editURL, http.StatusFound)
		}
		projectRevision, valid := postConfigRevision(r, "project_revision")
		if !valid {
			http.Error(w, "Project revision required. Refresh Projects before retrying.", http.StatusBadRequest)
			return
		}
		taskRevision := ""
		if action != "task-add" {
			taskRevision, valid = postConfigRevision(r, "task_revision")
			if !valid {
				http.Error(w, "Task revision required. Refresh Projects before retrying.", http.StatusBadRequest)
				return
			}
			current, exists := project.Tasks[taskName]
			if !exists || current.ConfigRevision(targetID, projectID, taskName) != taskRevision {
				conflict()
				return
			}
		}
		if project.ConfigRevision() != projectRevision {
			conflict()
			return
		}
		save := func(err error) bool {
			if registry.ErrorCode(err) == "TASK_CONFIG_CONFLICT" {
				conflict()
				return false
			}
			return !s.failStoreMutation(w, r, taskAuditAction, targetID, projectID, err)
		}

		if action == "task-delete" {
			if taskName == "" {
				sess.Flash("Task name is required.", "danger")
				http.Redirect(w, r, editURL, http.StatusFound)
				return
			}
			s.RecordAudit(r, "delete_task_attempt", targetID, projectID, true, "", fmt.Sprintf("Delete task '%s'", taskName), true)
			activity := s.auditEntry(r, "delete_task", targetID, projectID, true, "", fmt.Sprintf("Deleted task '%s'", taskName))
			if !save(s.cfg.Store.DeleteTaskAudited(r.Context(), targetID, projectID, taskName, projectRevision, taskRevision, activity)) {
				return
			}
			sess.Flash(fmt.Sprintf("Task '%s' deleted.", taskName), "success")
			http.Redirect(w, r, editURL, http.StatusFound)
			return
		}

		taskName, task, err := parseProjectTaskForm(r)
		if err != nil {
			sess.Flash(err.Error(), "danger")
			http.Redirect(w, r, editURL, http.StatusFound)
			return
		}
		if action == "task-add" {
			if _, exists := project.Tasks[taskName]; exists {
				sess.Flash(fmt.Sprintf("Task '%s' already exists.", taskName), "danger")
				http.Redirect(w, r, editURL, http.StatusFound)
				return
			}
			s.RecordAudit(r, "add_task_attempt", targetID, projectID, true, "", fmt.Sprintf("Add task '%s'", taskName), true)
			activity := s.auditEntry(r, "add_task", targetID, projectID, true, "", fmt.Sprintf("Added task '%s'", taskName))
			if !save(s.cfg.Store.AddTaskAudited(r.Context(), targetID, projectID, taskName, task, projectRevision, activity)) {
				return
			}
			sess.Flash(fmt.Sprintf("Task '%s' added.", taskName), "success")
		} else {
			s.RecordAudit(r, "update_task_attempt", targetID, projectID, true, "", fmt.Sprintf("Update task '%s'", taskName), true)
			activity := s.auditEntry(r, "update_task", targetID, projectID, true, "", fmt.Sprintf("Updated task '%s'", taskName))
			if !save(s.cfg.Store.UpdateTaskAudited(r.Context(), targetID, projectID, taskName, task, projectRevision, taskRevision, activity)) {
				return
			}
			sess.Flash(fmt.Sprintf("Task '%s' updated.", taskName), "success")
		}
		http.Redirect(w, r, editURL, http.StatusFound)
		return
	}

	if action == "edit" && r.Method == http.MethodGet {
		targets, err := s.cfg.Store.ListTargets(r.Context())
		if s.failStoreRead(w, r, "list_targets_for_project_edit", err) {
			return
		}
		s.render(w, r, "project_form.html", pongo2.Context{
			"project":          project,
			"project_revision": project.ConfigRevision(),
			"is_edit":          true,
			"targets":          targets,
			"task_rows":        projectTaskRows(project),
			"show_tasks":       true,
			"section":          "projects",
		})
		return
	}

	auditActions := map[string]string{
		"edit": "update_project", "toggle": "toggle_project",
		"toggle-read": "toggle_project_read", "toggle-write": "toggle_project_write",
	}
	if auditAction, ok := auditActions[action]; ok {
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "Invalid form data.", http.StatusBadRequest)
			return
		}
		expected, valid := postConfigRevision(r, "project_revision")
		if !valid {
			http.Error(w, "Project revision required. Refresh Projects before retrying.", http.StatusBadRequest)
			return
		}
		reloadURL := "/projects"
		if action == "edit" {
			reloadURL = fmt.Sprintf("/projects/%s/%s/edit", targetID, projectID)
		}
		conflict := func() {
			s.RecordAudit(r, auditAction, targetID, projectID, false, "PROJECT_CONFIG_CONFLICT", "Project configuration changed before saving", false)
			sess.Flash("Project configuration changed in another request. Review current values before retrying.", "warning")
			http.Redirect(w, r, reloadURL, http.StatusFound)
		}
		if project.ConfigRevision() != expected {
			conflict()
			return
		}

		// A quick toggle can also expand access. Do not use the metadata
		// projection for that direction: the previously required complete
		// Project read must still succeed. Check the same revision again
		// before applying the change; the transaction also checks it.
		enabling := (action == "toggle" && !project.Enabled) ||
			(action == "toggle-read" && !project.Read) ||
			(action == "toggle-write" && !project.Write)
		if enabling {
			current, err := s.cfg.Store.GetProject(r.Context(), targetID, projectID, true)
			if s.failStoreRead(w, r, "get_project", err) {
				return
			}
			if current.ConfigRevision() != expected {
				conflict()
				return
			}
		}

		var attempt, detail, success string
		switch action {
		case "edit":
			project.DisplayName = strings.TrimSpace(r.FormValue("display_name"))
			project.Root = strings.TrimSpace(r.FormValue("root"))
			project.Read = r.FormValue("read") == "on"
			project.Write = r.FormValue("write") == "on"
			project.Enabled = r.FormValue("enabled") == "on"
			if project.Root == "" {
				sess.Flash("Root Directory Path is required.", "danger")
				targets, listErr := s.cfg.Store.ListTargets(r.Context())
				if s.failStoreRead(w, r, "list_targets_for_project_edit_validation", listErr) {
					return
				}
				s.renderStatus(w, r, "project_form.html", pongo2.Context{
					"project":          project,
					"project_revision": expected,
					"is_edit":          true,
					"targets":          targets,
					"section":          "projects",
				}, http.StatusUnprocessableEntity)
				return
			}
			attempt = fmt.Sprintf("Update project '%s'", projectID)
			detail = fmt.Sprintf("Updated project '%s'", projectID)
			success = fmt.Sprintf("Project '%s' updated.", projectID)
		case "toggle":
			project.Enabled = !project.Enabled
			attempt = fmt.Sprintf("Project enabled -> %v", project.Enabled)
			detail = fmt.Sprintf("Project enabled=%v", project.Enabled)
			success = fmt.Sprintf("Project '%s' enabled=%v.", projectID, project.Enabled)
		case "toggle-read", "toggle-write":
			field := "read"
			var value bool
			if action == "toggle-read" {
				project.Read = !project.Read
				value = project.Read
			} else {
				field = "write"
				project.Write = !project.Write
				value = project.Write
			}
			attempt = fmt.Sprintf("Project %s -> %v", field, value)
			detail = fmt.Sprintf("Project %s=%v", field, value)
			success = fmt.Sprintf("Project '%s' %s capability set to %v.", projectID, field, value)
		}
		s.RecordAudit(r, auditAction+"_attempt", targetID, projectID, true, "", attempt, true)
		activity := s.auditEntry(r, auditAction, targetID, projectID, true, "", detail)
		err := s.cfg.Store.UpdateProjectAudited(r.Context(), project, expected, activity)
		if registry.ErrorCode(err) == "PROJECT_CONFIG_CONFLICT" {
			conflict()
			return
		}
		if s.failStoreMutation(w, r, auditAction, targetID, projectID, err) {
			return
		}
		sess.Flash(success, "success")
		http.Redirect(w, r, "/projects", http.StatusFound)
		return
	}

	http.NotFound(w, r)
}

// ---------------------------------------------------------------------------
// Clients Management

// ---------------------------------------------------------------------------
// Clients Management
// ---------------------------------------------------------------------------

func (s *Server) handleClientsList(w http.ResponseWriter, r *http.Request) {
	clients, err := s.cfg.Store.ListClients(r.Context())
	if s.failStoreRead(w, r, "list_clients", err) {
		return
	}

	// Display configured enabled grants, not inferred effective authorization.
	// Stream the complete typed inventory once; a corrupt row invalidates the
	// entire observation rather than permitting partial or misleading badges.
	capabilities := policy.GrantCapabilities()
	type grantSummary struct {
		enabled int
		known   map[string]bool
		unknown bool
	}
	summaries := make(map[string]*grantSummary, len(clients))
	for _, client := range clients {
		summaries[client.ID] = &grantSummary{known: make(map[string]bool)}
	}
	err = s.cfg.Store.VisitGrants(r.Context(), "", func(g registry.Grant) {
		summary := summaries[g.ClientID]
		if summary == nil || !g.Enabled {
			return
		}
		summary.enabled++
		capability := strings.TrimSpace(g.Capability)
		if _, found := slices.BinarySearch(capabilities, capability); found {
			summary.known[capability] = true
		} else {
			summary.unknown = true
		}
	})
	if s.failStoreRead(w, r, "list_client_grants", err) {
		return
	}

	viewClients := make([]map[string]interface{}, 0, len(clients))
	for _, c := range clients {
		summary := summaries[c.ID]
		var configured []string
		for _, capability := range capabilities {
			if summary.known[capability] {
				configured = append(configured, capability)
			}
		}
		viewClients = append(viewClients, map[string]interface{}{
			"id":                 c.ID,
			"display_name":       c.DisplayName,
			"provider":           c.Provider,
			"protocol":           c.Protocol,
			"enabled":            c.Enabled,
			"configured_grants":  configured,
			"unknown_capability": summary.unknown,
			"client_revision":    c.ConfigRevision(),
			"grant_count":        summary.enabled,
		})
	}

	s.render(w, r, "clients.html", pongo2.Context{
		"clients": viewClients,
		"section": "clients",
	})
}

func (s *Server) handleClientAdd(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		s.render(w, r, "client_form.html", pongo2.Context{
			"is_edit": false,
			"client":  nil,
			"section": "clients",
		})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form data.", http.StatusBadRequest)
		return
	}
	client := registry.Client{
		ID:          strings.TrimSpace(r.FormValue("id")),
		DisplayName: strings.TrimSpace(r.FormValue("display_name")),
		Provider:    strings.TrimSpace(r.FormValue("provider")),
		Protocol:    strings.TrimSpace(r.FormValue("protocol")),
		Notes:       strings.TrimSpace(r.FormValue("notes")),
		Enabled:     r.FormValue("enabled") == "on",
	}
	if client.Protocol == "" {
		client.Protocol = "mcp"
	}

	sess := getSession(r)
	_, clientIDErr := registry.ValidateStableID(client.ID)
	if clientIDErr != nil || client.DisplayName == "" {
		sess.Flash("A valid Client identifier and Display Name are required.", "danger")
		s.renderStatus(w, r, "client_form.html", pongo2.Context{
			"is_edit": false,
			"client":  client,
			"section": "clients",
		}, http.StatusUnprocessableEntity)
		return
	}
	if policy.IsReservedInternalClientID(client.ID) {
		sess.Flash("That Client ID is reserved for internal gateway principals.", "danger")
		s.renderStatus(w, r, "client_form.html", pongo2.Context{
			"is_edit": false,
			"client":  client,
			"section": "clients",
		}, http.StatusUnprocessableEntity)
		return
	}

	s.RecordAudit(r, "add_client_attempt", "", "", true, "", fmt.Sprintf("Add AI client '%s'", client.ID), true)
	activity := s.auditEntry(r, "add_client", "", "", true, "", fmt.Sprintf("Added AI client '%s'", client.ID))
	if err := s.cfg.Store.AddClientAudited(r.Context(), client, activity); err != nil {
		s.RecordAudit(r, "add_client", "", "", false, "STORE_ERROR", "Client creation failed", false)
		sess.Flash("Client could not be saved. Check whether the identifier already exists and review diagnostics.", "danger")
		s.renderStatus(w, r, "client_form.html", pongo2.Context{"is_edit": false, "client": client, "section": "clients"}, http.StatusInternalServerError)
		return
	}
	sess.Flash(fmt.Sprintf("Client '%s' registered.", client.ID), "success")
	http.Redirect(w, r, "/clients", http.StatusFound)
}

func (s *Server) handleClientSubroutes(w http.ResponseWriter, r *http.Request) {
	relPath := strings.TrimPrefix(r.URL.Path, "/clients/")
	parts := strings.Split(relPath, "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	clientID := parts[0]
	client, err := s.cfg.Store.GetClient(r.Context(), clientID)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	clientConflict := func(action, reload string) {
		s.RecordAudit(r, action, "", "", false, "CLIENT_CONFIG_CONFLICT", "Client configuration changed before saving", false)
		getSession(r).Flash("Client configuration changed in another request. Review current values before retrying.", "warning")
		http.Redirect(w, r, reload, http.StatusFound)
	}
	requireRevision := func(action, reload string) (string, bool) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "Invalid form data.", http.StatusBadRequest)
			return "", false
		}
		expected, valid := postConfigRevision(r, "client_revision")
		if !valid {
			http.Error(w, "Client revision required. Refresh Clients before retrying.", http.StatusBadRequest)
			return "", false
		}
		if client.ConfigRevision() != expected {
			clientConflict(action, reload)
			return "", false
		}
		return expected, true
	}
	save := func(expected, action, reload string, activity registry.Activity) bool {
		err := s.cfg.Store.UpdateClientAudited(r.Context(), client, expected, activity)
		if registry.ErrorCode(err) == "CLIENT_CONFIG_CONFLICT" {
			clientConflict(action, reload)
			return false
		}
		return !s.failStoreMutation(w, r, action, "", "", err)
	}
	sess := getSession(r)
	if len(parts) == 2 && parts[1] == "edit" {
		if r.Method == http.MethodGet {
			s.render(w, r, "client_form.html", pongo2.Context{
				"client":          client,
				"client_revision": client.ConfigRevision(),
				"is_edit":         true,
				"section":         "clients",
			})
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		reload := fmt.Sprintf("/clients/%s/edit", clientID)
		expected, ok := requireRevision("update_client", reload)
		if !ok {
			return
		}
		client.DisplayName = strings.TrimSpace(r.FormValue("display_name"))
		client.Provider = strings.TrimSpace(r.FormValue("provider"))
		client.Protocol = strings.TrimSpace(r.FormValue("protocol"))
		client.Notes = strings.TrimSpace(r.FormValue("notes"))
		client.Enabled = r.FormValue("enabled") == "on"
		if client.DisplayName == "" {
			sess.Flash("Display Name is required.", "danger")
			s.renderStatus(w, r, "client_form.html", pongo2.Context{
				"client":          client,
				"client_revision": expected,
				"is_edit":         true,
				"section":         "clients",
			}, http.StatusUnprocessableEntity)
			return
		}
		if client.Protocol == "" {
			client.Protocol = "mcp"
		}
		s.RecordAudit(r, "update_client_attempt", "", "", true, "", fmt.Sprintf("Update AI client '%s'", clientID), true)
		activity := s.auditEntry(r, "update_client", "", "", true, "", fmt.Sprintf("Updated client '%s'", clientID))
		if !save(expected, "update_client", reload, activity) {
			return
		}
		sess.Flash(fmt.Sprintf("Client '%s' updated.", clientID), "success")
		http.Redirect(w, r, "/clients", http.StatusFound)
		return
	}

	if len(parts) == 2 && parts[1] == "toggle" {
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		expected, ok := requireRevision("toggle_client", "/clients")
		if !ok {
			return
		}
		client.Enabled = !client.Enabled
		s.RecordAudit(r, "toggle_client_attempt", "", "", true, "", fmt.Sprintf("Client '%s' enabled -> %v", clientID, client.Enabled), true)
		activity := s.auditEntry(r, "toggle_client", "", "", true, "", fmt.Sprintf("Client enabled=%v", client.Enabled))
		if !save(expected, "toggle_client", "/clients", activity) {
			return
		}
		sess.Flash(fmt.Sprintf("Client '%s' enabled=%v.", clientID, client.Enabled), "success")
		http.Redirect(w, r, "/clients", http.StatusFound)
		return
	}

	if len(parts) >= 2 && parts[1] == "grants" {
		s.handleClientGrants(w, r, client, parts[2:])
		return
	}

	http.NotFound(w, r)
}

type grantPreset struct {
	ID           string
	Name         string
	Category     string
	Description  string
	Capabilities []string
	HighImpact   bool
}

func grantPresets() []grantPreset {
	return []grantPreset{
		{ID: "read-only", Name: "Read only", Category: "Target presets", Description: "Structured read-only access to files, directories, search, Git status and Target status.", Capabilities: []string{"read"}},
		{ID: "structured-operator", Name: "Structured operator", Category: "Target presets", Description: "Read/write access plus allowlisted Tasks using structured tools; no arbitrary Target shell.", Capabilities: []string{"read", "write", "tasks"}},
		{ID: "trusted-shell", Name: "Trusted shell", Category: "Target presets", Description: "Structured operator access plus arbitrary run_command execution in the authorized Project scope.", Capabilities: []string{"read", "write", "tasks", "target_shell"}},
		{ID: "privileged-shell", Name: "Privileged shell", Category: "Target presets", Description: "Trusted shell plus explicit target_admin. OS elevation still requires Target privilege policy, backend readiness and any configured approval.", Capabilities: []string{"read", "write", "tasks", "target_shell", policy.TargetPrivilegeCapability}, HighImpact: true},
		{ID: "gateway-diagnostics", Name: "Gateway diagnostics", Category: "Gateway presets", Description: "Read-only Gateway operational diagnostics through status and Doctor.", Capabilities: []string{"status", "doctor"}},
		{ID: "gateway-maintenance", Name: "Gateway maintenance", Category: "Gateway presets", Description: "Gateway diagnostics plus backup and maintenance operations; excludes reboot.", Capabilities: []string{"status", "doctor", "backup", "maintenance"}},
		{ID: "gateway-administrator", Name: "Gateway administrator", Category: "Gateway presets", Description: "Administrative Gateway operations through the admin capability.", Capabilities: []string{"admin"}},
		{ID: "all-ordinary-access", Name: "All ordinary access", Category: "Broad access", Description: "Wildcard * for all compatible ordinary capabilities. It never grants target_admin.", Capabilities: []string{"*"}, HighImpact: true},
	}
}

func grantPresetRows() []map[string]interface{} {
	presets := grantPresets()
	rows := make([]map[string]interface{}, 0, len(presets))
	for _, preset := range presets {
		rows = append(rows, map[string]interface{}{
			"id":               preset.ID,
			"name":             preset.Name,
			"category":         preset.Category,
			"description":      preset.Description,
			"capabilities":     preset.Capabilities,
			"capabilities_csv": strings.Join(preset.Capabilities, ","),
			"high_impact":      preset.HighImpact,
		})
	}
	return rows
}

func grantCapabilityDescription(capability string) string {
	switch capability {
	case "read":
		return "Structured read-only operations such as file reads, directory listing, search, Git status and Target status."
	case "write":
		return "Structured filesystem mutations. Still subject to global writes and Project write policy."
	case "tasks":
		return "Execution of allowlisted Project Tasks."
	case "execute":
		return "Authorizes execution capabilities currently associated with run_task and run_command."
	case "target_shell":
		return "Authorizes arbitrary run_command execution within an authorized Project. Does not grant OS administrative privilege."
	case policy.TargetPrivilegeCapability:
		return "Second authorization gate for OS privilege elevation. Does not grant target_shell by itself."
	case "admin":
		return "Gateway administrative operations such as status, Doctor, backup, maintenance and reboot."
	case "android_status":
		return "Wi-Fi ADB diagnostic only. Requires an explicit exact Target grant with all Projects (*) and does not authorize shell or mutations."
	case "*":
		return "All compatible ordinary capabilities. Never grants target_admin or android_status."
	}
	tools := make([]string, 0, 1)
	for tool, allowed := range policy.ToolCapabilities {
		for _, candidate := range allowed {
			if candidate == capability {
				tools = append(tools, tool)
				break
			}
		}
	}
	sort.Strings(tools)
	if len(tools) == 1 {
		return fmt.Sprintf("Authorizes the %s tool.", tools[0])
	}
	if len(tools) > 1 {
		return fmt.Sprintf("Authorizes Policy-mapped tools: %s.", strings.Join(tools, ", "))
	}
	return "Supported grant capability from the current Policy catalog."
}

func grantCapabilityRows(r *http.Request, selectedCapabilities []string) []map[string]interface{} {
	selected := map[string]bool{}
	if r != nil && r.Method == http.MethodPost {
		_ = r.ParseForm()
		for _, raw := range r.PostForm["capability"] {
			selected[strings.TrimSpace(raw)] = true
		}
	} else {
		for _, raw := range selectedCapabilities {
			selected[strings.TrimSpace(raw)] = true
		}
	}
	priority := map[string]int{
		"read": 0, "write": 1, "tasks": 2, "execute": 3,
		"target_shell": 4, policy.TargetPrivilegeCapability: 5, "admin": 6, "*": 7,
	}
	capabilities := policy.GrantCapabilities()
	sort.SliceStable(capabilities, func(i, j int) bool {
		pi, iok := priority[capabilities[i]]
		pj, jok := priority[capabilities[j]]
		if iok != jok {
			return iok
		}
		if iok && pi != pj {
			return pi < pj
		}
		return capabilities[i] < capabilities[j]
	})
	rows := make([]map[string]interface{}, 0, len(capabilities))
	for _, capability := range capabilities {
		category := "Specific capabilities"
		switch capability {
		case "read", "write", "tasks", "execute", "target_shell", policy.TargetPrivilegeCapability:
			category = "Target capabilities"
		case "admin", "status", "doctor", "backup", "maintenance", "reboot":
			category = "Gateway capabilities"
		case "*":
			category = "Broad access"
		}
		rows = append(rows, map[string]interface{}{
			"name":        capability,
			"description": grantCapabilityDescription(capability),
			"category":    category,
			"high_impact": capability == "*" || capability == policy.TargetPrivilegeCapability,
			"selected":    selected[capability],
		})
	}
	return rows
}

func normalizeGrantCapabilitiesAllowEmpty(values []string) ([]string, error) {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, raw := range values {
		capability := strings.TrimSpace(raw)
		if capability == "" {
			continue
		}
		if !policy.IsGrantCapability(capability) {
			return nil, fmt.Errorf("unsupported capability %q", capability)
		}
		if _, ok := seen[capability]; ok {
			continue
		}
		seen[capability] = struct{}{}
		out = append(out, capability)
	}
	sort.Strings(out)
	return out, nil
}

func normalizeGrantCapabilities(values []string) ([]string, error) {
	out, err := normalizeGrantCapabilitiesAllowEmpty(values)
	if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("at least one capability is required")
	}
	return out, nil
}

func grantSelectionIsHighImpact(capabilities []string) bool {
	for _, capability := range capabilities {
		if capability == "*" || capability == policy.TargetPrivilegeCapability {
			return true
		}
	}
	return false
}

func validateGrantScope(ctx context.Context, store *registry.Store, targetID, projectID string) error {
	if targetID == "" {
		return fmt.Errorf("Target is required")
	}
	if targetID != "*" {
		if _, err := store.GetTarget(ctx, targetID, true); err != nil {
			return fmt.Errorf("invalid Target scope: %w", err)
		}
	}
	if projectID != "*" {
		if targetID == "*" {
			return fmt.Errorf("a specific Project requires a specific Target")
		}
		if _, err := store.GetProject(ctx, targetID, projectID, true); err != nil {
			return fmt.Errorf("invalid Project scope: %w", err)
		}
	}
	return nil
}

func validateGrantBatchForm(ctx context.Context, store *registry.Store, r *http.Request, clientID string) ([]registry.Grant, registry.Grant, error) {
	if err := r.ParseForm(); err != nil {
		return nil, registry.Grant{}, fmt.Errorf("parse grant form: %w", err)
	}
	targetID := strings.TrimSpace(r.PostForm.Get("target_id"))
	projectID := strings.TrimSpace(r.PostForm.Get("project_id"))
	if projectID == "" {
		projectID = "*"
	}
	formGrant := registry.Grant{ClientID: clientID, TargetID: targetID, ProjectID: projectID, Enabled: r.PostForm.Get("enabled") == "on"}
	capabilities, err := normalizeGrantCapabilities(r.PostForm["capability"])
	if err != nil {
		return nil, formGrant, err
	}
	formGrant.Capability = capabilities[0]
	if err := validateGrantScope(ctx, store, targetID, projectID); err != nil {
		return nil, formGrant, err
	}
	if grantSelectionIsHighImpact(capabilities) && r.PostForm.Get("confirm_high_impact") != "on" {
		return nil, formGrant, fmt.Errorf("high-impact access requires explicit confirmation")
	}
	existing, err := store.ListGrants(ctx, clientID)
	if err != nil {
		return nil, formGrant, fmt.Errorf("list existing grants: %w", err)
	}
	for _, capability := range capabilities {
		for _, candidate := range existing {
			if candidate.TargetID == targetID && candidate.ProjectID == projectID && strings.TrimSpace(candidate.Capability) == capability {
				return nil, formGrant, fmt.Errorf("duplicate grant already exists for this client, Target, Project, and capability %q", capability)
			}
		}
	}
	grants := make([]registry.Grant, 0, len(capabilities))
	for _, capability := range capabilities {
		grants = append(grants, registry.Grant{
			ClientID: clientID, TargetID: targetID, ProjectID: projectID,
			Capability: capability, Enabled: formGrant.Enabled,
		})
	}
	return grants, formGrant, nil
}

func grantScopeCapabilities(grants []registry.Grant, anchor registry.Grant) []string {
	capabilities := make([]string, 0)
	for _, grant := range grants {
		if grant.TargetID == anchor.TargetID && grant.ProjectID == anchor.ProjectID {
			capabilities = append(capabilities, strings.TrimSpace(grant.Capability))
		}
	}
	sort.Strings(capabilities)
	return capabilities
}

func grantScopeRows(grants []registry.Grant) []map[string]interface{} {
	type scopeKey struct {
		targetID  string
		projectID string
	}
	type scopeState struct {
		anchorID     int64
		targetID     string
		projectID    string
		capabilities []string
		enabledCount int
		highImpact   bool
	}

	order := make([]scopeKey, 0)
	grouped := make(map[scopeKey]*scopeState)
	for _, grant := range grants {
		key := scopeKey{targetID: grant.TargetID, projectID: grant.ProjectID}
		scope, ok := grouped[key]
		if !ok {
			scope = &scopeState{
				anchorID:  grant.ID,
				targetID:  grant.TargetID,
				projectID: grant.ProjectID,
			}
			grouped[key] = scope
			order = append(order, key)
		}
		capability := strings.TrimSpace(grant.Capability)
		scope.capabilities = append(scope.capabilities, capability)
		if grant.Enabled {
			scope.enabledCount++
		}
		if capability == "*" || capability == policy.TargetPrivilegeCapability {
			scope.highImpact = true
		}
	}

	rows := make([]map[string]interface{}, 0, len(order))
	for _, key := range order {
		scope := grouped[key]
		sort.Strings(scope.capabilities)
		enabledState := "disabled"
		desiredEnabled := "true"
		if scope.enabledCount == len(scope.capabilities) {
			enabledState = "enabled"
			desiredEnabled = "false"
		} else if scope.enabledCount > 0 {
			enabledState = "mixed"
		}
		rows = append(rows, map[string]interface{}{
			"anchor_id":          scope.anchorID,
			"target_id":          scope.targetID,
			"project_id":         scope.projectID,
			"capabilities":       scope.capabilities,
			"capabilities_label": strings.Join(scope.capabilities, ", "),
			"enabled_state":      enabledState,
			"desired_enabled":    desiredEnabled,
			"high_impact":        scope.highImpact,
			"grant_count":        len(scope.capabilities),
		})
	}
	return rows
}

func validateGrantScopeEditForm(r *http.Request) ([]string, []string, error) {
	if err := r.ParseForm(); err != nil {
		return nil, nil, fmt.Errorf("parse grant scope form: %w", err)
	}
	expected, err := normalizeGrantCapabilities(r.PostForm["expected_capability"])
	if err != nil {
		return nil, nil, fmt.Errorf("invalid original access scope: %w", err)
	}
	desired, err := normalizeGrantCapabilitiesAllowEmpty(r.PostForm["capability"])
	if err != nil {
		return nil, expected, err
	}
	if len(desired) == 0 && r.PostForm.Get("confirm_remove_all") != "on" {
		return nil, expected, fmt.Errorf("removing all access from this scope requires explicit confirmation")
	}
	if grantSelectionIsHighImpact(desired) && r.PostForm.Get("confirm_high_impact") != "on" {
		return nil, expected, fmt.Errorf("high-impact access requires explicit confirmation")
	}
	return desired, expected, nil
}

func (s *Server) renderClientGrants(w http.ResponseWriter, r *http.Request, client registry.Client, editingGrant *registry.Grant, accessResult interface{}) bool {
	return s.renderClientGrantsStatus(w, r, client, editingGrant, editingGrant, accessResult, http.StatusOK)
}

func (s *Server) renderClientGrantsStatus(
	w http.ResponseWriter,
	r *http.Request,
	client registry.Client,
	editingGrant *registry.Grant,
	formGrant *registry.Grant,
	accessResult interface{},
	status int,
) bool {
	grants, err := s.cfg.Store.ListGrants(r.Context(), client.ID)
	if s.failStoreRead(w, r, "list_client_grants", err) {
		return false
	}
	targets, err := s.cfg.Store.ListTargets(r.Context())
	if s.failStoreRead(w, r, "list_targets_for_grants", err) {
		return false
	}
	projects, err := s.cfg.Store.ListProjectRecords(r.Context(), "")
	if s.failStoreRead(w, r, "list_projects_for_grants", err) {
		return false
	}

	scopeCapabilities := []string(nil)
	expectedCapabilities := []string(nil)
	if editingGrant != nil {
		scopeCapabilities = grantScopeCapabilities(grants, *editingGrant)
		expectedCapabilities = append(expectedCapabilities, scopeCapabilities...)
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			expectedCapabilities = append([]string(nil), r.PostForm["expected_capability"]...)
		}
	}

	type toolChoice struct{ Name, Scope string }
	toolNames := core.CatalogTools()
	toolChoices := make([]toolChoice, 0, len(toolNames))
	for _, tool := range toolNames {
		toolChoices = append(toolChoices, toolChoice{Name: tool, Scope: core.ToolAccessScope(tool)})
	}
	s.renderStatus(w, r, "client_grants.html", pongo2.Context{
		"client":                client,
		"grant_scopes":          grantScopeRows(grants),
		"targets":               targets,
		"projects":              projects,
		"tool_choices":          toolChoices,
		"grant_capability_rows": grantCapabilityRows(r, scopeCapabilities),
		"grant_presets":         grantPresetRows(),
		"editing_grant":         editingGrant,
		"grant_form":            formGrant,
		"expected_capabilities": expectedCapabilities,
		"access_result":         accessResult,
		"section":               "clients",
	}, status)
	return true
}

func (s *Server) handleClientGrants(w http.ResponseWriter, r *http.Request, client registry.Client, sub []string) {
	sess := getSession(r)

	if len(sub) == 0 {
		if r.Method != http.MethodGet {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		s.renderClientGrants(w, r, client, nil, nil)
		return
	}

	if len(sub) == 1 && sub[0] == "add" {
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		grants, formGrant, err := validateGrantBatchForm(r.Context(), s.cfg.Store, r, client.ID)
		if err != nil {
			sess.Flash(fmt.Sprintf("Invalid grants: %v", err), "danger")
			s.renderClientGrantsStatus(w, r, client, nil, &formGrant, nil, http.StatusUnprocessableEntity)
			return
		}
		capabilities := make([]string, 0, len(grants))
		activities := make([]registry.Activity, 0, len(grants))
		for _, grant := range grants {
			capabilities = append(capabilities, grant.Capability)
			activities = append(activities, s.auditEntry(r, "add_grant", grant.TargetID, grant.ProjectID, true, "", fmt.Sprintf("Added grant '%s' for client '%s'", grant.Capability, client.ID)))
		}
		targetID, projectID := grants[0].TargetID, grants[0].ProjectID
		s.RecordAudit(r, "add_grants_attempt", targetID, projectID, true, "", fmt.Sprintf("Add grants [%s] for client '%s'", strings.Join(capabilities, ", "), client.ID), true)
		if _, err := s.cfg.Store.AddGrantsAudited(r.Context(), grants, activities); s.failStoreMutation(w, r, "add_grants", targetID, projectID, err) {
			return
		}
		sess.Flash(fmt.Sprintf("%d grant(s) added successfully.", len(grants)), "success")
		http.Redirect(w, r, fmt.Sprintf("/clients/%s/grants", client.ID), http.StatusFound)
		return
	}

	if len(sub) == 1 && sub[0] == "check" {
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "Invalid form data.", http.StatusBadRequest)
			return
		}
		targetID := strings.TrimSpace(r.FormValue("target_id"))
		projectID := strings.TrimSpace(r.FormValue("project_id"))
		toolName := strings.TrimSpace(r.FormValue("tool_name"))
		privilegeRequest := strings.ToLower(strings.TrimSpace(r.FormValue("privilege")))
		if privilegeRequest == "" {
			privilegeRequest = "standard"
		}
		evalTargetID, evalProjectID := core.AccessCheckScope(toolName, targetID, projectID)
		check, err := s.cfg.Core.CheckToolAccess(r.Context(), client.ID, evalTargetID, evalProjectID, toolName, privilegeRequest)
		action := "check_effective_access"
		if toolName == "run_command" {
			action = "check_effective_run_command_access"
		}
		if s.failStoreRead(w, r, action, err) {
			return
		}
		message := check.Reason
		if check.Allowed && message == "" {
			if toolName == "run_command" {
				message = "Allowed by current policy and Target privilege gate. Execution is not verified."
			} else {
				message = "Allowed by current configuration gates. Reachability and execution are not verified."
			}
		}
		message = translateAdmin(s.displayLanguage(r), message)
		// The displayed scope is the one actually evaluated, not an unused
		// selection from a previous tool.
		targetID, projectID = evalTargetID, evalProjectID
		if targetID == "" {
			targetID = "*"
		}
		if projectID == "" {
			projectID = "*"
		}

		accessResult := map[string]interface{}{
			"allowed":           check.Allowed,
			"code":              check.Code,
			"tool_name":         toolName,
			"target_id":         targetID,
			"project_id":        projectID,
			"privilege_request": privilegeRequest,
			"privilege":         check.Privilege,
			"message":           message,
		}
		s.renderClientGrants(w, r, client, nil, accessResult)
		return
	}

	if len(sub) == 2 {
		grantID, err := strconv.ParseInt(sub[0], 10, 64)
		if err != nil || grantID <= 0 {
			http.NotFound(w, r)
			return
		}
		action := sub[1]
		grant, err := s.cfg.Store.GetGrantForClient(r.Context(), client.ID, grantID)
		if err != nil {
			http.NotFound(w, r)
			return
		}

		if action == "edit" {
			if r.Method == http.MethodGet {
				s.renderClientGrants(w, r, client, &grant, nil)
				return
			}
			if r.Method != http.MethodPost {
				http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
				return
			}
			desired, expected, err := validateGrantScopeEditForm(r)
			if err != nil {
				sess.Flash(fmt.Sprintf("Invalid access scope: %v", err), "danger")
				s.renderClientGrantsStatus(w, r, client, &grant, &grant, nil, http.StatusUnprocessableEntity)
				return
			}
			s.RecordAudit(
				r, "sync_grant_scope_attempt", grant.TargetID, grant.ProjectID, true, "",
				fmt.Sprintf("Synchronize access scope for client '%s': expected=[%s] desired=[%s]", client.ID, strings.Join(expected, ", "), strings.Join(desired, ", ")),
				true,
			)
			activity := s.auditEntry(
				r, "sync_grant_scope", grant.TargetID, grant.ProjectID, true, "",
				fmt.Sprintf("Synchronized access scope for client '%s'", client.ID),
			)
			added, removed, err := s.cfg.Store.SyncGrantScopeAudited(
				r.Context(), client.ID, grant.TargetID, grant.ProjectID,
				expected, desired, activity,
			)
			if registry.ErrorCode(err) == "GRANT_SCOPE_CONFLICT" {
				s.RecordAudit(r, "sync_grant_scope", grant.TargetID, grant.ProjectID, false, "GRANT_SCOPE_CONFLICT", err.Error(), false)
				sess.Flash("This access scope changed while you were editing it. Reload and review the current Grants before saving.", "danger")
				s.renderClientGrantsStatus(w, r, client, &grant, &grant, nil, http.StatusConflict)
				return
			}
			if s.failStoreMutation(w, r, "sync_grant_scope", grant.TargetID, grant.ProjectID, err) {
				return
			}
			if len(added) == 0 && len(removed) == 0 {
				sess.Flash("Access scope is already up to date.", "info")
			} else {
				sess.Flash(fmt.Sprintf("Access updated: %d added, %d removed.", len(added), len(removed)), "success")
			}
			http.Redirect(w, r, fmt.Sprintf("/clients/%s/grants", client.ID), http.StatusFound)
			return
		}

		if action == "status" {
			if r.Method != http.MethodPost {
				http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
				return
			}
			if err := r.ParseForm(); err != nil {
				http.Error(w, "Invalid form data.", http.StatusBadRequest)
				return
			}
			expected, err := normalizeGrantCapabilities(r.PostForm["expected_capability"])
			if err != nil {
				sess.Flash(fmt.Sprintf("Invalid access scope: %v", err), "danger")
				s.renderClientGrantsStatus(w, r, client, nil, nil, nil, http.StatusUnprocessableEntity)
				return
			}
			desiredRaw := strings.TrimSpace(r.PostForm.Get("enabled"))
			var desiredEnabled bool
			switch desiredRaw {
			case "true":
				desiredEnabled = true
			case "false":
				desiredEnabled = false
			default:
				sess.Flash("Invalid access scope state.", "danger")
				s.renderClientGrantsStatus(w, r, client, nil, nil, nil, http.StatusUnprocessableEntity)
				return
			}
			s.RecordAudit(
				r, "set_grant_scope_enabled_attempt", grant.TargetID, grant.ProjectID, true, "",
				fmt.Sprintf("Set access scope enabled=%v for client '%s': expected=[%s]", desiredEnabled, client.ID, strings.Join(expected, ", ")),
				true,
			)
			activity := s.auditEntry(
				r, "set_grant_scope_enabled", grant.TargetID, grant.ProjectID, true, "",
				fmt.Sprintf("Set access scope enabled=%v for client '%s'", desiredEnabled, client.ID),
			)
			changed, err := s.cfg.Store.SetGrantScopeEnabledAudited(
				r.Context(), client.ID, grant.TargetID, grant.ProjectID, expected, desiredEnabled, activity,
			)
			if registry.ErrorCode(err) == "GRANT_SCOPE_CONFLICT" {
				s.RecordAudit(r, "set_grant_scope_enabled", grant.TargetID, grant.ProjectID, false, "GRANT_SCOPE_CONFLICT", err.Error(), false)
				sess.Flash("This access scope changed before its status could be updated. Reload and review the current Grants.", "danger")
				s.renderClientGrantsStatus(w, r, client, nil, nil, nil, http.StatusConflict)
				return
			}
			if s.failStoreMutation(w, r, "set_grant_scope_enabled", grant.TargetID, grant.ProjectID, err) {
				return
			}
			if changed == 0 {
				sess.Flash("Access scope status is already up to date.", "info")
			} else {
				sess.Flash(fmt.Sprintf("Access scope status updated for %d grant(s).", changed), "success")
			}
			http.Redirect(w, r, fmt.Sprintf("/clients/%s/grants", client.ID), http.StatusFound)
			return
		}

		if action == "delete" {
			if r.Method != http.MethodPost {
				http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
				return
			}
			if err := r.ParseForm(); err != nil {
				http.Error(w, "Invalid form data.", http.StatusBadRequest)
				return
			}
			expected, err := normalizeGrantCapabilities(r.PostForm["expected_capability"])
			if err != nil {
				sess.Flash(fmt.Sprintf("Invalid access scope: %v", err), "danger")
				s.renderClientGrantsStatus(w, r, client, nil, nil, nil, http.StatusUnprocessableEntity)
				return
			}
			s.RecordAudit(
				r, "delete_grant_scope_attempt", grant.TargetID, grant.ProjectID, true, "",
				fmt.Sprintf("Delete access scope for client '%s': expected=[%s]", client.ID, strings.Join(expected, ", ")),
				true,
			)
			activity := s.auditEntry(
				r, "delete_grant_scope", grant.TargetID, grant.ProjectID, true, "",
				fmt.Sprintf("Deleted access scope for client '%s'", client.ID),
			)
			_, removed, err := s.cfg.Store.SyncGrantScopeAudited(
				r.Context(), client.ID, grant.TargetID, grant.ProjectID, expected, nil, activity,
			)
			if registry.ErrorCode(err) == "GRANT_SCOPE_CONFLICT" {
				s.RecordAudit(r, "delete_grant_scope", grant.TargetID, grant.ProjectID, false, "GRANT_SCOPE_CONFLICT", err.Error(), false)
				sess.Flash("This access scope changed before it could be deleted. Reload and review the current Grants.", "danger")
				s.renderClientGrantsStatus(w, r, client, nil, nil, nil, http.StatusConflict)
				return
			}
			if s.failStoreMutation(w, r, "delete_grant_scope", grant.TargetID, grant.ProjectID, err) {
				return
			}
			sess.Flash(fmt.Sprintf("%d grant(s) deleted from the access scope.", len(removed)), "info")
			http.Redirect(w, r, fmt.Sprintf("/clients/%s/grants", client.ID), http.StatusFound)
			return
		}
	}

	http.NotFound(w, r)
}

// ---------------------------------------------------------------------------
// Activity Audit
// ---------------------------------------------------------------------------

// Explicit request only; independent of live polling and full-table counts.
func (s *Server) handleActivitySummary(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	summary, err := s.cfg.Store.RecentExecutionSummary(ctx)
	if err != nil {
		s.renderStatus(w, r, "activity_summary.html", pongo2.Context{"section": "activity", "unavailable": true}, http.StatusServiceUnavailable)
		return
	}
	s.render(w, r, "activity_summary.html", pongo2.Context{"section": "activity", "summary": summary, "sample_limit": registry.RecentActivityLimit})
}

func (s *Server) handleActivity(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	live := r.URL.Query().Get("live") == "1"
	if live {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
	}
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page > 1000000 {
		http.Error(w, "Page number out of range.", http.StatusBadRequest)
		return
	}
	if page < 1 || live {
		page = 1
	}
	limit := 25

	loc, timezoneName, err := loadAdminLocation(ctx, s.cfg.Store)
	if err != nil {
		http.Error(w, "Failed to load display time zone.", http.StatusInternalServerError)
		return
	}
	actorFilter := r.URL.Query().Get("actor")
	actionFilter := r.URL.Query().Get("action")
	targetFilter := r.URL.Query().Get("target_id")
	projectFilter := r.URL.Query().Get("project_id")
	resultFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("result")))
	if resultFilter != "" && resultFilter != "pass" && resultFilter != "deny" && resultFilter != "failed" && resultFilter != "attempt" && resultFilter != "unknown" {
		http.Error(w, "Invalid result filter.", http.StatusBadRequest)
		return
	}
	fromFilter := r.URL.Query().Get("from")
	toFilter := r.URL.Query().Get("to")

	fromUTC, err := localFilterToUTC(fromFilter, loc)
	if err != nil {
		http.Error(w, "Invalid From date/time filter.", http.StatusBadRequest)
		return
	}
	toUTC, err := localFilterToUTC(toFilter, loc)
	if err != nil {
		http.Error(w, "Invalid To date/time filter.", http.StatusBadRequest)
		return
	}
	if fromUTC != "" && toUTC != "" && fromUTC > toUTC {
		http.Error(w, "From date/time must not be after To date/time.", http.StatusBadRequest)
		return
	}

	filter := registry.ActivityFilter{
		RecentOnly: live,
		Actor:      actorFilter,
		Action:     actionFilter,
		TargetID:   targetFilter,
		ProjectID:  projectFilter,
		Result:     strings.ToUpper(resultFilter),
		From:       fromUTC,
		To:         toUTC,
	}
	displayFilters := map[string]string{
		"actor":      actorFilter,
		"action":     actionFilter,
		"target_id":  targetFilter,
		"project_id": projectFilter,
		"result":     resultFilter,
		"from":       fromFilter,
		"to":         toFilter,
	}

	total, totalPages := 0, 1
	if !live {
		total, err = s.cfg.Store.GetActivityCountFiltered(ctx, filter)
		if err != nil {
			http.Error(w, "Failed to count activity.", http.StatusInternalServerError)
			return
		}
		totalPages = max(1, int(math.Ceil(float64(total)/float64(limit))))
		// A bookmarked page may no longer exist after filters or retention change.
		page = min(page, totalPages)
	}

	offset := (page - 1) * limit
	items, err := s.cfg.Store.ListActivityPreview(ctx, limit, offset, filter)
	if err != nil {
		http.Error(w, "Failed to load activity.", http.StatusInternalServerError)
		return
	}
	items, err = localizeActivity(items, loc)
	if err != nil {
		http.Error(w, "Failed to render activity timestamps.", http.StatusInternalServerError)
		return
	}

	previewItems := make([]activityPreview, 0, len(items))
	for _, item := range items {
		text, escaped := formatAuditBytes(item.Detail)
		previewItems = append(previewItems, activityPreview{ActivityEvent: item, Preview: text, Escaped: escaped})
	}

	buildURL := func(p int) string {
		q := r.URL.Query()
		q.Set("page", strconv.Itoa(p))
		return "/activity?" + q.Encode()
	}
	buildLiveURL := func(enabled bool) string {
		q := r.URL.Query()
		q.Del("page")
		if enabled {
			q.Set("live", "1")
		} else {
			q.Del("live")
		}
		encoded := q.Encode()
		if encoded == "" {
			return "/activity"
		}
		return "/activity?" + encoded
	}

	prevURL := ""
	if page > 1 {
		prevURL = buildURL(page - 1)
	}
	nextURL := ""
	if page < totalPages {
		nextURL = buildURL(page + 1)
	}
	clearURL := "/activity"
	if live {
		clearURL = "/activity?live=1"
	}

	s.render(w, r, "activity.html", pongo2.Context{
		"items":          previewItems,
		"page":           page,
		"total_pages":    totalPages,
		"total":          total,
		"recent_limit":   registry.RecentActivityLimit,
		"shown":          len(items),
		"prev_url":       prevURL,
		"next_url":       nextURL,
		"live":           live,
		"live_url":       buildLiveURL(true),
		"pause_live_url": buildLiveURL(false),
		"clear_url":      clearURL,
		"filters":        displayFilters,
		"timezone":       timezoneName,
		"section":        "activity",
	})
}

// ---------------------------------------------------------------------------
// Settings & Kill Switch
// ---------------------------------------------------------------------------

func (s *Server) loadSettingsView(ctx context.Context) (map[string]interface{}, error) {
	gatewayEnabled, err := s.cfg.Store.GetRequiredBoolSetting(ctx, "gateway_enabled")
	if err != nil {
		return nil, err
	}
	writesEnabled, err := s.cfg.Store.GetRequiredBoolSetting(ctx, "writes_enabled")
	if err != nil {
		return nil, err
	}
	shellEnabled, err := s.cfg.Store.GetRequiredBoolSetting(ctx, "shell_enabled")
	if err != nil {
		return nil, err
	}
	snapshot, err := s.cfg.Store.OperationalSettings(ctx)
	if err != nil {
		return nil, err
	}
	defaultTimeout, err := parseIntSetting(snapshot.Value("default_timeout", "30"), "default_timeout")
	if err != nil {
		return nil, err
	}
	maxOutput, err := parseIntSetting(snapshot.Value("max_output_bytes", "262144"), "max_output_bytes")
	if err != nil {
		return nil, err
	}
	maxRead := fileLimitView(snapshot.Value("max_file_read_bytes", "1048576"))
	maxWrite := fileLimitView(snapshot.Value("max_write_bytes", "262144"))
	maxDiff := fileLimitView(snapshot.Value("max_diff_bytes", "65536"))
	retention, err := parseIntSetting(snapshot.Value("activity_retention", "5000"), "activity_retention")
	if err != nil {
		return nil, err
	}
	_, adminTimezone, err := storedAdminLocation(snapshot.Value("admin_timezone", defaultAdminTimezone))
	if err != nil {
		return nil, err
	}

	language, err := s.cfg.Store.GetSetting(ctx, "admin_language", "en")
	if err != nil {
		return nil, err
	}
	if !supportedAdminLanguage(language) {
		language = "en"
	}
	return map[string]interface{}{
		"admin_language":      language,
		"settings_revision":   snapshot.Revision,
		"gateway_enabled":     gatewayEnabled,
		"writes_enabled":      writesEnabled,
		"shell_enabled":       shellEnabled,
		"default_timeout":     defaultTimeout,
		"max_output_bytes":    maxOutput,
		"max_file_read_bytes": maxRead,
		"max_write_bytes":     maxWrite,
		"max_diff_bytes":      maxDiff,
		"activity_retention":  retention,
		"admin_timezone":      adminTimezone,
	}, nil
}

func submittedSettingsView(r *http.Request, persisted map[string]interface{}) map[string]interface{} {
	settings := make(map[string]interface{}, len(persisted))
	for key, value := range persisted {
		settings[key] = value
	}
	for _, key := range []string{
		"default_timeout",
		"max_output_bytes",
		"max_file_read_bytes",
		"max_write_bytes",
		"max_diff_bytes",
		"activity_retention",
		"admin_timezone",
	} {
		settings[key] = strings.TrimSpace(r.FormValue(key))
	}
	return settings
}

func (s *Server) settingsConflict(w http.ResponseWriter, r *http.Request) {
	getSession(r).Flash("Settings changed in another request. Review the current settings before retrying.", "warning")
	http.Redirect(w, r, "/settings", http.StatusFound)
}

func (s *Server) renderSettingsValidationError(w http.ResponseWriter, r *http.Request, message string) {
	settings, err := s.loadSettingsView(r.Context())
	if err != nil {
		http.Error(w, "Failed to load settings.", http.StatusInternalServerError)
		return
	}
	expected, valid := postConfigRevision(r, "settings_revision")
	if !valid || settings["settings_revision"] != expected {
		s.settingsConflict(w, r)
		return
	}
	getSession(r).Flash(message, "danger")
	s.renderStatus(w, r, "settings.html", pongo2.Context{
		"settings":                       submittedSettingsView(r, settings),
		"section":                        "settings",
		"effective_command_output_bytes": min(settings["max_output_bytes"].(int), remote.CommandOutputHardLimit),
	}, http.StatusUnprocessableEntity)
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "Invalid form data.", http.StatusBadRequest)
			return
		}
		expected, valid := postConfigRevision(r, "settings_revision")
		if !valid {
			s.settingsConflict(w, r)
			return
		}
		timeout, err := parseBoundedFormInt(r, "default_timeout", 5, 300)
		if err != nil {
			s.renderSettingsValidationError(w, r, err.Error())
			return
		}
		maxOutput, err := parseBoundedFormInt(r, "max_output_bytes", 1024, 10485760)
		if err != nil {
			s.renderSettingsValidationError(w, r, err.Error())
			return
		}
		maxRead, err := parseBoundedFormInt(r, "max_file_read_bytes", 1024, registry.MaxFileByteLimit)
		if err != nil {
			s.renderSettingsValidationError(w, r, err.Error())
			return
		}
		maxWrite, err := parseBoundedFormInt(r, "max_write_bytes", 1024, registry.MaxFileByteLimit)
		if err != nil {
			s.renderSettingsValidationError(w, r, err.Error())
			return
		}
		maxDiff, err := parseBoundedFormInt(r, "max_diff_bytes", 1024, registry.MaxFileByteLimit)
		if err != nil {
			s.renderSettingsValidationError(w, r, err.Error())
			return
		}
		retention, err := parseBoundedFormInt(r, "activity_retention", 100, 50000)
		if err != nil {
			s.renderSettingsValidationError(w, r, err.Error())
			return
		}
		adminTimezone, err := validateAdminTimezone(r.FormValue("admin_timezone"))
		if err != nil {
			s.renderSettingsValidationError(w, r, err.Error())
			return
		}

		s.RecordAudit(r, "update_settings_attempt", "", "", true, "", "Update operational limits and display preferences", true)
		values := map[string]string{
			"default_timeout":     strconv.Itoa(timeout),
			"max_output_bytes":    strconv.Itoa(maxOutput),
			"max_file_read_bytes": strconv.Itoa(maxRead),
			"max_write_bytes":     strconv.Itoa(maxWrite),
			"max_diff_bytes":      strconv.Itoa(maxDiff),
			"activity_retention":  strconv.Itoa(retention),
			"admin_timezone":      adminTimezone,
		}
		activity := s.auditEntry(r, "update_settings", "", "", true, "", "Updated configuration settings")
		err = s.cfg.Store.SetSettingsAudited(ctx, values, expected, activity)
		if registry.ErrorCode(err) == "STALE_SETTING" {
			s.settingsConflict(w, r)
			return
		}
		if s.failStoreMutation(w, r, "update_settings", "", "", err) {
			return
		}
		getSession(r).Flash("Settings saved successfully.", "success")
		http.Redirect(w, r, "/settings", http.StatusFound)
		return
	}

	settings, err := s.loadSettingsView(ctx)
	if err != nil {
		http.Error(w, "Failed to load settings.", http.StatusInternalServerError)
		return
	}
	s.render(w, r, "settings.html", pongo2.Context{
		"settings":                       settings,
		"section":                        "settings",
		"effective_command_output_bytes": min(settings["max_output_bytes"].(int), remote.CommandOutputHardLimit),
	})
}

// Authenticated self-service: never create accounts, bypass reauthentication
// or expose credentials through the template, session or audit.
func (s *Server) handleAdminPassword(w http.ResponseWriter, r *http.Request) {
	sess := getSession(r)
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		s.render(w, r, "admin_password.html", pongo2.Context{"section": "settings", "username": sess.Username})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form data", http.StatusBadRequest)
		return
	}
	renderError := func(message string, status int) {
		s.renderStatus(w, r, "admin_password.html", pongo2.Context{"section": "settings", "username": sess.Username, "error": message}, status)
	}
	if sess.Username == "" {
		http.Error(w, "Authentication required", http.StatusUnauthorized)
		return
	}
	current, next, confirm := r.PostForm.Get("current_password"), r.PostForm.Get("new_password"), r.PostForm.Get("password_confirm")
	if len(current) == 0 || len(current) > 1024 || len(next) < 12 || len(next) > 1024 || next != confirm || next == current {
		renderError("Enter your current password and a different new password of 12–1024 bytes, confirmed exactly.", http.StatusUnprocessableEntity)
		return
	}
	key := "password-change:" + sess.Username
	if s.loginLimiter.IsRateLimited(key) {
		renderError("Too many failed attempts. Try again later.", http.StatusTooManyRequests)
		return
	}
	user, err := s.cfg.Store.GetAdminUser(r.Context(), sess.Username)
	if err != nil || user == nil || !user.Enabled {
		http.Error(w, "Account unavailable", http.StatusServiceUnavailable)
		return
	}
	if !s.beginCredentialWork(w, r) {
		return
	}
	defer s.credentialWorkMu.Unlock()
	if !CheckPasswordHash(user.PasswordHash, current) {
		s.loginLimiter.RecordFailure(key)
		s.RecordAudit(r, "admin_password_change_denied", "", "", false, "AUTH_FAILED", "Current Admin password rejected", false)
		renderError("Current password incorrect.", http.StatusForbidden)
		return
	}
	hash, err := GeneratePasswordHash(next)
	if err != nil {
		http.Error(w, "Could not prepare credentials", http.StatusInternalServerError)
		return
	}
	activity := s.auditEntry(r, "admin_password_change", "", "", true, "", "Admin password changed; previous credential sessions invalidated")
	if err := s.cfg.Store.ChangeAdminPasswordAudited(r.Context(), user.Username, user.PasswordHash, hash, activity); err != nil {
		http.Error(w, "Password change not committed; sign in again and retry", http.StatusConflict)
		return
	}
	s.loginLimiter.ResetFailures(key)
	*sess = SessionData{CSRFToken: GenerateCSRFToken()}
	sess.Flash("Password changed. All previous sessions must sign in again.", "success")
	http.Redirect(w, r, "/login", http.StatusFound)
}

func (s *Server) handleSettingsKillSwitch(w http.ResponseWriter, r *http.Request) {
	s.handleSecuritySwitch(w, r, "gateway_enabled", "kill_switch_toggle", "Gateway enabled for authorized operations.", "Kill switch active: new operational requests blocked; health remains available.")
}

func (s *Server) handleSettingsToggleWrites(w http.ResponseWriter, r *http.Request) {
	s.handleSecuritySwitch(w, r, "writes_enabled", "toggle_writes", "Controlled writes enabled for authorized projects.", "Structured filesystem writes disabled.")
}

func (s *Server) handleSecuritySwitch(w http.ResponseWriter, r *http.Request, key, action, onMessage, offMessage string) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form data", http.StatusBadRequest)
		return
	}
	expected, desired := r.PostForm.Get("expected"), r.PostForm.Get("desired")
	if (expected != "true" && expected != "false") || (desired != "true" && desired != "false") || expected == desired {
		http.Error(w, "Explicit expected and desired switch state required. Refresh Settings.", http.StatusBadRequest)
		return
	}
	activity := s.auditEntry(r, action, "", "", true, "", fmt.Sprintf("%s set to %s", key, desired))
	err := s.cfg.Store.SetSwitchAudited(r.Context(), key, expected == "true", desired == "true", activity)
	if registry.ErrorCode(err) == "STALE_SETTING" {
		getSession(r).Flash("Security state changed in another request. Review the current settings before retrying.", "warning")
		http.Redirect(w, r, "/settings", http.StatusFound)
		return
	}
	if s.failStoreMutation(w, r, action, "", "", err) {
		return
	}
	if desired == "true" {
		getSession(r).Flash(onMessage, "warning")
	} else {
		getSession(r).Flash(offMessage, "info")
	}
	http.Redirect(w, r, "/settings", http.StatusFound)
}

func (s *Server) handleSettingsDisableWrites(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	s.RecordAudit(r, "disable_writes_attempt", "", "", true, "", "writes_enabled -> false", true)
	activity := s.auditEntry(r, "disable_writes", "", "", true, "", "writes_enabled set to false")
	if s.failStoreMutation(w, r, "disable_writes", "", "", s.cfg.Store.SetSettingAudited(r.Context(), "writes_enabled", "false", activity)) {
		return
	}
	getSession(r).Flash("Filesystem writes disabled.", "info")
	http.Redirect(w, r, "/settings", http.StatusFound)
}

func (s *Server) handleSettingsToggleShell(w http.ResponseWriter, r *http.Request) {
	s.handleSecuritySwitch(w, r, "shell_enabled", "toggle_shell", "High-risk trusted Target shell enabled for authorized clients.", "Trusted Target shell disabled.")
}

func (s *Server) handleMaintenance(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	s.renderMaintenance(w, r, core.Response{}, false)
}

func (s *Server) renderMaintenance(w http.ResponseWriter, r *http.Request, doctor core.Response, checkedTargets bool) {
	ctx := r.Context()
	loc, timezoneName, err := loadAdminLocation(ctx, s.cfg.Store)
	if err != nil {
		http.Error(w, "Failed to load display time zone.", http.StatusInternalServerError)
		return
	}
	backupDir := s.cfg.Core.BackupDirectory()
	entries, err := os.ReadDir(backupDir)
	backupError := ""
	if err != nil && !os.IsNotExist(err) {
		backupError = err.Error()
	}

	var backups []map[string]interface{}
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !strings.HasSuffix(entry.Name(), ".db") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			backupError = err.Error()
			continue
		}
		backups = append(backups, map[string]interface{}{
			"name":    entry.Name(),
			"size_kb": info.Size() / 1024,
			"mtime":   info.ModTime().In(loc).Format(time.RFC3339),
		})
	}

	overallStatus := "NOT RUN"
	if doctor.Error != nil {
		overallStatus = "ERROR"
	}
	var checks []core.DoctorCheck
	if result, ok := doctor.Result.(map[string]any); ok {
		if status, ok := result["status"].(string); ok && status != "" {
			overallStatus = status
		}
		if doctorChecks, ok := result["checks"].([]core.DoctorCheck); ok {
			checks = doctorChecks
		}
	}

	info := buildinfo.Current()
	sdkVersion := info.MCPSDKVersion
	if sdkVersion == "" {
		sdkVersion = "unknown"
	}
	compat := map[string]interface{}{
		"gateway_version":         info.GatewayVersion,
		"core_api_version":        info.CoreAPIVersion,
		"bridge_api_version":      info.BridgeAPIVersion,
		"tool_catalog_version":    info.ToolCatalogVersion,
		"registry_schema_version": registry.SchemaVersion,
		"mcp": map[string]interface{}{
			"protocol": info.MCPProtocol,
			"sdk":      "go-sdk",
			"version":  sdkVersion,
		},
	}

	s.render(w, r, "maintenance.html", pongo2.Context{
		"overall_status":  overallStatus,
		"checked_targets": checkedTargets,
		"backup_dir":      backupDir,
		"checks":          checks,
		"compat":          compat,
		"tool_count":      len(core.CatalogTools()),
		"backups":         backups,
		"backup_error":    backupError,
		"timezone":        timezoneName,
		"section":         "maintenance",
	})
}

func (s *Server) handleMaintenanceDoctor(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx, release, ok := s.beginMaintenanceRequest(w, r)
	if !ok {
		return
	}
	defer release()
	scope := r.PostFormValue("scope")
	if scope != "local" && scope != "targets" {
		http.Error(w, "Choose diagnostic scope", http.StatusBadRequest)
		return
	}
	res := s.cfg.Core.GatewayDoctor(ctx, "", core.DoctorOptions{CheckTargets: scope == "targets"})
	// Render this exact run, including warnings and required failures.
	// No redirect that executes a different, local-only Doctor.
	s.renderMaintenance(w, r, res, scope == "targets")
}

func (s *Server) handleMaintenanceBackup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	sess := getSession(r)
	ctx, release, ok := s.beginMaintenanceRequest(w, r)
	if !ok {
		return
	}
	defer release()

	res := s.cfg.Core.GatewayBackup(ctx, "", sess.Username, "")
	if ok, errMsg := coreResponseStatus(res); ok {
		sess.Flash("Verified online Registry backup created successfully.", "success")
	} else {
		sess.Flash(fmt.Sprintf("Backup failed: %s", errMsg), "danger")
	}
	http.Redirect(w, r, "/maintenance", http.StatusFound)
}

// Only small, localized evidence labels enter the session flash. The bounded
// update log text is reserved for the explicit Core result, not a cookie.
func maintenanceSecurityUpdatesEvidenceMessage(language string, result any) string {
	data, ok := result.(map[string]any)
	if !ok {
		return ""
	}
	evidence, ok := data["security_updates_evidence"].(core.SecurityUpdatesEvidence)
	if !ok {
		return ""
	}
	label := func(state string) string {
		switch state {
		case "present":
			return translateAdmin(language, "File present")
		case "absent":
			return translateAdmin(language, "File not found")
		case "non_regular":
			return translateAdmin(language, "Not a regular file")
		case "empty":
			return translateAdmin(language, "Log is blank")
		case "no_recent_entry":
			return translateAdmin(language, "No recent complete log entry")
		case "observed_text":
			return translateAdmin(language, "Log text observed")
		default:
			return translateAdmin(language, "Unknown")
		}
	}
	return fmt.Sprintf(translateAdmin(language, "Update log: %s. Configuration: %s. Effective update policy, automatic reboot, service state and installation were not verified."), label(evidence.LogState), label(evidence.ConfigurationState))
}

func (s *Server) handleMaintenanceRepair(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	sess := getSession(r)
	ctx, release, ok := s.beginMaintenanceRequest(w, r)
	if !ok {
		return
	}
	defer release()

	res := s.cfg.Core.GatewayMaintenance(ctx, "", sess.Username)
	if ok, errMsg := coreResponseStatus(res); ok {
		sess.Flash("Safe gateway maintenance completed successfully.", "success")
	} else if res.Error != nil && res.Error.Code == "ROLLBACK_METADATA_UNAVAILABLE" {
		language := s.displayLanguage(r)
		message := translateAdmin(language, "Pre-install snapshots were retained because rollback metadata could not be verified. Routine backup and audit retention completed; maintenance remains incomplete.")
		if progress, ok := res.Result.(map[string]any); ok {
			if reason, ok := progress["rollback_rotation_reason"].(string); ok && reason != "" {
				message += " " + reason + "."
			}
			if count, ok := progress["pruned_activity_count"].(int64); ok {
				message += " " + fmt.Sprintf(translateAdmin(language, "Pruned %d backed-up audit rows."), count)
			}
		}
		sess.Flash(message, "danger")
	} else {
		if progress, ok := res.Result.(map[string]any); ok {
			if count, ok := progress["pruned_activity_count"].(int64); ok {
				errMsg = fmt.Sprintf("%s; %d audit rows pruned in committed batches (maintenance incomplete)", errMsg, count)
			}
		}
		sess.Flash(fmt.Sprintf("Maintenance action failed: %s", errMsg), "danger")
	}
	if message := maintenanceSecurityUpdatesEvidenceMessage(s.displayLanguage(r), res.Result); message != "" {
		sess.Flash(message, "warning")
	}
	http.Redirect(w, r, "/maintenance", http.StatusFound)
}

// ---------------------------------------------------------------------------
// System Info
// ---------------------------------------------------------------------------

func (s *Server) handleSystem(w http.ResponseWriter, r *http.Request) {
	hostname, _ := os.Hostname()

	model := "Linux Device"
	if data, err := os.ReadFile("/proc/device-tree/model"); err == nil {
		model = strings.Trim(string(data), "\x00\r\n ")
	}

	kernel := "unknown"
	var uname syscall.Utsname
	if err := syscall.Uname(&uname); err == nil {
		var b strings.Builder
		for _, c := range uname.Release {
			if c == 0 {
				break
			}
			b.WriteByte(byte(c))
		}
		kernel = b.String()
	}

	dbPath := s.cfg.Store.Path()
	var dbSizeKB int64
	if fi, err := os.Stat(dbPath); err == nil {
		dbSizeKB = fi.Size() / 1024
	}

	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	bootstrapState := "Bootstrap state unavailable"
	if enabled, err := s.cfg.Store.HasEnabledAdmin(ctx); err == nil {
		if enabled {
			if _, err := os.Lstat(s.cfg.BootstrapTokenFile); err == nil {
				bootstrapState = "Admin configured; bootstrap token cleanup pending. Review locally. The token cannot configure an enabled Admin."
			} else if os.IsNotExist(err) {
				bootstrapState = "Admin configured; bootstrap token absent"
			} else {
				bootstrapState = "Admin configured; bootstrap token cleanup unverified"
			}
		} else {
			bootstrapState = "No enabled Admin configured"
		}
	}
	observation, observeErr := s.cfg.Core.ApplianceSnapshot(ctx)
	s.render(w, r, "system.html", pongo2.Context{
		"gateway_version": s.cfg.Version,
		"backend_type":    fmt.Sprintf("sqlite (schema v%d)", registry.SchemaVersion),
		"db_path":         dbPath,
		"db_size_kb":      dbSizeKB,
		"go_ver":          runtime.Version(),
		"hostname":        hostname,
		"model":           model,
		"arch":            runtime.GOARCH,
		"kernel":          kernel,

		"section":                  "system",
		"observation":              observation,
		"observation_failed":       observeErr != nil,
		"admin_bind":               net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port)),
		"admin_hosts":              strings.Join(s.cfg.AllowedHosts, ", "),
		"admin_tls":                tlsPublicMetadata(s.cfg.TLSConfig),
		"bootstrap_state":          bootstrapState,
		"session_minutes":          int(SessionTimeout.Minutes()),
		"connection_prerequisites": connectionPrerequisites(ctx, s.cfg.ConfigDir),
	})
}
