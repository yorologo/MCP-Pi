package registry

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

func ValidateStableID(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 128 {
		return "", fmt.Errorf("stable identifier must be between 1 and 128 characters")
	}
	if value[0] == '.' || value[0] == '-' {
		return "", fmt.Errorf("stable identifier cannot start with %q", value[0])
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' {
			continue
		}
		return "", fmt.Errorf("stable identifier contains unsupported character %q", c)
	}
	return value, nil
}

type AdminUser struct {
	Username     string
	PasswordHash string
	Enabled      bool
	CreatedAt    string
	LastLogin    *string
}

func addTargetExec(ctx context.Context, exec sqlExecer, target Target) error {
	if err := ValidateADBTarget(target); err != nil {
		return err
	}
	id, err := ValidateStableID(target.ID)
	if err != nil {
		return fmt.Errorf("invalid target id: %w", err)
	}
	policy := strings.ToLower(strings.TrimSpace(target.PrivilegePolicy))
	if policy == "" {
		policy = "never"
	}
	_, err = exec.ExecContext(ctx, `
INSERT INTO targets (id, display_name, platform, host, port, user, ssh_alias, privilege_user, privilege_policy, enabled, adb_serial, adb_enabled)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`,
		id,
		nonEmpty(target.DisplayName, id),
		nonEmpty(target.Platform, "linux"),
		target.Host,
		target.Port,
		target.User,
		target.SSHAlias,
		target.PrivilegeUser,
		policy,
		boolInt(target.Enabled), target.ADBSerial, boolInt(target.ADBEnabled),
	)
	if err != nil {
		return fmt.Errorf("add target: %w", err)
	}
	return nil
}

func (s *Store) AddTarget(ctx context.Context, target Target) error {
	return addTargetExec(ctx, s.db, target)
}

func updateTargetExec(ctx context.Context, exec sqlExecer, target Target) error {
	if err := ValidateADBTarget(target); err != nil {
		return err
	}
	id := strings.TrimSpace(target.ID)
	if id == "" {
		return fmt.Errorf("target id cannot be empty")
	}
	policy := strings.ToLower(strings.TrimSpace(target.PrivilegePolicy))
	if policy == "" {
		policy = "never"
	}
	var oldPlatform, oldSerial string
	var oldADBEnabled sqliteCanonicalFlag
	if err := exec.QueryRowContext(ctx, "SELECT platform,adb_serial,adb_enabled FROM targets WHERE id=?", id).Scan(&oldPlatform, &oldSerial, &oldADBEnabled); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return &LookupError{Code: "UNKNOWN_TARGET", Message: fmt.Sprintf("target '%s' not found", id)}
		}
		return err
	}
	if oldSerial != target.ADBSerial || bool(oldADBEnabled) != target.ADBEnabled || ((oldPlatform == AndroidADBPlatform || target.Platform == AndroidADBPlatform || oldSerial != "") && oldPlatform != target.Platform) {
		return &LookupError{Code: "TARGET_IDENTITY_CHANGE", Message: "ADB transport and serial are immutable; create a separate Target"}
	}
	host := target.Host
	if target.Platform != AndroidADBPlatform {
		host = nonEmpty(host, "127.0.0.1")
	}
	res, err := exec.ExecContext(ctx, `
UPDATE targets
SET display_name = ?, platform = ?, host = ?, port = ?, user = ?, ssh_alias = ?, privilege_user = ?, privilege_policy = ?, enabled = ?
WHERE id = ? AND platform=? AND adb_serial=? AND adb_enabled=?
`,
		nonEmpty(target.DisplayName, id),
		nonEmpty(target.Platform, "linux"),
		host,
		target.Port,
		target.User,
		target.SSHAlias,
		target.PrivilegeUser,
		policy,
		boolInt(target.Enabled),
		id, oldPlatform, oldSerial, boolInt(bool(oldADBEnabled)),
	)
	if err != nil {
		return fmt.Errorf("update target: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("inspect target update: %w", err)
	}
	if n == 0 {
		return &LookupError{Code: "UNKNOWN_TARGET", Message: fmt.Sprintf("target '%s' not found", id)}
	}
	return nil
}

func (s *Store) UpdateTarget(ctx context.Context, target Target) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := updateTargetExec(ctx, tx, target); err != nil {
			return err
		}
		if err := clearPrivilegeApprovalsScopedExec(ctx, tx, strings.TrimSpace(target.ID), "", ""); err != nil {
			return err
		}
		return nil
	})
}

func (s *Store) DeleteTarget(ctx context.Context, id string) error {
	id = strings.TrimSpace(id)
	return s.withTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "DELETE FROM targets WHERE id = ?", id)
		if err != nil {
			return fmt.Errorf("delete target: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("inspect target delete: %w", err)
		}
		if n == 0 {
			return &LookupError{Code: "UNKNOWN_TARGET", Message: fmt.Sprintf("target '%s' not found", id)}
		}
		if err := clearPrivilegeApprovalsScopedExec(ctx, tx, id, "", ""); err != nil {
			return err
		}
		return nil
	})
}

func addProjectExec(ctx context.Context, exec sqlExecer, project Project) error {
	id, err := ValidateStableID(project.ID)
	if err != nil {
		return fmt.Errorf("invalid project id: %w", err)
	}
	targetID, err := ValidateStableID(project.TargetID)
	if err != nil {
		return fmt.Errorf("invalid target id: %w", err)
	}
	var platform string
	if err := exec.QueryRowContext(ctx, "SELECT platform FROM targets WHERE id=?", targetID).Scan(&platform); err != nil {
		return fmt.Errorf("resolve project Target: %w", err)
	}
	if platform == AndroidADBPlatform {
		return &LookupError{Code: "TRANSPORT_UNSUPPORTED", Message: "Android diagnostic Targets do not support SSH Projects"}
	}
	_, err = exec.ExecContext(ctx, `
INSERT INTO projects (id, target_id, display_name, root, read_enabled, write_enabled, enabled)
VALUES (?, ?, ?, ?, ?, ?, ?)
`,
		id,
		targetID,
		nonEmpty(project.DisplayName, id),
		project.Root,
		boolInt(project.Read),
		boolInt(project.Write),
		boolInt(project.Enabled),
	)
	if err != nil {
		return fmt.Errorf("add project: %w", err)
	}
	return nil
}

func (s *Store) AddProject(ctx context.Context, project Project) error {
	return addProjectExec(ctx, s.db, project)
}

func updateProjectExec(ctx context.Context, exec sqlExecer, project Project) error {
	id := strings.TrimSpace(project.ID)
	targetID := strings.TrimSpace(project.TargetID)
	if id == "" || targetID == "" {
		return fmt.Errorf("project id and target id cannot be empty")
	}
	res, err := exec.ExecContext(ctx, `
UPDATE projects
SET display_name = ?, root = ?, read_enabled = ?, write_enabled = ?, enabled = ?
WHERE id = ? AND target_id = ?
`,
		nonEmpty(project.DisplayName, id),
		project.Root,
		boolInt(project.Read),
		boolInt(project.Write),
		boolInt(project.Enabled),
		id,
		targetID,
	)
	if err != nil {
		return fmt.Errorf("update project: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("inspect project update: %w", err)
	}
	if n == 0 {
		return &LookupError{Code: "UNKNOWN_PROJECT", Message: fmt.Sprintf("project '%s' not found in target '%s'", id, targetID)}
	}
	return nil
}

func (s *Store) UpdateProject(ctx context.Context, project Project) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := updateProjectExec(ctx, tx, project); err != nil {
			return err
		}
		if err := clearPrivilegeApprovalsScopedExec(ctx, tx, strings.TrimSpace(project.TargetID), "", strings.TrimSpace(project.ID)); err != nil {
			return err
		}
		return nil
	})
}

func (s *Store) DeleteProject(ctx context.Context, targetID, projectID string) error {
	targetID = strings.TrimSpace(targetID)
	projectID = strings.TrimSpace(projectID)
	return s.withTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "DELETE FROM projects WHERE target_id = ? AND id = ?", targetID, projectID)
		if err != nil {
			return fmt.Errorf("delete project: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("inspect project delete: %w", err)
		}
		if n == 0 {
			return &LookupError{Code: "UNKNOWN_PROJECT", Message: fmt.Sprintf("project '%s' not found in target '%s'", projectID, targetID)}
		}
		if err := clearPrivilegeApprovalsScopedExec(ctx, tx, targetID, "", projectID); err != nil {
			return err
		}
		return nil
	})
}

func normalizeTaskDefinition(targetID, projectID, taskName string, task Task) (string, string, string, Task, string, error) {
	normalizedTarget, err := ValidateStableID(targetID)
	if err != nil {
		return "", "", "", Task{}, "", fmt.Errorf("invalid target id: %w", err)
	}
	normalizedProject, err := ValidateStableID(projectID)
	if err != nil {
		return "", "", "", Task{}, "", fmt.Errorf("invalid project id: %w", err)
	}
	normalizedName, err := ValidateStableID(taskName)
	if err != nil {
		return "", "", "", Task{}, "", fmt.Errorf("invalid task name: %w", err)
	}
	if task.Timeout == 0 {
		task.Timeout = 30
	}
	if err := task.ValidateDefinition(); err != nil {
		return "", "", "", Task{}, "", err
	}
	rawArgv, err := json.Marshal(task.Argv)
	if err != nil {
		return "", "", "", Task{}, "", fmt.Errorf("encode task argv: %w", err)
	}
	return normalizedTarget, normalizedProject, normalizedName, task, string(rawArgv), nil
}

func addTaskExec(ctx context.Context, exec sqlExecer, targetID, projectID, taskName string, task Task) error {
	targetID, projectID, taskName, task, rawArgv, err := normalizeTaskDefinition(targetID, projectID, taskName, task)
	if err != nil {
		return err
	}
	_, err = exec.ExecContext(ctx, `
INSERT INTO project_tasks(target_id, project_id, task_name, argv_json, timeout, enabled)
VALUES (?, ?, ?, ?, ?, ?)
`, targetID, projectID, taskName, rawArgv, task.Timeout, boolInt(task.Enabled))
	if err != nil {
		return fmt.Errorf("add task: %w", err)
	}
	return nil
}

func (s *Store) AddTask(ctx context.Context, targetID, projectID, taskName string, task Task) error {
	return addTaskExec(ctx, s.db, targetID, projectID, taskName, task)
}

func updateTaskExec(ctx context.Context, exec sqlExecer, targetID, projectID, taskName string, task Task) error {
	targetID, projectID, taskName, task, rawArgv, err := normalizeTaskDefinition(targetID, projectID, taskName, task)
	if err != nil {
		return err
	}
	res, err := exec.ExecContext(ctx, `
UPDATE project_tasks
SET argv_json = ?, timeout = ?, enabled = ?
WHERE target_id = ? AND project_id = ? AND task_name = ?
`, rawArgv, task.Timeout, boolInt(task.Enabled), targetID, projectID, taskName)
	if err != nil {
		return fmt.Errorf("update task: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("inspect task update: %w", err)
	}
	if n == 0 {
		return &LookupError{Code: "UNKNOWN_TASK", Message: fmt.Sprintf("task '%s' not found in project '%s/%s'", taskName, targetID, projectID)}
	}
	return nil
}

func (s *Store) UpdateTask(ctx context.Context, targetID, projectID, taskName string, task Task) error {
	return updateTaskExec(ctx, s.db, targetID, projectID, taskName, task)
}

func deleteTaskExec(ctx context.Context, exec sqlExecer, targetID, projectID, taskName string) error {
	targetID, err := ValidateStableID(targetID)
	if err != nil {
		return fmt.Errorf("invalid target id: %w", err)
	}
	projectID, err = ValidateStableID(projectID)
	if err != nil {
		return fmt.Errorf("invalid project id: %w", err)
	}
	taskName, err = ValidateStableID(taskName)
	if err != nil {
		return fmt.Errorf("invalid task name: %w", err)
	}
	res, err := exec.ExecContext(ctx,
		"DELETE FROM project_tasks WHERE target_id = ? AND project_id = ? AND task_name = ?",
		targetID, projectID, taskName,
	)
	if err != nil {
		return fmt.Errorf("delete task: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("inspect task delete: %w", err)
	}
	if n == 0 {
		return &LookupError{Code: "UNKNOWN_TASK", Message: fmt.Sprintf("task '%s' not found in project '%s/%s'", taskName, targetID, projectID)}
	}
	return nil
}

func (s *Store) DeleteTask(ctx context.Context, targetID, projectID, taskName string) error {
	return deleteTaskExec(ctx, s.db, targetID, projectID, taskName)
}

func addClientExec(ctx context.Context, exec sqlExecer, client Client) error {
	id, err := ValidateStableID(client.ID)
	if err != nil {
		return fmt.Errorf("invalid client id: %w", err)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	_, err = exec.ExecContext(ctx, `
INSERT INTO ai_clients (id, display_name, provider, protocol, enabled, notes, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
`,
		id,
		nonEmpty(client.DisplayName, id),
		client.Provider,
		client.Protocol,
		boolInt(client.Enabled),
		client.Notes,
		now,
		now,
	)
	if err != nil {
		return fmt.Errorf("add client: %w", err)
	}
	return nil
}

func (s *Store) AddClient(ctx context.Context, client Client) error {
	return addClientExec(ctx, s.db, client)
}

func updateClientExec(ctx context.Context, exec sqlExecer, client Client) error {
	id := strings.TrimSpace(client.ID)
	if id == "" {
		return fmt.Errorf("client id cannot be empty")
	}
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := exec.ExecContext(ctx, `
UPDATE ai_clients
SET display_name = ?, provider = ?, protocol = ?, enabled = ?, notes = ?, updated_at = ?
WHERE id = ?
`,
		nonEmpty(client.DisplayName, id),
		client.Provider,
		client.Protocol,
		boolInt(client.Enabled),
		client.Notes,
		now,
		id,
	)
	if err != nil {
		return fmt.Errorf("update client: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("inspect client update: %w", err)
	}
	if n == 0 {
		return &LookupError{Code: "UNKNOWN_CLIENT", Message: fmt.Sprintf("client '%s' not found", id)}
	}
	return nil
}

func (s *Store) UpdateClient(ctx context.Context, client Client) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := updateClientExec(ctx, tx, client); err != nil {
			return err
		}
		if !client.Enabled {
			if err := clearPrivilegeApprovalsScopedExec(ctx, tx, "", strings.TrimSpace(client.ID), ""); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) DeleteClient(ctx context.Context, id string) error {
	id = strings.TrimSpace(id)
	return s.withTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "DELETE FROM ai_clients WHERE id = ?", id)
		if err != nil {
			return fmt.Errorf("delete client: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("inspect client delete: %w", err)
		}
		if n == 0 {
			return &LookupError{Code: "UNKNOWN_CLIENT", Message: fmt.Sprintf("client '%s' not found", id)}
		}
		if err := clearPrivilegeApprovalsScopedExec(ctx, tx, "", id, ""); err != nil {
			return err
		}
		return nil
	})
}

func nonEmpty(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return strings.TrimSpace(value)
}

func getGrantRow(row *sql.Row) (Grant, error) {
	g, err := scanGrant(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Grant{}, &LookupError{Code: "UNKNOWN_GRANT", Message: "grant not found"}
	}
	if err != nil {
		return Grant{}, err
	}
	if g.TargetID == "" {
		g.TargetID = "*"
	}
	if g.ProjectID == "" {
		g.ProjectID = "*"
	}
	return g, nil
}

func (s *Store) GetGrant(ctx context.Context, grantID int64) (Grant, error) {
	g, err := getGrantRow(s.db.QueryRowContext(ctx, `
SELECT id, client_id, target_id, project_id, capability, enabled, created_at
FROM grants
WHERE id = ?
`, grantID))
	if err != nil {
		if ErrorCode(err) == "UNKNOWN_GRANT" {
			return Grant{}, &LookupError{Code: "UNKNOWN_GRANT", Message: fmt.Sprintf("grant %d not found", grantID)}
		}
		return Grant{}, err
	}
	return g, nil
}

func (s *Store) GetGrantForClient(ctx context.Context, clientID string, grantID int64) (Grant, error) {
	clientID = strings.TrimSpace(clientID)
	g, err := getGrantRow(s.db.QueryRowContext(ctx, `
SELECT id, client_id, target_id, project_id, capability, enabled, created_at
FROM grants
WHERE id = ? AND client_id = ?
`, grantID, clientID))
	if err != nil {
		if ErrorCode(err) == "UNKNOWN_GRANT" {
			return Grant{}, &LookupError{Code: "UNKNOWN_GRANT", Message: fmt.Sprintf("grant %d not found for client '%s'", grantID, clientID)}
		}
		return Grant{}, err
	}
	return g, nil
}

func normalizeGrantCapability(raw string) (string, error) {
	capability := strings.TrimSpace(raw)
	if capability == "" {
		return "", fmt.Errorf("grant capability cannot be empty")
	}
	if strings.Contains(capability, ",") {
		return "", fmt.Errorf("grant capability bundles are not supported; use one capability per grant")
	}
	return capability, nil
}

func addGrantExec(ctx context.Context, exec sqlExecer, grant Grant) (int64, error) {
	clientID := strings.TrimSpace(grant.ClientID)
	if clientID == "" {
		return 0, fmt.Errorf("client id cannot be empty")
	}
	capability, err := normalizeGrantCapability(grant.Capability)
	if err != nil {
		return 0, err
	}

	if err := validateADBGrant(ctx, exec, grant, capability); err != nil {
		return 0, err
	}
	var targetVal any
	if grant.TargetID != "" && grant.TargetID != "*" {
		targetVal = grant.TargetID
	}
	var projectVal any
	if grant.ProjectID != "" && grant.ProjectID != "*" {
		projectVal = grant.ProjectID
	}

	now := time.Now().UTC().Format(time.RFC3339)
	res, err := exec.ExecContext(ctx, `
INSERT INTO grants (client_id, target_id, project_id, capability, enabled, created_at)
VALUES (?, ?, ?, ?, ?, ?)
`, clientID, targetVal, projectVal, capability, boolInt(grant.Enabled), now)
	if err != nil {
		return 0, fmt.Errorf("add grant: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("read grant id: %w", err)
	}
	return id, nil
}

func (s *Store) AddGrant(ctx context.Context, grant Grant) (int64, error) {
	return addGrantExec(ctx, s.db, grant)
}

func updateGrantExec(ctx context.Context, exec sqlExecer, clientID string, grant Grant) error {
	capability, err := normalizeGrantCapability(grant.Capability)
	if err != nil {
		return err
	}
	if err := validateADBGrant(ctx, exec, grant, capability); err != nil {
		return err
	}
	var targetVal any
	if grant.TargetID != "" && grant.TargetID != "*" {
		targetVal = grant.TargetID
	}
	var projectVal any
	if grant.ProjectID != "" && grant.ProjectID != "*" {
		projectVal = grant.ProjectID
	}

	query := `
UPDATE grants
SET target_id = ?, project_id = ?, capability = ?, enabled = ?
WHERE id = ?`
	args := []any{targetVal, projectVal, capability, boolInt(grant.Enabled), grant.ID}
	if strings.TrimSpace(clientID) != "" {
		query += " AND client_id = ?"
		args = append(args, strings.TrimSpace(clientID))
	}
	res, err := exec.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("update grant: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("inspect grant update: %w", err)
	}
	if n == 0 {
		if strings.TrimSpace(clientID) != "" {
			return &LookupError{Code: "UNKNOWN_GRANT", Message: fmt.Sprintf("grant %d not found for client '%s'", grant.ID, clientID)}
		}
		return &LookupError{Code: "UNKNOWN_GRANT", Message: fmt.Sprintf("grant %d not found", grant.ID)}
	}
	return nil
}

func (s *Store) UpdateGrant(ctx context.Context, grant Grant) error {
	return updateGrantExec(ctx, s.db, "", grant)
}

func (s *Store) UpdateGrantForClient(ctx context.Context, clientID string, grant Grant) error {
	return updateGrantExec(ctx, s.db, clientID, grant)
}

func deleteGrantExec(ctx context.Context, exec sqlExecer, clientID string, grantID int64) error {
	query := "DELETE FROM grants WHERE id = ?"
	args := []any{grantID}
	if strings.TrimSpace(clientID) != "" {
		query += " AND client_id = ?"
		args = append(args, strings.TrimSpace(clientID))
	}
	res, err := exec.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("delete grant: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("inspect grant delete: %w", err)
	}
	if n == 0 {
		if strings.TrimSpace(clientID) != "" {
			return &LookupError{Code: "UNKNOWN_GRANT", Message: fmt.Sprintf("grant %d not found for client '%s'", grantID, clientID)}
		}
		return &LookupError{Code: "UNKNOWN_GRANT", Message: fmt.Sprintf("grant %d not found", grantID)}
	}
	return nil
}

func (s *Store) DeleteGrant(ctx context.Context, grantID int64) error {
	return deleteGrantExec(ctx, s.db, "", grantID)
}

func (s *Store) DeleteGrantForClient(ctx context.Context, clientID string, grantID int64) error {
	return deleteGrantExec(ctx, s.db, clientID, grantID)
}

func (s *Store) GetAdminUser(ctx context.Context, username string) (*AdminUser, error) {
	row := s.db.QueryRowContext(ctx, `
SELECT username, password_hash, enabled, created_at, last_login
FROM admin_users
WHERE username = ?
`, username)
	var u AdminUser
	var enabled sqliteIntegerFlag
	var lastLogin sql.NullString
	if err := row.Scan(&u.Username, &u.PasswordHash, &enabled, &u.CreatedAt, &lastLogin); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("get admin user: %w", err)
	}
	u.Enabled = enabled == 1
	if lastLogin.Valid {
		u.LastLogin = &lastLogin.String
	}
	return &u, nil
}

func (s *Store) SetAdminPassword(ctx context.Context, username, passwordHash string) error {
	username = strings.TrimSpace(username)
	if username == "" {
		return fmt.Errorf("username cannot be empty")
	}
	now := time.Now().UTC().Format(time.RFC3339)
	_, err := s.db.ExecContext(ctx, `
INSERT INTO admin_users (username, password_hash, enabled, created_at)
VALUES (?, ?, 1, ?)
ON CONFLICT(username) DO UPDATE SET password_hash = excluded.password_hash, enabled = 1
`, username, passwordHash, now)
	if err != nil {
		return fmt.Errorf("set admin password: %w", err)
	}
	return nil
}

// ErrBootstrapComplete is returned when an enabled Admin already exists.
var ErrBootstrapComplete = errors.New("initial Admin already configured")

// BootstrapAdminAudited consumes the no-enabled-Admin condition atomically
// with account creation and audit. A stale Web request cannot replace a
// concurrently configured account. Local CLI recovery retains its own path.
func (s *Store) BootstrapAdminAudited(ctx context.Context, passwordHash string, activity Activity) error {
	if passwordHash == "" {
		return errors.New("empty bootstrap password hash")
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		enabled, err := adminEnrollmentState(ctx, tx)
		if err != nil {
			return err
		}
		if enabled {
			return ErrBootstrapComplete
		}
		res, err := tx.ExecContext(ctx, `
INSERT INTO admin_users(username,password_hash,enabled,created_at)
SELECT 'admin',?,1,?
WHERE NOT EXISTS(SELECT 1 FROM admin_users WHERE enabled=1)
ON CONFLICT(username) DO UPDATE SET password_hash=excluded.password_hash,enabled=1
`, passwordHash, time.Now().UTC().Format(time.RFC3339))
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrBootstrapComplete
		}
		return recordActivityExec(ctx, tx, activity)
	})
}

// ChangeAdminPasswordAudited uses compare-and-swap so concurrent recovery
// or a disabled account cannot be overwritten by a stale browser request.
func (s *Store) ChangeAdminPasswordAudited(ctx context.Context, username, oldHash, newHash string, activity Activity) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "UPDATE admin_users SET password_hash=? WHERE username=? AND enabled=1 AND password_hash=?", newHash, username, oldHash)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return fmt.Errorf("Admin credentials changed; sign in again")
		}
		return recordActivityExec(ctx, tx, activity)
	})
}

func (s *Store) UpdateAdminLogin(ctx context.Context, username string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	_, err := s.db.ExecContext(ctx, "UPDATE admin_users SET last_login = ? WHERE username = ?", now, username)
	return err
}

// HasEnabledAdmin checks bootstrap state without reading password hashes.
func (s *Store) HasEnabledAdmin(ctx context.Context) (bool, error) {
	return adminEnrollmentState(ctx, s.db)
}

func (s *Store) ListAdminUsers(ctx context.Context) ([]AdminUser, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT username, password_hash, enabled, created_at, last_login FROM admin_users ORDER BY username")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []AdminUser
	for rows.Next() {
		var u AdminUser
		var enabled sqliteIntegerFlag
		var lastLogin sql.NullString
		if err := rows.Scan(&u.Username, &u.PasswordHash, &enabled, &u.CreatedAt, &lastLogin); err != nil {
			return nil, err
		}
		u.Enabled = enabled == 1
		if lastLogin.Valid {
			u.LastLogin = &lastLogin.String
		}
		users = append(users, u)
	}
	return users, rows.Err()
}

func (s *Store) GetActivityCount(ctx context.Context) (int, error) {
	var count int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM activity").Scan(&count); err != nil {
		return 0, fmt.Errorf("get activity count: %w", err)
	}
	return count, nil
}

// ActivityHighWatermark bounds retention to rows present before a verified backup.
func (s *Store) ActivityHighWatermark(ctx context.Context) (int64, error) {
	var id int64
	err := s.db.QueryRowContext(ctx, "SELECT COALESCE(MAX(id),0) FROM activity").Scan(&id)
	return id, err
}

const activityPruneBatchSize = 1000

// PruneBackedUpActivity removes only backed-up rows, in separately audited
// transactions. A non-nil error may accompany committed progress; it never
// means the earlier successful batches were rolled back.
func (s *Store) PruneBackedUpActivity(ctx context.Context, cutoff int64, actor, backupHash string, verifyBackup func(context.Context) error) (int64, error) {
	return s.PruneBackedUpActivityChecked(ctx, cutoff, actor, backupHash, verifyBackup, nil)
}

// beforeBatch may read the live Registry: run it outside the transaction
// because the Store owns a single SQLite connection. Receipt checks remain
// inside the transaction and do not access that connection.
func (s *Store) PruneBackedUpActivityChecked(ctx context.Context, cutoff int64, actor, backupHash string, verifyBackup, beforeBatch func(context.Context) error) (int64, error) {
	if _, err := hex.DecodeString(backupHash); cutoff < 0 || len(backupHash) != 64 || err != nil || verifyBackup == nil {
		return 0, fmt.Errorf("invalid backup evidence")
	}
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		if beforeBatch != nil {
			if err := beforeBatch(ctx); err != nil {
				return total, err
			}
		}
		count, err := s.pruneActivityBatch(ctx, cutoff, actor, backupHash, verifyBackup)
		if err != nil {
			return total, err
		}
		total += count
		if count < activityPruneBatchSize {
			return total, nil
		}
	}
}

func (s *Store) pruneActivityBatch(ctx context.Context, cutoff int64, actor, backupHash string, verifyBackup func(context.Context) error) (int64, error) {
	var count int64
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		if err := verifyBackup(ctx); err != nil {
			return err
		}
		var raw string
		if err := tx.QueryRowContext(ctx, "SELECT value FROM settings WHERE key='activity_retention'").Scan(&raw); err != nil {
			return err
		}
		keep, err := strconv.Atoi(raw)
		if err != nil || keep < 100 || keep > 50000 {
			return fmt.Errorf("invalid activity retention")
		}
		// Resolve the retention boundary before deleting. Both statements run
		// inside the same reserved write transaction; the direct rowid range
		// avoids SQLite materializing a deletion set from a self-subquery.
		var boundary int64
		err = tx.QueryRowContext(ctx, "SELECT id FROM activity ORDER BY id DESC LIMIT 1 OFFSET ?", keep-1).Scan(&boundary)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		// Resolve the last row of at most one batch without requiring SQLite's
		// optional DELETE LIMIT extension. Sparse IDs retain count semantics.
		upper := cutoff
		var last int64
		err = tx.QueryRowContext(ctx, "SELECT id FROM activity WHERE id <= ? AND id < ? ORDER BY id LIMIT 1 OFFSET ?", cutoff, boundary, activityPruneBatchSize-1).Scan(&last)
		if err == nil {
			upper = last
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		result, err := tx.ExecContext(ctx, "DELETE FROM activity WHERE id <= ? AND id < ?", upper, boundary)
		if err != nil {
			return err
		}
		count, err = result.RowsAffected()
		if err != nil || count == 0 {
			return err
		}
		detail, err := json.Marshal(map[string]any{"deleted": count, "retention": keep, "backup_sha256": backupHash, "cutoff": cutoff})
		if err != nil {
			return err
		}
		if err := recordActivityExec(ctx, tx, Activity{Actor: actor, Action: "ACTIVITY_PRUNE", Success: true, Detail: string(detail)}); err != nil {
			return err
		}
		return verifyBackup(ctx)
	})
	if err != nil {
		return 0, err
	}
	return count, nil
}

type ActivityEvent struct {
	ID               int64  `json:"id"`
	Timestamp        string `json:"timestamp"`
	Actor            string `json:"actor"`
	Action           string `json:"action"`
	TargetID         string `json:"target_id"`
	ProjectID        string `json:"project_id"`
	DurationMS       int64  `json:"duration_ms"`
	Success          bool   `json:"success"`
	Result           string `json:"result"`
	ErrorCode        string `json:"error_code"`
	BytesTransferred int64  `json:"bytes_transferred"`
	Detail           string `json:"detail"`
	DetailBytes      int64  `json:"detail_bytes,omitempty"`
}

// Shared SQL predicates keep result labels and filters consistent without
// evaluating every result class for each row of a full-history count.
// Action tokens are ASCII; normalize legacy whitespace/case only for
// classification. Only integer 0/1 are valid recorded outcome flags.
const activityWhitespace = "char(9,10,11,12,13,32)"
const activityAction = "lower(trim(action, " + activityWhitespace + "))"
const activityAttempt = `rtrim(action, ` + activityWhitespace + `) LIKE '%\_attempt' ESCAPE '\'`
const activityDeny = `(trim(action, ` + activityWhitespace + `) COLLATE NOCASE = 'deny' OR rtrim(action, ` + activityWhitespace + `) LIKE '%\_denied' ESCAPE '\')`
const activityValid = "(typeof(success) = 'integer' AND success IN (0,1))"
const activitySuccess = "(success = 1 AND typeof(success) = 'integer')"
const activityUnknown = "NOT " + activityValid
const activityAttemptResult = activityValid + " AND " + activityAttempt
const activityPassResult = activitySuccess + " AND NOT (" + activityAttempt + ")"
const activityDenyResult = "success = 0 AND " + activityValid + " AND " + activityDeny
const activityFailedResult = "success = 0 AND " + activityValid + " AND NOT (" + activityAttempt + ") AND NOT " + activityDeny
const activityResult = `CASE
 WHEN ` + activityUnknown + ` THEN 'UNKNOWN'
 WHEN ` + activityAttemptResult + ` THEN 'ATTEMPT'
 WHEN ` + activityPassResult + ` THEN 'PASS'
 WHEN ` + activityDenyResult + ` THEN 'DENY'
 ELSE 'FAILED' END`

type ActivityFilter struct {
	// RecentOnly confines matching to the same bounded row window as the recent summary.
	RecentOnly bool
	Actor      string
	Action     string
	TargetID   string
	ProjectID  string
	Result     string
	From       string
	To         string
}

func buildActivityWhere(filter ActivityFilter) (string, []interface{}) {
	var conds []string
	var args []interface{}
	if filter.RecentOnly {
		conds = append(conds, "id >= COALESCE((SELECT id FROM activity ORDER BY id DESC LIMIT 1 OFFSET ?), 0)")
		args = append(args, RecentActivityLimit-1)
	}
	if filter.Actor != "" {
		conds = append(conds, "actor LIKE ?")
		args = append(args, "%"+filter.Actor+"%")
	}
	if filter.Action != "" {
		conds = append(conds, "action LIKE ?")
		args = append(args, "%"+filter.Action+"%")
	}
	if filter.TargetID != "" {
		conds = append(conds, "target_id = ?")
		args = append(args, filter.TargetID)
	}
	if filter.ProjectID != "" {
		conds = append(conds, "project_id = ?")
		args = append(args, filter.ProjectID)
	}
	switch filter.Result {
	case "PASS":
		conds = append(conds, activityPassResult)
	case "DENY":
		conds = append(conds, activityDenyResult)
	case "FAILED":
		conds = append(conds, activityFailedResult)
	case "ATTEMPT":
		conds = append(conds, activityAttemptResult)
	case "UNKNOWN":
		conds = append(conds, activityUnknown)
	case "":
	default:
		// Unknown filter values must not broaden a query to all history.
		conds = append(conds, "0")
	}
	if filter.From != "" {
		conds = append(conds, "timestamp >= ?")
		args = append(args, filter.From)
	}
	if filter.To != "" {
		conds = append(conds, "timestamp <= ?")
		args = append(args, filter.To)
	}
	if len(conds) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

func (s *Store) ListActivity(ctx context.Context, limit, offset int, filter ActivityFilter) ([]ActivityEvent, error) {
	return s.listActivity(ctx, limit, offset, filter, "COALESCE(detail, '')", "0")
}

// ListActivityMetadata omits legacy detail payloads from the SQLite projection.
func (s *Store) ListActivityMetadata(ctx context.Context, limit, offset int, filter ActivityFilter) ([]ActivityEvent, error) {
	return s.listActivity(ctx, limit, offset, filter, "''", "0")
}

// ListActivityPreview bounds the bytes transferred from SQLite into the
// rendered activity table. Full reads remain available to existing callers.
func (s *Store) ListActivityPreview(ctx context.Context, limit, offset int, filter ActivityFilter) ([]ActivityEvent, error) {
	return s.listActivity(ctx, limit, offset, filter, activityDetailPreviewSQL, activityDetailSizeSQL)
}

func (s *Store) listActivity(ctx context.Context, limit, offset int, filter ActivityFilter, detail, detailSize string) ([]ActivityEvent, error) {
	where, args := buildActivityWhere(filter)
	q := "SELECT id, timestamp, actor, action, COALESCE(target_id, ''), COALESCE(project_id, ''), COALESCE(duration_ms, 0), " + activitySuccess + ", " + activityResult + ", COALESCE(error_code, ''), COALESCE(bytes_transferred, 0), " + detail + ", " + detailSize + " FROM activity" + where + " ORDER BY id DESC LIMIT ? OFFSET ?"
	args = append(args, limit, offset)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list activity: %w", err)
	}
	defer rows.Close()

	var events []ActivityEvent
	for rows.Next() {
		var e ActivityEvent
		var succ int
		if err := rows.Scan(&e.ID, &e.Timestamp, &e.Actor, &e.Action, &e.TargetID, &e.ProjectID, &e.DurationMS, &succ, &e.Result, &e.ErrorCode, &e.BytesTransferred, &e.Detail, &e.DetailBytes); err != nil {
			return nil, fmt.Errorf("scan activity: %w", err)
		}
		e.Success = succ == 1
		events = append(events, e)
	}
	return events, rows.Err()
}

func (s *Store) GetActivityCountFiltered(ctx context.Context, filter ActivityFilter) (int, error) {
	where, args := buildActivityWhere(filter)
	q := "SELECT COUNT(*) FROM activity" + where
	var count int
	if err := s.db.QueryRowContext(ctx, q, args...).Scan(&count); err != nil {
		return 0, fmt.Errorf("get filtered activity count: %w", err)
	}
	return count, nil
}
