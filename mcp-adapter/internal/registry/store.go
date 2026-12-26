package registry

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
)

type LookupError struct {
	Code    string
	Message string
}

func (e *LookupError) Error() string { return e.Message }

func ErrorCode(err error) string {
	var lookup *LookupError
	if errors.As(err, &lookup) {
		return lookup.Code
	}
	return ""
}

type Task struct {
	Enabled bool     `json:"enabled"`
	Argv    []string `json:"argv"`
	Timeout int      `json:"timeout"`
}

// ConfigRevision fingerprints the exact Task definition and stable scope.
// The parent Project revision is checked separately.
func (t Task) ConfigRevision(targetID, projectID, name string) string {
	fields := append([]string{targetID, projectID, name, strconv.Itoa(t.Timeout)}, t.Argv...)
	return configurationRevision(fields, []byte{byte(boolInt(t.Enabled))})
}

type Project struct {
	ID          string          `json:"id"`
	TargetID    string          `json:"target_id"`
	DisplayName string          `json:"display_name"`
	Root        string          `json:"root"`
	Read        bool            `json:"read_enabled"`
	Write       bool            `json:"write_enabled"`
	Enabled     bool            `json:"enabled"`
	Tasks       map[string]Task `json:"tasks"`
}

// ConfigRevision fingerprints only the displayed Project configuration and
// its stable scope, not independent Task definitions. It is a stale-form
// precondition, not an authorization token or a monotonic generation number.
func (p Project) ConfigRevision() string {
	return configurationRevision([]string{p.TargetID, p.ID, p.DisplayName, p.Root},
		[]byte{byte(boolInt(p.Read)), byte(boolInt(p.Write)), byte(boolInt(p.Enabled))})
}

// Length-delimit exact stored bytes; JSON can replace invalid UTF-8.
func configurationRevision(fields []string, flags []byte) string {
	h := sha256.New()
	var length [8]byte
	for _, field := range fields {
		binary.BigEndian.PutUint64(length[:], uint64(len(field)))
		_, _ = h.Write(length[:])
		_, _ = h.Write([]byte(field))
	}
	_, _ = h.Write(flags)
	return hex.EncodeToString(h.Sum(nil))
}

type Target struct {
	ID              string             `json:"id"`
	DisplayName     string             `json:"display_name"`
	Platform        string             `json:"platform"`
	Host            string             `json:"host"`
	ADBEnabled      bool               `json:"adb_enabled,omitempty"`
	ADBSerial       string             `json:"adb_serial,omitempty"`
	Port            int                `json:"port"`
	User            string             `json:"user"`
	SSHAlias        string             `json:"ssh_alias"`
	PrivilegeUser   string             `json:"privilege_user"`
	PrivilegePolicy string             `json:"privilege_policy"`
	Enabled         bool               `json:"enabled"`
	Projects        map[string]Project `json:"projects"`
}

// ConfigRevision fingerprints the complete Target configuration, including
// immutable Android identity and mutable endpoint/privilege fields, but not
// independent Projects, Tasks or transient approvals.
func (t Target) ConfigRevision() string {
	return configurationRevision([]string{t.ID, t.DisplayName, t.Platform, t.Host, strconv.Itoa(t.Port),
		t.User, t.SSHAlias, t.PrivilegeUser, t.PrivilegePolicy, t.ADBSerial},
		[]byte{byte(boolInt(t.Enabled)), byte(boolInt(t.ADBEnabled))})
}

// SSHRecoveryRevision binds the configured transport and privilege context
// without the mutable endpoint or display-only name. Endpoint recovery may
// move a verified identity, never silently adopt a changed account or policy.
func (t Target) SSHRecoveryRevision() string {
	policy := strings.ToLower(strings.TrimSpace(t.PrivilegePolicy))
	if policy == "" {
		policy = "never"
	}
	return configurationRevision([]string{"ssh-recovery-v1", t.ID, t.Platform, t.User,
		t.SSHAlias, t.PrivilegeUser, policy, t.ADBSerial},
		[]byte{byte(boolInt(t.Enabled)), byte(boolInt(t.ADBEnabled))})
}

type TargetSummary struct {
	ADBEnabled      bool     `json:"adb_enabled,omitempty"`
	ID              string   `json:"id"`
	DisplayName     string   `json:"display_name"`
	Platform        string   `json:"platform"`
	PrivilegePolicy string   `json:"privilege_policy"`
	Enabled         bool     `json:"enabled"`
	ProjectCount    int      `json:"project_count"`
	Projects        []string `json:"projects"`
}

// TargetDiagnosticRecord is the configured metadata needed for privilege
// hygiene and reachability selection, not a Project or Task inventory.
type TargetDiagnosticRecord struct {
	ID, Platform, PrivilegePolicy string
	Enabled                       bool
}

// TargetAdminSummary is an inventory row plus a private stale-form
// precondition. It is not part of the MCP inventory response.
type TargetAdminSummary struct {
	TargetSummary
	ConfigRevision string `json:"-"`
}

type Client struct {
	ID          string `json:"id"`
	DisplayName string `json:"display_name"`
	Provider    string `json:"provider"`
	Protocol    string `json:"protocol"`
	Enabled     bool   `json:"enabled"`
	Notes       string `json:"notes"`
	CreatedAt   string `json:"created_at"`
	UpdatedAt   string `json:"updated_at"`
}

// ConfigRevision is a stale-form precondition, not authorization. Include
// creation identity as well as every displayed mutable Client field.
func (c Client) ConfigRevision() string {
	return configurationRevision([]string{c.ID, c.CreatedAt, c.DisplayName, c.Provider, c.Protocol, c.Notes},
		[]byte{byte(boolInt(c.Enabled))})
}

type PrivilegeApproval struct {
	TargetID   string  `json:"target_id"`
	Policy     string  `json:"policy"`
	ClientID   string  `json:"client_id"`
	ProjectID  string  `json:"project_id"`
	BootID     string  `json:"boot_id"`
	ApprovedAt float64 `json:"approved_at"`
}

type Grant struct {
	ID         int64  `json:"id"`
	ClientID   string `json:"client_id"`
	TargetID   string `json:"target_id"`
	ProjectID  string `json:"project_id"`
	Capability string `json:"capability"`
	Enabled    bool   `json:"enabled"`
	CreatedAt  string `json:"created_at"`
}

type Activity struct {
	Actor            string
	Action           string
	TargetID         *string
	ProjectID        *string
	DurationMS       *int64
	Success          bool
	ErrorCode        *string
	BytesTransferred *int64
	Detail           string
}

type Store struct {
	db   *sql.DB
	path string
}

type sqlExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (s *Store) withTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit transaction: %w", err)
	}
	return nil
}

func NewStore(db *sql.DB) *Store {
	return &Store{db: db}
}

func OpenStore(ctx context.Context, path string) (*Store, error) {
	db, err := Open(ctx, path)
	if err != nil {
		return nil, err
	}
	return &Store{db: db, path: path}, nil
}

func OpenReadOnlyStore(ctx context.Context, path string) (*Store, error) {
	db, err := OpenReadOnly(ctx, path)
	if err != nil {
		return nil, err
	}
	return &Store{db: db, path: path}, nil
}

func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) DB() *sql.DB {
	if s == nil {
		return nil
	}
	return s.db
}

func (s *Store) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

const targetInventoryProjection = `
SELECT t.id, t.display_name, t.platform, t.privilege_policy, t.enabled, t.adb_enabled,
 (SELECT json_group_array(id) FROM (SELECT id FROM projects WHERE target_id = t.id ORDER BY id))
`

func decodeTargetProjects(item *TargetSummary, projects string) error {
	if err := json.Unmarshal([]byte(projects), &item.Projects); err != nil {
		return fmt.Errorf("decode target projects: %w", err)
	}
	item.ProjectCount = len(item.Projects)
	if item.ProjectCount == 0 {
		item.Projects = nil
	}
	return nil
}

func (s *Store) ListTargets(ctx context.Context) ([]TargetSummary, error) {
	rows, err := s.db.QueryContext(ctx, targetInventoryProjection+" FROM targets t ORDER BY t.id")
	if err != nil {
		return nil, fmt.Errorf("list targets: %w", err)
	}
	defer rows.Close()
	var out []TargetSummary
	for rows.Next() {
		var item TargetSummary
		var enabled sqliteIntegerFlag
		var adbEnabled sqliteCanonicalFlag
		var projects string
		if err := rows.Scan(&item.ID, &item.DisplayName, &item.Platform, &item.PrivilegePolicy, &enabled, &adbEnabled, &projects); err != nil {
			return nil, fmt.Errorf("scan target: %w", err)
		}
		item.Enabled = enabled != 0
		item.ADBEnabled = bool(adbEnabled)
		if err := decodeTargetProjects(&item, projects); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate targets: %w", err)
	}
	return out, nil
}

// ListTargetDiagnostics deliberately does not hydrate unrelated Project IDs.
// A reachability probe still obtains the selected Target's full typed record.
func (s *Store) ListTargetDiagnostics(ctx context.Context) ([]TargetDiagnosticRecord, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id, platform, privilege_policy, enabled FROM targets ORDER BY id")
	if err != nil {
		return nil, fmt.Errorf("list Target diagnostics: %w", err)
	}
	defer rows.Close()
	var out []TargetDiagnosticRecord
	for rows.Next() {
		var item TargetDiagnosticRecord
		var enabled sqliteIntegerFlag
		if err := rows.Scan(&item.ID, &item.Platform, &item.PrivilegePolicy, &enabled); err != nil {
			return nil, fmt.Errorf("scan Target diagnostics: %w", err)
		}
		item.Enabled = enabled != 0
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate Target diagnostics: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// ListTargetsWithConfigRevision obtains Admin's mutation precondition from
// the same observation as the visible row. Ordinary inventory (including MCP)
// does not read endpoint fields or compute a revision.
func (s *Store) ListTargetsWithConfigRevision(ctx context.Context) ([]TargetAdminSummary, error) {
	rows, err := s.db.QueryContext(ctx, targetInventoryProjection+`
, t.host, t.port, t.user, COALESCE(t.ssh_alias, ''), t.privilege_user, t.adb_serial
FROM targets t ORDER BY t.id
`)
	if err != nil {
		return nil, fmt.Errorf("list target revisions: %w", err)
	}
	defer rows.Close()
	var out []TargetAdminSummary
	for rows.Next() {
		var item TargetAdminSummary
		var enabled sqliteIntegerFlag
		var adbEnabled sqliteCanonicalFlag
		var projects, portText string
		var config Target
		if err := rows.Scan(&item.ID, &item.DisplayName, &item.Platform, &item.PrivilegePolicy,
			&enabled, &adbEnabled, &projects, &config.Host, &portText, &config.User,
			&config.SSHAlias, &config.PrivilegeUser, &config.ADBSerial); err != nil {
			return nil, fmt.Errorf("scan target revision: %w", err)
		}
		item.Enabled = enabled != 0
		item.ADBEnabled = bool(adbEnabled)
		config.ID, config.DisplayName, config.Platform, config.PrivilegePolicy = item.ID, item.DisplayName, item.Platform, item.PrivilegePolicy
		config.Enabled, config.ADBEnabled = item.Enabled, item.ADBEnabled
		// An invalid endpoint field must not hide the inventory. Without
		// the same complete typed record as GetTargetRecord there is no
		// usable mutation precondition for this row.
		if port, err := strconv.Atoi(portText); err == nil {
			config.Port = port
			item.ConfigRevision = config.ConfigRevision()
		}
		if err := decodeTargetProjects(&item.TargetSummary, projects); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate target revisions: %w", err)
	}
	return out, nil
}

// TargetCounts observes configuration inventory without reading project IDs.
func (s *Store) TargetCounts(ctx context.Context) (registered, enabled int, err error) {
	var invalid int
	err = s.db.QueryRowContext(ctx, `
SELECT COUNT(*), COUNT(CASE WHEN typeof(enabled)='integer' AND enabled<>0 THEN 1 END),
       COUNT(CASE WHEN typeof(enabled)<>'integer' OR enabled NOT BETWEEN ? AND ? THEN 1 END)
FROM targets
`, math.MinInt, math.MaxInt).Scan(&registered, &enabled, &invalid)
	if err != nil {
		return 0, 0, fmt.Errorf("count targets: %w", err)
	}
	if invalid != 0 {
		return 0, 0, fmt.Errorf("%d invalid Target enabled flag(s)", invalid)
	}
	return registered, enabled, nil
}

// ProjectCount reports configured rows, not validated Project or Task contents.
func (s *Store) ProjectCount(ctx context.Context) (int, error) {
	var count int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM projects").Scan(&count); err != nil {
		return 0, fmt.Errorf("count projects: %w", err)
	}
	return count, nil
}

// HealthSnapshot reads live diagnostic settings and the target count in one
// SQLite statement. It never caches authorization state.
func (s *Store) HealthSnapshot(ctx context.Context) (gateway, writes, shell bool, count int, err error) {
	var required sql.NullString
	var w, sh string
	err = s.db.QueryRowContext(ctx, `
SELECT (SELECT value FROM settings WHERE key='gateway_enabled'),
 COALESCE((SELECT value FROM settings WHERE key='writes_enabled'), 'false'),
 COALESCE((SELECT value FROM settings WHERE key='shell_enabled'), 'false'),
 (SELECT COUNT(*) FROM targets)
`).Scan(&required, &w, &sh, &count)
	if err != nil {
		err = fmt.Errorf("read health snapshot: %w", err)
		return
	}
	if !required.Valid {
		err = fmt.Errorf("required boolean setting %q is missing", "gateway_enabled")
		return
	}
	gateway, err = parseRequiredBool("gateway_enabled", required.String)
	writes = isTrueSetting(w)
	shell = isTrueSetting(sh)
	return
}

func isTrueSetting(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "true", "1", "yes", "on":
		return true
	default:
		return false
	}
}

func (s *Store) GetTarget(ctx context.Context, targetID string, includeDisabled bool) (Target, error) {
	t, err := s.GetTargetRecord(ctx, targetID, includeDisabled)
	if err != nil {
		return Target{}, err
	}
	projects, err := s.projectsByTarget(ctx, targetID)
	if err != nil {
		return Target{}, err
	}
	t.Projects = projects
	return t, nil
}

const targetRecordQuery = `
SELECT id, display_name, platform, host, port, user, COALESCE(ssh_alias, ''),
       privilege_user, privilege_policy, enabled, adb_serial, adb_enabled
FROM targets
WHERE id = ?
`

func scanTargetRecord(row scanner) (Target, error) {
	var t Target
	var enabled sqliteIntegerFlag
	var adbEnabled sqliteCanonicalFlag
	err := row.Scan(&t.ID, &t.DisplayName, &t.Platform, &t.Host, &t.Port, &t.User,
		&t.SSHAlias, &t.PrivilegeUser, &t.PrivilegePolicy, &enabled, &t.ADBSerial, &adbEnabled)
	if err != nil {
		return Target{}, err
	}
	t.Enabled = enabled != 0
	t.ADBEnabled = bool(adbEnabled)
	return t, nil
}

// GetTargetRecord reads target configuration without hydrating its projects or tasks.
// Use GetTarget when the full project inventory is required.
func (s *Store) GetTargetRecord(ctx context.Context, targetID string, includeDisabled bool) (Target, error) {
	t, err := scanTargetRecord(s.db.QueryRowContext(ctx, targetRecordQuery, targetID))
	if errors.Is(err, sql.ErrNoRows) {
		return Target{}, &LookupError{Code: "UNKNOWN_TARGET", Message: fmt.Sprintf("Target '%s' is not configured", targetID)}
	}
	if err != nil {
		return Target{}, fmt.Errorf("get target %q: %w", targetID, err)
	}
	if !includeDisabled && !t.Enabled {
		return Target{}, &LookupError{Code: "TARGET_DISABLED", Message: fmt.Sprintf("Target '%s' is disabled", targetID)}
	}
	return t, nil
}

// ListProjectRecords returns configured Project metadata in scope, without
// reading independent Task definitions. Use ListProjects for full inventory.
func (s *Store) ListProjectRecords(ctx context.Context, targetID string) ([]Project, error) {
	query := `
SELECT id, target_id, display_name, root, read_enabled, write_enabled, enabled
FROM projects
`
	var args []any
	if targetID != "" {
		query += " WHERE target_id = ? ORDER BY id"
		args = append(args, targetID)
	} else {
		query += " ORDER BY target_id, id"
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list projects: %w", err)
	}

	var out []Project
	for rows.Next() {
		p, err := scanProject(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("iterate projects: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close project rows: %w", err)
	}

	return out, nil
}

func (s *Store) ListProjects(ctx context.Context, targetID string) ([]Project, error) {
	out, err := s.ListProjectRecords(ctx, targetID)
	if err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Tasks, err = s.tasksForProject(ctx, out[i].TargetID, out[i].ID)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s *Store) GetProject(ctx context.Context, targetID, projectID string, includeDisabled bool) (Project, error) {
	project, err := s.GetProjectRecord(ctx, targetID, projectID, includeDisabled)
	if err != nil {
		return Project{}, err
	}
	project.Tasks, err = s.tasksForProject(ctx, targetID, projectID)
	if err != nil {
		return Project{}, err
	}
	return project, nil
}

// GetProjectRecord reads scoped configuration without Task definitions.
// Use GetProject for full detail or access expansion.
func (s *Store) GetProjectRecord(ctx context.Context, targetID, projectID string, includeDisabled bool) (Project, error) {
	if _, err := s.GetTargetRecord(ctx, targetID, includeDisabled); err != nil {
		return Project{}, err
	}
	project, err := scanProject(s.db.QueryRowContext(ctx, `
SELECT id, target_id, display_name, root, read_enabled, write_enabled, enabled
FROM projects WHERE target_id = ? AND id = ?
`, targetID, projectID))
	if errors.Is(err, sql.ErrNoRows) {
		return Project{}, &LookupError{
			Code:    "UNKNOWN_PROJECT",
			Message: fmt.Sprintf("Project '%s' is not configured under target '%s'", projectID, targetID),
		}
	}
	if err != nil {
		return Project{}, fmt.Errorf("get project %q/%q: %w", targetID, projectID, err)
	}
	if !includeDisabled && !project.Enabled {
		return Project{}, &LookupError{
			Code:    "PROJECT_DISABLED",
			Message: fmt.Sprintf("Project '%s' in target '%s' is disabled", projectID, targetID),
		}
	}
	return project, nil
}

func (s *Store) projectsByTarget(ctx context.Context, targetID string) (map[string]Project, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT id, target_id, display_name, root, read_enabled, write_enabled, enabled
FROM projects
WHERE target_id = ?
ORDER BY id
`, targetID)
	if err != nil {
		return nil, fmt.Errorf("list projects for target %q: %w", targetID, err)
	}

	var projects []Project
	for rows.Next() {
		project, err := scanProject(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		projects = append(projects, project)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("iterate projects for target %q: %w", targetID, err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close projects for target %q: %w", targetID, err)
	}

	out := make(map[string]Project, len(projects))
	for _, project := range projects {
		project.Tasks, err = s.tasksForProject(ctx, targetID, project.ID)
		if err != nil {
			return nil, err
		}
		out[project.ID] = project
	}
	return out, nil
}

// database/sql normally coerces numeric TEXT/BLOB into int/bool. Do not
// authorize on an invalid SQLite storage class. Legacy representable INTEGER
// nonzero flags retain their existing truth semantics where documented.
// ErrInvalidRegistryFlag permits explicit local credential recovery to
// distinguish a malformed persisted flag from an unavailable Registry.
var ErrInvalidRegistryFlag = errors.New("invalid Registry flag: expected in-range SQLite INTEGER")

type sqliteIntegerFlag int

func (f *sqliteIntegerFlag) Scan(src any) error {
	v, ok := src.(int64)
	if !ok || v < int64(math.MinInt) || v > int64(math.MaxInt) {
		return ErrInvalidRegistryFlag
	}
	*f = sqliteIntegerFlag(v)
	return nil
}

// ADB's schema contract explicitly restricts this flag to 0 or 1.
type sqliteCanonicalFlag bool

func (f *sqliteCanonicalFlag) Scan(src any) error {
	var v sqliteIntegerFlag
	if err := v.Scan(src); err != nil {
		return err
	}
	if v != 0 && v != 1 {
		return fmt.Errorf("canonical flag must be 0 or 1: %w", ErrInvalidRegistryFlag)
	}
	*f = sqliteCanonicalFlag(v == 1)
	return nil
}

type scanner interface {
	Scan(...any) error
}

func scanProject(row scanner) (Project, error) {
	var p Project
	var readEnabled, writeEnabled, enabled sqliteIntegerFlag
	if err := row.Scan(
		&p.ID,
		&p.TargetID,
		&p.DisplayName,
		&p.Root,
		&readEnabled,
		&writeEnabled,
		&enabled,
	); err != nil {
		return Project{}, fmt.Errorf("scan project: %w", err)
	}
	p.Read = readEnabled != 0
	p.Write = writeEnabled != 0
	p.Enabled = enabled != 0
	return p, nil
}

func (s *Store) tasksForProject(ctx context.Context, targetID, projectID string) (map[string]Task, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT task_name, argv_json, timeout, enabled
FROM project_tasks
WHERE target_id = ? AND project_id = ?
ORDER BY task_name
`, targetID, projectID)
	if err != nil {
		return nil, fmt.Errorf("list tasks for %s/%s: %w", targetID, projectID, err)
	}
	defer rows.Close()

	out := make(map[string]Task)
	for rows.Next() {
		var name, rawArgv string
		var task Task
		var enabled sqliteIntegerFlag
		if err := rows.Scan(&name, &rawArgv, &task.Timeout, &enabled); err != nil {
			return nil, fmt.Errorf("scan task for %s/%s: %w", targetID, projectID, err)
		}
		task.Argv, err = DecodeTaskArgv(rawArgv)
		if err != nil {
			return nil, fmt.Errorf("decode task argv for %s/%s/%s: %w", targetID, projectID, name, err)
		}
		task.Enabled = enabled != 0
		out[name] = task
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate tasks for %s/%s: %w", targetID, projectID, err)
	}
	return out, nil
}

// Observe Admin enrollment without hydrating credential hashes. A malformed
// flag is not proof of absence, and cannot reopen initial bootstrap.
func adminEnrollmentState(ctx context.Context, exec sqlExecer) (bool, error) {
	var enabled bool
	var invalid int
	err := exec.QueryRowContext(ctx, `
SELECT EXISTS(SELECT 1 FROM admin_users WHERE typeof(enabled)='integer' AND enabled=1),
 COUNT(CASE WHEN typeof(enabled)<>'integer' OR enabled NOT BETWEEN ? AND ? THEN 1 END)
FROM admin_users
`, math.MinInt, math.MaxInt).Scan(&enabled, &invalid)
	if err != nil {
		return false, fmt.Errorf("read Admin enrollment: %w", err)
	}
	// Positive enrollment is still provable if a different account has a
	// malformed flag. Only absence requires a complete valid observation.
	if enabled {
		return true, nil
	}
	if invalid != 0 {
		return false, fmt.Errorf("invalid Admin enabled flag storage: %w", ErrInvalidRegistryFlag)
	}
	return false, nil
}

// ClientCounts observes enrollment without hydrating client notes or IDs.
// Preserve the existing nonzero integer enabled semantics and reject invalid
// stored values rather than counting malformed flags as enabled.
func (s *Store) ClientCounts(ctx context.Context) (registered, enabled int, err error) {
	var invalid int
	err = s.db.QueryRowContext(ctx, `
SELECT COUNT(*), COUNT(CASE WHEN typeof(enabled)='integer' AND enabled<>0 THEN 1 END),
       COUNT(CASE WHEN typeof(enabled)<>'integer' OR enabled NOT BETWEEN ? AND ? THEN 1 END)
FROM ai_clients
`, math.MinInt, math.MaxInt).Scan(&registered, &enabled, &invalid)
	if err != nil {
		return 0, 0, fmt.Errorf("count clients: %w", err)
	}
	if invalid != 0 {
		return 0, 0, fmt.Errorf("%d invalid Client enabled flag(s)", invalid)
	}
	return registered, enabled, nil
}

func (s *Store) ListClients(ctx context.Context) ([]Client, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT id, display_name, provider, protocol, enabled, notes, created_at, updated_at
FROM ai_clients
ORDER BY id
`)
	if err != nil {
		return nil, fmt.Errorf("list clients: %w", err)
	}
	defer rows.Close()

	var out []Client
	for rows.Next() {
		client, err := scanClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, client)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate clients: %w", err)
	}
	return out, nil
}

func (s *Store) GetClient(ctx context.Context, clientID string) (Client, error) {
	row := s.db.QueryRowContext(ctx, `
SELECT id, display_name, provider, protocol, enabled, notes, created_at, updated_at
FROM ai_clients
WHERE id = ?
`, clientID)
	client, err := scanClient(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Client{}, &LookupError{Code: "CLIENT_NOT_FOUND", Message: fmt.Sprintf("Client %s not found", clientID)}
	}
	if err != nil {
		return Client{}, fmt.Errorf("get client %q: %w", clientID, err)
	}
	return client, nil
}

func scanClient(row scanner) (Client, error) {
	var c Client
	var enabled sqliteIntegerFlag
	if err := row.Scan(
		&c.ID,
		&c.DisplayName,
		&c.Provider,
		&c.Protocol,
		&enabled,
		&c.Notes,
		&c.CreatedAt,
		&c.UpdatedAt,
	); err != nil {
		return Client{}, err
	}
	c.Enabled = enabled != 0
	return c, nil
}

func (s *Store) ListGrants(ctx context.Context, clientID string) ([]Grant, error) {
	var out []Grant
	if err := s.VisitGrants(ctx, clientID, func(grant Grant) {
		out = append(out, grant)
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// VisitGrants streams the same typed rows and ordering as ListGrants. A visitor
// must not call back into Store while the rows hold its connection. Treat all
// observations as incomplete if the method returns an error.
func (s *Store) VisitGrants(ctx context.Context, clientID string, visit func(Grant)) error {
	return visitGrants(ctx, s.db, clientID, visit)
}

type sqlQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func visitGrants(ctx context.Context, queryer sqlQueryer, clientID string, visit func(Grant)) error {
	if visit == nil {
		return fmt.Errorf("grant visitor is required")
	}
	query := `
SELECT id, client_id, target_id, project_id, capability, enabled, created_at
FROM grants
`
	var args []any
	if clientID != "" {
		query += " WHERE client_id = ? ORDER BY id"
		args = append(args, clientID)
	} else {
		query += " ORDER BY client_id, id"
	}

	rows, err := queryer.QueryContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("list grants: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		grant, err := scanGrant(rows)
		if err != nil {
			return err
		}
		visit(grant)
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate grants: %w", err)
	}
	return ctx.Err()
}

func (s *Store) GetClientGrants(ctx context.Context, clientID string) ([]Grant, error) {
	grants, err := s.ListGrants(ctx, clientID)
	if err != nil {
		return nil, err
	}
	out := grants[:0]
	for _, grant := range grants {
		if grant.Enabled {
			out = append(out, grant)
		}
	}
	return out, nil
}

func scanGrant(row scanner) (Grant, error) {
	var g Grant
	var targetID, projectID sql.NullString
	var enabled sqliteIntegerFlag
	if err := row.Scan(
		&g.ID,
		&g.ClientID,
		&targetID,
		&projectID,
		&g.Capability,
		&enabled,
		&g.CreatedAt,
	); err != nil {
		return Grant{}, fmt.Errorf("scan grant: %w", err)
	}
	g.TargetID = scopeFromDB(targetID)
	g.ProjectID = scopeFromDB(projectID)
	g.Enabled = enabled != 0
	return g, nil
}

func scopeFromDB(value sql.NullString) string {
	if !value.Valid {
		return "*"
	}
	return value.String
}

func ScopeToDB(value string) any {
	if strings.TrimSpace(value) == "" || strings.TrimSpace(value) == "*" {
		return nil
	}
	return strings.TrimSpace(value)
}

// MaxFileByteLimit is the upper bound already supported by Admin for
// structured read, write and preview limits. Positive smaller legacy limits
// remain valid at runtime; the Admin form requires at least 1024 bytes.
const MaxFileByteLimit = 10 * 1024 * 1024

func ParseFileByteLimit(raw string) (int, bool) {
	value, err := strconv.Atoi(strings.TrimSpace(raw))
	return value, err == nil && value > 0 && value <= MaxFileByteLimit
}

func (s *Store) GetSetting(ctx context.Context, key, defaultValue string) (string, error) {
	var value string
	err := s.db.QueryRowContext(ctx, "SELECT value FROM settings WHERE key = ?", key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return defaultValue, nil
	}
	if err != nil {
		return "", fmt.Errorf("get setting %q: %w", key, err)
	}
	return value, nil
}

func (s *Store) GetRequiredBoolSetting(ctx context.Context, key string) (bool, error) {
	var value string
	err := s.db.QueryRowContext(ctx, "SELECT value FROM settings WHERE key = ?", key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return false, fmt.Errorf("required boolean setting %q is missing", key)
	}
	if err != nil {
		return false, fmt.Errorf("get required boolean setting %q: %w", key, err)
	}

	return parseRequiredBool(key, value)
}

func parseRequiredBool(key, value string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "true", "1", "yes", "on":
		return true, nil
	case "false", "0", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("required boolean setting %q has invalid value %q", key, value)
	}
}

func setSettingExec(ctx context.Context, exec sqlExecer, key, value string) error {
	if strings.TrimSpace(key) == "" {
		return fmt.Errorf("setting key cannot be empty")
	}
	_, err := exec.ExecContext(ctx, `
INSERT INTO settings (key, value) VALUES (?, ?)
ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')
`, key, value)
	if err != nil {
		return fmt.Errorf("set setting %q: %w", key, err)
	}
	return nil
}

func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	return setSettingExec(ctx, s.db, key, value)
}

func recordActivityExec(ctx context.Context, exec sqlExecer, entry Activity) error {
	_, err := exec.ExecContext(ctx, `
INSERT INTO activity (
    actor, action, target_id, project_id, duration_ms, success,
    error_code, bytes_transferred, detail
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
`,
		entry.Actor,
		entry.Action,
		entry.TargetID,
		entry.ProjectID,
		entry.DurationMS,
		boolInt(entry.Success),
		entry.ErrorCode,
		entry.BytesTransferred,
		entry.Detail,
	)
	if err != nil {
		return fmt.Errorf("record activity: %w", err)
	}
	return nil
}

func (s *Store) RecordActivity(ctx context.Context, entry Activity) error {
	return recordActivityExec(ctx, s.db, entry)
}

func (s *Store) TargetCount(ctx context.Context) (int, error) {
	var count int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM targets").Scan(&count); err != nil {
		return 0, fmt.Errorf("count targets: %w", err)
	}
	return count, nil
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func (s *Store) GetPrivilegeApproval(ctx context.Context, targetID string) (*PrivilegeApproval, error) {
	row := s.db.QueryRowContext(ctx, `
SELECT target_id, policy, client_id, project_id, boot_id, approved_at
FROM privilege_approvals
WHERE target_id = ?
`, targetID)
	var a PrivilegeApproval
	if err := row.Scan(&a.TargetID, &a.Policy, &a.ClientID, &a.ProjectID, &a.BootID, &a.ApprovedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("get privilege approval: %w", err)
	}
	return &a, nil
}

func setPrivilegeApprovalExec(ctx context.Context, exec sqlExecer, targetID, policy, clientID, projectID, bootID string) error {
	policy = strings.ToLower(strings.TrimSpace(policy))
	clientID = strings.TrimSpace(clientID)
	projectID = strings.TrimSpace(projectID)
	if policy != "ask_always" && policy != "ask_once_per_boot" {
		return fmt.Errorf("policy '%s' does not use cached approval", policy)
	}
	if clientID == "" || projectID == "" {
		return fmt.Errorf("privilege approval requires client and project scope")
	}
	now := float64(time.Now().UnixNano()) / 1e9
	_, err := exec.ExecContext(ctx, `
INSERT INTO privilege_approvals (target_id, policy, client_id, project_id, boot_id, approved_at)
VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT(target_id) DO UPDATE SET
    policy = excluded.policy,
    client_id = excluded.client_id,
    project_id = excluded.project_id,
    boot_id = excluded.boot_id,
    approved_at = excluded.approved_at
`, targetID, policy, clientID, projectID, bootID, now)
	if err != nil {
		return fmt.Errorf("set privilege approval: %w", err)
	}
	return nil
}

func (s *Store) SetPrivilegeApproval(ctx context.Context, targetID, policy, clientID, projectID, bootID string) error {
	return setPrivilegeApprovalExec(ctx, s.db, targetID, policy, clientID, projectID, bootID)
}

func clearPrivilegeApprovalsScopedExec(ctx context.Context, exec sqlExecer, targetID, clientID, projectID string) error {
	var conditions []string
	var args []any
	if targetID != "" {
		conditions = append(conditions, "target_id = ?")
		args = append(args, targetID)
	}
	if clientID != "" {
		conditions = append(conditions, "client_id = ?")
		args = append(args, clientID)
	}
	if projectID != "" {
		conditions = append(conditions, "project_id = ?")
		args = append(args, projectID)
	}
	query := "DELETE FROM privilege_approvals"
	if len(conditions) > 0 {
		query += " WHERE " + strings.Join(conditions, " AND ")
	}
	if _, err := exec.ExecContext(ctx, query, args...); err != nil {
		return fmt.Errorf("clear privilege approvals: %w", err)
	}
	return nil
}

func (s *Store) ClearPrivilegeApproval(ctx context.Context, targetID string) error {
	return clearPrivilegeApprovalsScopedExec(ctx, s.db, targetID, "", "")
}

func (s *Store) ClearPrivilegeApprovalsScoped(ctx context.Context, targetID, clientID, projectID string) error {
	return clearPrivilegeApprovalsScopedExec(ctx, s.db, targetID, clientID, projectID)
}

func privilegeApprovalMatches(
	approval *PrivilegeApproval,
	policy, clientID, projectID, bootID string,
	maxAgeSeconds int,
) bool {
	if approval == nil {
		return false
	}
	policy = strings.ToLower(strings.TrimSpace(policy))
	clientID = strings.TrimSpace(clientID)
	projectID = strings.TrimSpace(projectID)
	if approval.Policy != policy || approval.ClientID != clientID || approval.ProjectID != projectID {
		return false
	}

	switch policy {
	case "ask_once_per_boot":
		return strings.TrimSpace(bootID) != "" && approval.BootID == bootID
	case "ask_always":
		age := float64(time.Now().UnixNano())/1e9 - approval.ApprovedAt
		return age >= 0 && age <= float64(maxAgeSeconds)
	default:
		return false
	}
}

func (s *Store) CheckPrivilegeApproval(
	ctx context.Context,
	targetID, policy, clientID, projectID, bootID string,
	maxAgeSeconds int,
) (bool, error) {
	approval, err := s.GetPrivilegeApproval(ctx, targetID)
	if err != nil {
		return false, err
	}
	return privilegeApprovalMatches(approval, policy, clientID, projectID, bootID, maxAgeSeconds), nil
}

// ErrPrivilegeIntentAudit identifies a failed required execution intent.
// A failed transaction must not dispatch a command.
var ErrPrivilegeIntentAudit = errors.New("privileged execution intent audit unavailable")

func (s *Store) ConsumePrivilegeApproval(
	ctx context.Context,
	targetID, policy, clientID, projectID, bootID string,
	maxAgeSeconds int,
) (bool, error) {
	return s.consumePrivilegeApproval(ctx, targetID, policy, clientID, projectID, bootID, maxAgeSeconds, nil)
}

// ConsumePrivilegeApprovalAudited commits the required execution intent in
// the same transaction as a one-use approval deletion (or reusable boot-scope
// check). A failed audit insert rolls back the deletion. No compensating
// re-approval is attempted after a commit or an uncertain outcome.
func (s *Store) ConsumePrivilegeApprovalAudited(
	ctx context.Context,
	targetID, policy, clientID, projectID, bootID string,
	maxAgeSeconds int, activity Activity,
) (bool, error) {
	return s.consumePrivilegeApproval(ctx, targetID, policy, clientID, projectID, bootID, maxAgeSeconds, &activity)
}

func (s *Store) consumePrivilegeApproval(
	ctx context.Context,
	targetID, policy, clientID, projectID, bootID string,
	maxAgeSeconds int, activity *Activity,
) (bool, error) {
	policy = strings.ToLower(strings.TrimSpace(policy))
	clientID = strings.TrimSpace(clientID)
	projectID = strings.TrimSpace(projectID)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()

	var approval PrivilegeApproval
	err = tx.QueryRowContext(ctx, "SELECT policy, client_id, project_id, boot_id, approved_at FROM privilege_approvals WHERE target_id = ?", targetID).
		Scan(&approval.Policy, &approval.ClientID, &approval.ProjectID, &approval.BootID, &approval.ApprovedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if approval.Policy != policy || approval.ClientID != clientID || approval.ProjectID != projectID {
		return false, nil
	}
	if policy != "ask_always" && policy != "ask_once_per_boot" {
		return false, nil
	}

	valid := privilegeApprovalMatches(&approval, policy, clientID, projectID, bootID, maxAgeSeconds)
	// Preserve the existing stale-approval cleanup including a mismatched
	// boot identity. Never clear approval belonging to a different scope.
	if policy == "ask_always" || !valid {
		if _, err := tx.ExecContext(ctx, "DELETE FROM privilege_approvals WHERE target_id = ?", targetID); err != nil {
			return false, fmt.Errorf("consume or clear stale privilege approval: %w", err)
		}
	}
	if valid && activity != nil {
		if err := recordActivityExec(ctx, tx, *activity); err != nil {
			return false, fmt.Errorf("%w: %w", ErrPrivilegeIntentAudit, err)
		}
	}
	if err := tx.Commit(); err != nil {
		if valid && activity != nil {
			return false, fmt.Errorf("%w: %w", ErrPrivilegeIntentAudit, err)
		}
		return false, fmt.Errorf("commit privilege approval check: %w", err)
	}
	return valid, nil
}

func setSettingsExec(ctx context.Context, exec sqlExecer, values map[string]string) error {
	if len(values) == 0 {
		return nil
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if err := setSettingExec(ctx, exec, key, values[key]); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) SetSettings(ctx context.Context, values map[string]string) error {
	if len(values) == 0 {
		return nil
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		return setSettingsExec(ctx, tx, values)
	})
}
