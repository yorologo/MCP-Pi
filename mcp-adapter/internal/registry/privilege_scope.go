package registry

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strconv"
)

type PrivilegeApprovalScope struct {
	Revision, TargetRevision, ProjectRoot, Policy string
}

func privilegeApprovalConflict() error {
	return &LookupError{Code: "PRIVILEGE_APPROVAL_CONFLICT", Message: "Privilege approval context changed; reload before retrying"}
}

// PrivilegeApprovalScopes reads consistent revisions of the security contexts
// selected by the operator. The shared client/target/Grant state is observed
// only once, regardless of the number of eligible Projects. These revisions
// are stale-form preconditions, not grants or replacements for Policy checks.
func (s *Store) PrivilegeApprovalScopes(ctx context.Context, targetID, clientID string, projectIDs []string) (scopes map[string]PrivilegeApprovalScope, err error) {
	err = s.withTx(ctx, func(tx *sql.Tx) error {
		scopes, err = privilegeApprovalScopes(ctx, tx, targetID, clientID, projectIDs)
		return err
	})
	return
}

func (s *Store) PrivilegeApprovalScope(ctx context.Context, targetID, clientID, projectID string) (PrivilegeApprovalScope, error) {
	scopes, err := s.PrivilegeApprovalScopes(ctx, targetID, clientID, []string{projectID})
	return scopes[projectID], err
}

func privilegeApprovalScope(ctx context.Context, q sqlQueryer, targetID, clientID, projectID string) (PrivilegeApprovalScope, error) {
	scopes, err := privilegeApprovalScopes(ctx, q, targetID, clientID, []string{projectID})
	return scopes[projectID], err
}

func privilegeApprovalScopes(ctx context.Context, q sqlQueryer, targetID, clientID string, projectIDs []string) (map[string]PrivilegeApprovalScope, error) {
	target, err := scanTargetRecord(q.QueryRowContext(ctx, targetRecordQuery, targetID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, privilegeApprovalConflict()
	}
	if err != nil {
		return nil, err
	}
	client, err := scanClient(q.QueryRowContext(ctx, `
SELECT id, display_name, provider, protocol, enabled, notes, created_at, updated_at
FROM ai_clients WHERE id=?`, clientID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, privilegeApprovalConflict()
	}
	if err != nil {
		return nil, err
	}
	var gateway, shell string
	if err := q.QueryRowContext(ctx, "SELECT value FROM settings WHERE key='gateway_enabled'").Scan(&gateway); err != nil {
		return nil, err
	}
	if err := q.QueryRowContext(ctx, "SELECT value FROM settings WHERE key='shell_enabled'").Scan(&shell); errors.Is(err, sql.ErrNoRows) {
		shell = "false"
	} else if err != nil {
		return nil, err
	}
	targetRevision := target.ConfigRevision()
	// Hash fixed-size revisions over the exact typed rows. All client grants
	// are included because broad scopes can affect the selected Project.
	// Stream instead of materializing a second grant inventory.
	h := sha256.New()
	err = visitGrants(ctx, q, clientID, func(g Grant) {
		_, _ = h.Write([]byte(configurationRevision([]string{strconv.FormatInt(g.ID, 10), g.ClientID, g.TargetID, g.ProjectID, g.Capability, g.CreatedAt}, []byte{byte(boolInt(g.Enabled))})))
	})
	if err != nil {
		return nil, err
	}
	base := configurationRevision([]string{"privilege-approval-v1", targetRevision, client.ConfigRevision(), gateway, shell, hex.EncodeToString(h.Sum(nil))}, nil)
	scopes := make(map[string]PrivilegeApprovalScope, len(projectIDs))
	for _, projectID := range projectIDs {
		project, err := scanProject(q.QueryRowContext(ctx, `
SELECT id, target_id, display_name, root, read_enabled, write_enabled, enabled
FROM projects WHERE target_id=? AND id=?`, targetID, projectID))
		if errors.Is(err, sql.ErrNoRows) {
			return nil, privilegeApprovalConflict()
		}
		if err != nil {
			return nil, err
		}
		scopes[projectID] = PrivilegeApprovalScope{
			TargetRevision: targetRevision, ProjectRoot: project.Root, Policy: target.PrivilegePolicy,
			Revision: configurationRevision([]string{base, project.ConfigRevision()}, nil),
		}
	}
	return scopes, nil
}
