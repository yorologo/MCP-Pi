package core

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"mcp-gateway-adapter/internal/policy"
	"mcp-gateway-adapter/internal/registry"
	"mcp-gateway-adapter/internal/remote"
)

type writeRequest struct {
	Path           string
	Content        string
	ExpectedSHA256 string
	DryRun         bool
	Create         bool
}

func (c *Core) WriteFile(
	ctx context.Context,
	requestID, actor, targetID, projectID string,
	req writeRequest,
) (response Response) {
	started := time.Now()
	dispatched := false
	defer func() {
		if dispatched || response.OK || response.Error == nil {
			return
		}
		c.auditMutationBestEffort(
			ctx, actor, requestID, "DENY", targetID, projectID,
			false, response.Error.Code, 0,
			map[string]any{"path": req.Path, "tool": "write_file"},
			response.DurationMS,
		)
	}()
	target, project, transport, blocked := c.mutationContext(
		ctx, "write_file", requestID, targetID, projectID, true, started,
	)
	if blocked != nil {
		return *blocked
	}
	check := func() *Response {
		return c.recheckMutation(ctx, actor, "write_file", requestID, target, project, started)
	}

	content, err := policy.ValidateContentUTF8(req.Content)
	if err != nil {
		return corePolicyError("write_file", err, requestID, targetID, projectID, started)
	}
	maxWriteBytes, err := c.fileByteLimit(ctx, "max_write_bytes", 262144)
	if err != nil {
		return fileLimitError("write_file", err, requestID, targetID, projectID, started)
	}
	if err := policy.ValidateWriteSize(content, maxWriteBytes); err != nil {
		return corePolicyError("write_file", err, requestID, targetID, projectID, started)
	}

	normPath, err := policy.ValidateWriteRelativePath(req.Path)
	if err != nil {
		return corePolicyError("write_file", err, requestID, targetID, projectID, started)
	}
	// Overwrite and preview have distinct read/output budgets. Check only
	// the settings this request needs, before any path or file probe.
	var maxReadBytes, maxDiffBytes int
	if !req.Create {
		maxReadBytes, err = c.fileByteLimit(ctx, "max_file_read_bytes", 1048576)
		if err != nil {
			return fileLimitError("write_file", err, requestID, targetID, projectID, started)
		}
	}
	if req.DryRun {
		maxDiffBytes, err = c.fileByteLimit(ctx, "max_diff_bytes", 65536)
		if err != nil {
			return fileLimitError("write_file", err, requestID, targetID, projectID, started)
		}
	}

	if blocked := check(); blocked != nil {
		return *blocked
	}
	rootCanonical, err := c.canonicalProjectRoot(ctx, transport, target, project)
	if err != nil {
		return corePolicyError("write_file", err, requestID, targetID, projectID, started)
	}
	candidate := joinRemotePath(rootCanonical, normPath, target.Platform)
	if blocked := check(); blocked != nil {
		return *blocked
	}
	safe, err := transport.ResolveSafeDestination(
		ctx, target, rootCanonical, candidate, false, 10*time.Second,
	)
	if err != nil {
		return corePolicyError("write_file", err, requestID, targetID, projectID, started)
	}
	if blocked := check(); blocked != nil {
		return *blocked
	}
	probe, err := transport.ProbePath(ctx, target, safe.DestinationPath, 10*time.Second)
	if err != nil {
		return corePolicyError("write_file", err, requestID, targetID, projectID, started)
	}
	if blocked := check(); blocked != nil {
		return *blocked
	}
	if probe.IsSymlink {
		return errorResponse(
			"write_file",
			"SYMLINK_WRITE_DENIED",
			fmt.Sprintf("Target path is a symlink: %s", req.Path),
			requestID, targetID, projectID, started,
		)
	}
	if !probe.ParentExists {
		return errorResponse(
			"write_file",
			"NOT_FOUND",
			fmt.Sprintf("Parent directory does not exist for path: %s", req.Path),
			requestID, targetID, projectID, started,
		)
	}
	parentCanonical := probe.ParentCanonicalPath
	if parentCanonical == "" {
		parentCanonical = safe.ParentCanonical
	}
	if err := policy.ValidateCanonicalPath(parentCanonical, rootCanonical, target.Platform); err != nil {
		return corePolicyError("write_file", err, requestID, targetID, projectID, started)
	}

	if req.Create {
		if probe.Exists {
			return errorResponse(
				"write_file", "FILE_ALREADY_EXISTS",
				fmt.Sprintf("File already exists: %s", req.Path),
				requestID, targetID, projectID, started,
			)
		}
	} else {
		if !probe.Exists {
			return errorResponse(
				"write_file", "NOT_FOUND",
				fmt.Sprintf("File not found: %s", req.Path),
				requestID, targetID, projectID, started,
			)
		}
		if probe.IsDir {
			return errorResponse(
				"write_file", "INVALID_PATH",
				fmt.Sprintf("Target path is a directory: %s", req.Path),
				requestID, targetID, projectID, started,
			)
		}
		if err := policy.ValidateCanonicalPath(probe.CanonicalPath, rootCanonical, target.Platform); err != nil {
			return corePolicyError("write_file", err, requestID, targetID, projectID, started)
		}
		if strings.TrimSpace(req.ExpectedSHA256) == "" {
			return errorResponse(
				"write_file", "WRITE_CONFLICT",
				"expected_sha256 is required when overwriting an existing file",
				requestID, targetID, projectID, started,
			)
		}
		if !strings.EqualFold(probe.SHA256, req.ExpectedSHA256) {
			return errorResponse(
				"write_file", "WRITE_CONFLICT",
				fmt.Sprintf("Hash mismatch: expected %s, found %s", req.ExpectedSHA256, probe.SHA256),
				requestID, targetID, projectID, started,
			)
		}
	}

	sum := sha256.Sum256(content)
	proposedSHA := hex.EncodeToString(sum[:])
	// The probe and read are separate remote observations. A dry-run diff
	// or recovery file is useful only if the bytes match the probed snapshot.
	current := ""
	var currentSHA any
	sizeBefore := int64(0)
	if probe.Exists {
		current, err = transport.ReadFile(ctx, target, probe.CanonicalPath, int64(maxReadBytes), 15*time.Second)
		if err != nil {
			return corePolicyError("write_file", err, requestID, targetID, projectID, started)
		}
		readHash := sha256.Sum256([]byte(current))
		if int64(len(current)) != probe.Size || !strings.EqualFold(hex.EncodeToString(readHash[:]), probe.SHA256) {
			return errorResponse("write_file", "WRITE_CONFLICT", "File changed or snapshot was inconsistent between probe and read; inspect the current file before retrying", requestID, targetID, projectID, started)
		}
		currentSHA = probe.SHA256
		sizeBefore = probe.Size
	}
	if blocked := check(); blocked != nil {
		return *blocked
	}
	if req.DryRun {
		diff, truncated := boundedUnifiedDiff(req.Path, current, req.Content, maxDiffBytes)
		response = successResponse("write_file", map[string]any{
			"path":            req.Path,
			"current_sha256":  currentSHA,
			"proposed_sha256": proposedSHA,
			"size_before":     sizeBefore,
			"size_after":      len(content),
			"unified_diff":    diff,
			"diff":            diff,
			"diff_truncated":  truncated,
			"dry_run":         true,
		}, requestID, targetID, projectID, started)
		c.auditMutationBestEffort(
			ctx, actor, requestID, "DRY_RUN", targetID, projectID,
			true, "", int64(len(content)), map[string]any{"path": req.Path, "dry_run": true},
			response.DurationMS,
		)
		if blocked := check(); blocked != nil {
			return *blocked
		}
		return response
	}

	if blocked := check(); blocked != nil {
		return *blocked
	}
	var backupPath any
	if !req.Create && probe.Exists {
		path, err := c.backupExistingMutation(ctx, targetID, projectID, normPath, probe.SHA256, current)
		if err != nil {
			return errorResponse("write_file", "BACKUP_FAILED", "Failed to create pre-write backup: "+err.Error(), requestID, targetID, projectID, started)
		}
		backupPath = path
	}
	if blocked := check(); blocked != nil {
		return *blocked
	}
	auditID := lifecycleRequestID(requestID)
	if err := c.auditMutationRequired(
		ctx, actor, auditID, "WRITE_ATTEMPT", targetID, projectID,
		map[string]any{"path": req.Path, "create": req.Create, "backup_path": backupPath},
		durationMS(started),
	); err != nil {
		return errorResponse("write_file", "AUDIT_UNAVAILABLE", "Audit sink is unavailable for a critical operation", requestID, targetID, projectID, started)
	}

	dispatched = true
	recovery := map[string]any{"path": req.Path, "backup_path": backupPath}
	defer func() {
		c.finishPublicationAudit(ctx, actor, auditID, "WRITE", targetID, projectID, recovery, int64(len(content)), &response, started)
	}()

	if blocked := check(); blocked != nil {
		blocked.Result = recovery
		return *blocked
	}
	written, err := transport.WriteFileAtomic(
		ctx, target, safe.DestinationPath, content, req.Create,
		req.ExpectedSHA256, maxWriteBytes, 20*time.Second,
	)
	if err == nil {
		err = remote.VerifyAtomicWriteResult(written, req.Create, req.ExpectedSHA256, proposedSHA, len(content))
	}
	if err != nil {
		response = corePolicyError("write_file", err, requestID, targetID, projectID, started)
		response.Result = recovery
		return response
	}
	result := map[string]any{
		"path":          req.Path,
		"created":       written.Created,
		"old_sha256":    nullableString(written.OldSHA256),
		"new_sha256":    written.NewSHA256,
		"sha256":        written.NewSHA256,
		"bytes_written": written.BytesWritten,
		"backup_path":   backupPath,
		"atomic":        written.Atomic,
	}
	response = successResponse("write_file", result, requestID, targetID, projectID, started)
	return response
}

func (c *Core) AppendFile(
	ctx context.Context,
	requestID, actor, targetID, projectID, relativePath, contentText string,
) (response Response) {
	started := time.Now()
	target, project, transport, blocked := c.mutationContext(
		ctx, "append_file", requestID, targetID, projectID, false, started,
	)
	if blocked != nil {
		return *blocked
	}
	check := func() *Response {
		return c.recheckMutation(ctx, actor, "append_file", requestID, target, project, started)
	}

	content, err := policy.ValidateContentUTF8(contentText)
	if err != nil {
		return corePolicyError("append_file", err, requestID, targetID, projectID, started)
	}
	maxWriteBytes, err := c.fileByteLimit(ctx, "max_write_bytes", 262144)
	if err != nil {
		return fileLimitError("append_file", err, requestID, targetID, projectID, started)
	}
	if err := policy.ValidateWriteSize(content, maxWriteBytes); err != nil {
		return corePolicyError("append_file", err, requestID, targetID, projectID, started)
	}
	normPath, err := policy.ValidateWriteRelativePath(relativePath)
	if err != nil {
		return corePolicyError("append_file", err, requestID, targetID, projectID, started)
	}
	if blocked := check(); blocked != nil {
		return *blocked
	}
	rootCanonical, safe, probe, err, stale := c.prepareMutationDestination(
		ctx, transport, target, project, normPath, false, check,
	)
	if stale != nil {
		return *stale
	}
	if err != nil {
		return corePolicyError("append_file", err, requestID, targetID, projectID, started)
	}
	if !probe.Exists {
		return errorResponse("append_file", "NOT_FOUND", fmt.Sprintf("File not found: %s", relativePath), requestID, targetID, projectID, started)
	}
	if probe.IsDir || probe.IsSymlink {
		return errorResponse("append_file", "INVALID_PATH", fmt.Sprintf("Cannot append to directory or symlink: %s", relativePath), requestID, targetID, projectID, started)
	}
	destCanonical := probe.CanonicalPath
	if destCanonical == "" {
		destCanonical = safe.DestinationPath
	}
	if err := policy.ValidateCanonicalPath(destCanonical, rootCanonical, target.Platform); err != nil {
		return corePolicyError("append_file", err, requestID, targetID, projectID, started)
	}

	if blocked := check(); blocked != nil {
		return *blocked
	}
	auditID := lifecycleRequestID(requestID)
	if err := c.auditMutationRequired(
		ctx, actor, auditID, "APPEND_FILE_ATTEMPT", targetID, projectID,
		map[string]any{"path": normPath, "bytes": len(content)}, durationMS(started),
	); err != nil {
		return errorResponse("append_file", "AUDIT_UNAVAILABLE", "Audit sink is unavailable for a critical operation", requestID, targetID, projectID, started)
	}
	recovery := map[string]any{"path": normPath}
	defer func() {
		c.finishPublicationAudit(ctx, actor, auditID, "APPEND_FILE", targetID, projectID, recovery, int64(len(content)), &response, started)
	}()
	if blocked := check(); blocked != nil {
		blocked.Result = recovery
		return *blocked
	}
	newSHA, err := transport.AppendFile(ctx, target, destCanonical, content, maxWriteBytes, 15*time.Second)
	if err == nil && !remote.ValidSHA256Digest(newSHA) {
		err = remote.NewError("SSH_FAILED", "Remote append returned invalid evidence; verify current state before repeating", 0)
	}
	if err != nil {
		response = corePolicyError("append_file", err, requestID, targetID, projectID, started)
		response.Result = recovery
		return response
	}
	result := map[string]any{
		"path":           normPath,
		"bytes_appended": len(content),
		"new_sha256":     newSHA,
	}
	response = successResponse("append_file", result, requestID, targetID, projectID, started)
	return response
}

func (c *Core) DeleteFile(
	ctx context.Context,
	requestID, actor, targetID, projectID, relativePath string,
) (response Response) {
	started := time.Now()
	target, project, transport, blocked := c.mutationContext(
		ctx, "delete_file", requestID, targetID, projectID, false, started,
	)
	if blocked != nil {
		return *blocked
	}
	check := func() *Response {
		return c.recheckMutation(ctx, actor, "delete_file", requestID, target, project, started)
	}

	normPath, err := policy.ValidateWriteRelativePath(relativePath)
	if err != nil {
		return corePolicyError("delete_file", err, requestID, targetID, projectID, started)
	}
	if blocked := check(); blocked != nil {
		return *blocked
	}
	rootCanonical, safe, probe, err, stale := c.prepareMutationDestination(ctx, transport, target, project, normPath, false, check)
	if stale != nil {
		return *stale
	}
	if err != nil {
		return corePolicyError("delete_file", err, requestID, targetID, projectID, started)
	}
	if safe.DestinationPath == rootCanonical {
		return errorResponse("delete_file", "INVALID_PATH", "Deleting project root is forbidden", requestID, targetID, projectID, started)
	}
	if probe.IsSymlink {
		return errorResponse("delete_file", "SYMLINK_WRITE_DENIED", fmt.Sprintf("Deleting symlink paths is denied: %s", relativePath), requestID, targetID, projectID, started)
	}
	if !probe.Exists {
		return errorResponse("delete_file", "NOT_FOUND", fmt.Sprintf("File not found: %s", relativePath), requestID, targetID, projectID, started)
	}
	destCanonical := probe.CanonicalPath
	if destCanonical == "" {
		destCanonical = safe.DestinationPath
	}
	if err := policy.ValidateCanonicalPath(destCanonical, rootCanonical, target.Platform); err != nil {
		return corePolicyError("delete_file", err, requestID, targetID, projectID, started)
	}

	if blocked := check(); blocked != nil {
		return *blocked
	}
	auditID := lifecycleRequestID(requestID)
	if err := c.auditMutationRequired(ctx, actor, auditID, "DELETE_FILE_ATTEMPT", targetID, projectID, map[string]any{"path": normPath}, durationMS(started)); err != nil {
		return errorResponse("delete_file", "AUDIT_UNAVAILABLE", "Audit sink is unavailable for a critical operation", requestID, targetID, projectID, started)
	}
	recovery := map[string]any{"path": normPath}
	defer func() {
		c.finishPublicationAudit(ctx, actor, auditID, "DELETE_FILE", targetID, projectID, recovery, 0, &response, started)
	}()
	if blocked := check(); blocked != nil {
		blocked.Result = recovery
		return *blocked
	}
	if err := transport.DeletePath(ctx, target, destCanonical, 15*time.Second); err != nil {
		return corePolicyError("delete_file", err, requestID, targetID, projectID, started)
	}
	result := map[string]any{"path": normPath, "deleted": true}
	response = successResponse("delete_file", result, requestID, targetID, projectID, started)
	return response
}

func (c *Core) CopyFile(
	ctx context.Context,
	requestID, actor, targetID, projectID, sourcePath, destPath string,
) Response {
	return c.copyOrMoveFile(ctx, requestID, actor, "copy_file", targetID, projectID, sourcePath, destPath, false)
}

func (c *Core) MoveFile(
	ctx context.Context,
	requestID, actor, targetID, projectID, sourcePath, destPath string,
) Response {
	return c.copyOrMoveFile(ctx, requestID, actor, "move_file", targetID, projectID, sourcePath, destPath, true)
}

func (c *Core) copyOrMoveFile(
	ctx context.Context,
	requestID, actor, tool, targetID, projectID, sourcePath, destPath string,
	move bool,
) (response Response) {
	started := time.Now()
	target, project, transport, blocked := c.mutationContext(
		ctx, tool, requestID, targetID, projectID, false, started,
	)
	if blocked != nil {
		return *blocked
	}
	check := func() *Response {
		return c.recheckMutation(ctx, actor, tool, requestID, target, project, started)
	}

	normSource, err := policy.ValidateWriteRelativePath(sourcePath)
	if err != nil {
		return corePolicyError(tool, err, requestID, targetID, projectID, started)
	}
	normDest, err := policy.ValidateWriteRelativePath(destPath)
	if err != nil {
		return corePolicyError(tool, err, requestID, targetID, projectID, started)
	}
	if blocked := check(); blocked != nil {
		return *blocked
	}
	rootCanonical, err := c.canonicalProjectRoot(ctx, transport, target, project)
	if err != nil {
		return corePolicyError(tool, err, requestID, targetID, projectID, started)
	}
	sourceFull := joinRemotePath(rootCanonical, normSource, target.Platform)
	destFull := joinRemotePath(rootCanonical, normDest, target.Platform)
	if blocked := check(); blocked != nil {
		return *blocked
	}
	sourceProbe, err := transport.ProbePath(ctx, target, sourceFull, 10*time.Second)
	if err != nil {
		return corePolicyError(tool, err, requestID, targetID, projectID, started)
	}
	if !sourceProbe.Exists {
		return errorResponse(tool, "NOT_FOUND", fmt.Sprintf("Source file not found: %s", sourcePath), requestID, targetID, projectID, started)
	}
	sourceCanonical := sourceProbe.CanonicalPath
	if sourceCanonical == "" {
		sourceCanonical = sourceFull
	}
	if err := policy.ValidateCanonicalPath(sourceCanonical, rootCanonical, target.Platform); err != nil {
		return corePolicyError(tool, err, requestID, targetID, projectID, started)
	}
	if sourceProbe.IsSymlink {
		action := "copy"
		if move {
			action = "move"
		}
		return errorResponse(tool, "SYMLINK_WRITE_DENIED", fmt.Sprintf("Source symlink is not accepted for structured %s: %s", action, sourcePath), requestID, targetID, projectID, started)
	}
	if sourceProbe.IsDir || !sourceProbe.IsFile {
		return errorResponse(tool, "INVALID_PATH", fmt.Sprintf("Source is not a regular file: %s", sourcePath), requestID, targetID, projectID, started)
	}
	if blocked := check(); blocked != nil {
		return *blocked
	}
	safe, err := transport.ResolveSafeDestination(ctx, target, rootCanonical, destFull, false, 10*time.Second)
	if err != nil {
		return corePolicyError(tool, err, requestID, targetID, projectID, started)
	}
	if err := policy.ValidateCanonicalPath(safe.DestinationPath, rootCanonical, target.Platform); err != nil {
		return errorResponse(tool, "PATH_OUTSIDE_ALLOWED_ROOT", "Destination resolves outside the authorized Project", requestID, targetID, projectID, started)
	}

	attempt := "COPY_FILE_ATTEMPT"
	action := "COPY_FILE"
	if move {
		attempt = "MOVE_FILE_ATTEMPT"
		action = "MOVE_FILE"
	}
	detail := map[string]any{"source": normSource, "dest": normDest}
	if blocked := check(); blocked != nil {
		return *blocked
	}
	auditID := lifecycleRequestID(requestID)
	if err := c.auditMutationRequired(ctx, actor, auditID, attempt, targetID, projectID, detail, durationMS(started)); err != nil {
		return errorResponse(tool, "AUDIT_UNAVAILABLE", "Audit sink is unavailable for a critical operation", requestID, targetID, projectID, started)
	}

	defer func() {
		c.finishPublicationAudit(ctx, actor, auditID, action, targetID, projectID, detail, 0, &response, started)
	}()
	if blocked := check(); blocked != nil {
		blocked.Result = detail
		return *blocked
	}
	if err := transport.CopyMovePath(ctx, target, sourceCanonical, safe.DestinationPath, move, 15*time.Second); err != nil {
		response = corePolicyError(tool, err, requestID, targetID, projectID, started)
		response.Result = detail
		return response
	}

	result := map[string]any{"source": normSource, "dest": normDest}
	if move {
		result["moved"] = true
	} else {
		result["copied"] = true
	}
	response = successResponse(tool, result, requestID, targetID, projectID, started)
	return response
}

func (c *Core) Mkdir(
	ctx context.Context,
	requestID, actor, targetID, projectID, relativePath string,
	parents bool,
) (response Response) {
	started := time.Now()
	target, project, transport, blocked := c.mutationContext(
		ctx, "mkdir", requestID, targetID, projectID, false, started,
	)
	if blocked != nil {
		return *blocked
	}
	check := func() *Response {
		return c.recheckMutation(ctx, actor, "mkdir", requestID, target, project, started)
	}

	normPath, err := policy.ValidateWriteRelativePath(relativePath)
	if err != nil {
		return corePolicyError("mkdir", err, requestID, targetID, projectID, started)
	}
	if blocked := check(); blocked != nil {
		return *blocked
	}
	rootCanonical, err := c.canonicalProjectRoot(ctx, transport, target, project)
	if err != nil {
		return corePolicyError("mkdir", err, requestID, targetID, projectID, started)
	}
	candidate := joinRemotePath(rootCanonical, normPath, target.Platform)
	if blocked := check(); blocked != nil {
		return *blocked
	}
	safe, err := transport.ResolveSafeDestination(ctx, target, rootCanonical, candidate, parents, 10*time.Second)
	if err != nil {
		return corePolicyError("mkdir", err, requestID, targetID, projectID, started)
	}
	if err := policy.ValidateCanonicalPath(safe.DestinationPath, rootCanonical, target.Platform); err != nil {
		return corePolicyError("mkdir", err, requestID, targetID, projectID, started)
	}

	if blocked := check(); blocked != nil {
		return *blocked
	}
	detail := map[string]any{"path": normPath, "parents": parents}
	auditID := lifecycleRequestID(requestID)
	if err := c.auditMutationRequired(ctx, actor, auditID, "MKDIR_ATTEMPT", targetID, projectID, detail, durationMS(started)); err != nil {
		return errorResponse("mkdir", "AUDIT_UNAVAILABLE", "Audit sink is unavailable for a critical operation", requestID, targetID, projectID, started)
	}
	recovery := detail
	defer func() {
		c.finishPublicationAudit(ctx, actor, auditID, "MKDIR", targetID, projectID, recovery, 0, &response, started)
	}()
	if blocked := check(); blocked != nil {
		blocked.Result = recovery
		return *blocked
	}
	if err := transport.Mkdir(ctx, target, safe.DestinationPath, parents, 15*time.Second); err != nil {
		return corePolicyError("mkdir", err, requestID, targetID, projectID, started)
	}
	result := map[string]any{"path": normPath, "created": true}
	response = successResponse("mkdir", result, requestID, targetID, projectID, started)
	return response
}

// Recheck the exact scope at local preparation and dispatch boundaries, never
// substitute a new endpoint or root under previous remote observations.
func (c *Core) recheckMutation(ctx context.Context, actor, tool, requestID string, target registry.Target, project registry.Project, started time.Time) *Response {
	fail := func(code, message string) *Response {
		r := errorResponse(tool, code, message, requestID, target.ID, project.ID, started)
		r.Error.NotStarted = true
		return &r
	}
	if ctx.Err() != nil {
		return fail("REQUEST_CANCELLED", "File mutation preparation cancelled; no mutation was started")
	}
	decision, scope, err := policy.AuthorizeClientWithScope(ctx, c.store, actor, target.ID, project.ID, tool)
	if err != nil {
		return fail("MUTATION_AUTHORIZATION_UNVERIFIED", "Current file mutation authorization could not be verified")
	}
	if !decision.Allowed {
		return fail(decision.Code, decision.Reason)
	}
	currentTarget, currentProject := scope.Target, scope.Project
	if policy.IsReservedInternalClientID(actor) {
		var blocked *Response
		currentTarget, currentProject, _, blocked = c.mutationContext(ctx, tool, requestID, target.ID, project.ID, tool == "write_file", started)
		if blocked != nil {
			blocked.Error.NotStarted = true
			return blocked
		}
	}
	if currentTarget.ConfigRevision() != target.ConfigRevision() || currentProject.ConfigRevision() != project.ConfigRevision() {
		return fail("MUTATION_CONFIG_CONFLICT", "Target or Project configuration changed during file mutation preparation; review and submit a new request")
	}
	if ctx.Err() != nil {
		return fail("REQUEST_CANCELLED", "File mutation preparation cancelled; no mutation was started")
	}
	return nil
}

func (c *Core) mutationContext(
	ctx context.Context,
	tool, requestID, targetID, projectID string,
	writeFileMessage bool,
	started time.Time,
) (registry.Target, registry.Project, remote.Transport, *Response) {
	gatewayEnabled, err := c.store.GetRequiredBoolSetting(ctx, "gateway_enabled")
	if err != nil {
		response := errorResponse(tool, "INTERNAL_ERROR", err.Error(), requestID, targetID, projectID, started)
		return registry.Target{}, registry.Project{}, nil, &response
	}
	if !gatewayEnabled {
		response := errorResponse(tool, "GATEWAY_DISABLED", "Gateway operations are disabled by administrator kill switch", requestID, targetID, projectID, started)
		return registry.Target{}, registry.Project{}, nil, &response
	}
	writesEnabled, err := c.boolSetting(ctx, "writes_enabled", false)
	if err != nil {
		response := errorResponse(tool, "INTERNAL_ERROR", err.Error(), requestID, targetID, projectID, started)
		return registry.Target{}, registry.Project{}, nil, &response
	}
	if !writesEnabled {
		message := "Controlled writes are disabled"
		if writeFileMessage {
			message = "Controlled writes are disabled by administrator setting"
		}
		response := errorResponse(tool, "WRITES_DISABLED", message, requestID, targetID, projectID, started)
		return registry.Target{}, registry.Project{}, nil, &response
	}

	target, project, err := c.projectContext(ctx, targetID, projectID, false)
	if err != nil {
		response := corePolicyError(tool, err, requestID, targetID, projectID, started)
		return registry.Target{}, registry.Project{}, nil, &response
	}
	read := project.Read
	write := project.Write
	if err := policy.CheckCapability(policy.CapabilityState{Read: &read, Write: &write}, "write"); err != nil {
		response := corePolicyError(tool, err, requestID, targetID, projectID, started)
		return registry.Target{}, registry.Project{}, nil, &response
	}
	transport, err := remote.Required(c.remote)
	if err != nil {
		response := errorResponse(tool, "INTERNAL_ERROR", err.Error(), requestID, targetID, projectID, started)
		return registry.Target{}, registry.Project{}, nil, &response
	}
	return target, project, transport, nil
}

func (c *Core) canonicalProjectRoot(
	ctx context.Context,
	transport remote.Transport,
	target registry.Target,
	project registry.Project,
) (string, error) {
	canonical, err := transport.ResolveCanonicalPath(ctx, target, project.Root, 10*time.Second)
	if err != nil {
		return "", err
	}
	if err := policy.ValidateCanonicalPath(canonical, project.Root, target.Platform); err != nil {
		return "", err
	}
	return canonical, nil
}

func (c *Core) prepareMutationDestination(
	ctx context.Context,
	transport remote.Transport,
	target registry.Target,
	project registry.Project,
	normPath string,
	allowMissingParents bool,
	check func() *Response,
) (string, remote.SafeDestination, remote.PathProbe, error, *Response) {
	rootCanonical, err := c.canonicalProjectRoot(ctx, transport, target, project)
	if err != nil {
		return "", remote.SafeDestination{}, remote.PathProbe{}, err, nil
	}
	if blocked := check(); blocked != nil {
		return "", remote.SafeDestination{}, remote.PathProbe{}, nil, blocked
	}
	candidate := joinRemotePath(rootCanonical, normPath, target.Platform)
	safe, err := transport.ResolveSafeDestination(
		ctx, target, rootCanonical, candidate, allowMissingParents, 10*time.Second,
	)
	if err != nil {
		return "", remote.SafeDestination{}, remote.PathProbe{}, err, nil
	}
	if blocked := check(); blocked != nil {
		return "", remote.SafeDestination{}, remote.PathProbe{}, nil, blocked
	}
	probe, err := transport.ProbePath(ctx, target, safe.DestinationPath, 10*time.Second)
	if err != nil {
		return "", remote.SafeDestination{}, remote.PathProbe{}, err, nil
	}
	if blocked := check(); blocked != nil {
		return "", remote.SafeDestination{}, remote.PathProbe{}, nil, blocked
	}
	return rootCanonical, safe, probe, nil, nil
}

func (c *Core) auditMutationRequired(
	ctx context.Context,
	actor, requestID, action, targetID, projectID string,
	detail map[string]any,
	duration int64,
) error {
	if requestID != "" {
		detail = cloneDetail(detail)
		detail["request_id"] = requestID
	}
	raw, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	target := targetID
	project := projectID
	if err := c.store.RecordActivity(ctx, registry.Activity{
		Actor:      nonEmpty(actor, "mcp-local"),
		Action:     action,
		TargetID:   &target,
		ProjectID:  &project,
		DurationMS: &duration,
		Success:    true,
		Detail:     string(raw),
	}); err != nil {
		return err
	}
	return nil
}

// A durable intent is not proof of dispatch. Preserve explicit pre-dispatch
// denial separately from uncertain remote outcomes. Only local audit is detached.
func (c *Core) finishPublicationAudit(ctx context.Context, actor, auditID, action, targetID, projectID string, recovery map[string]any, transferred int64, response *Response, started time.Time) {
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	detail := cloneDetail(recovery)
	code := ""
	notStarted := response.Error != nil && response.Error.NotStarted
	if response.OK {
		if result, ok := response.Result.(map[string]any); ok {
			detail = cloneDetail(result)
		}
	} else {
		transferred = 0
		detail["operation_state"] = "unknown"
		if notStarted {
			detail["operation_state"] = "not_started"
		}
		code = "INTERNAL_ERROR"
		if response.Error != nil {
			code = response.Error.Code
		}
	}
	if err := c.recordMutationOutcome(auditCtx, actor, auditID, action, targetID, projectID, response.OK, code, transferred, detail, durationMS(started)); err != nil {
		result := cloneDetail(recovery)
		if prior, ok := response.Result.(map[string]any); ok {
			result = cloneDetail(prior)
		}
		if code != "" {
			result["operation_error_code"] = code
		}
		message := "File mutation outcome audit could not be persisted; verify current state before repeating"
		if notStarted {
			result["operation_state"] = "not_started"
			message = "File mutation was not started; terminal audit could not be persisted"
		}
		*response = errorResponseWithResult(response.Tool, "AUDIT_UNAVAILABLE", message, result, response.RequestID, targetID, projectID, started)
		response.Error.NotStarted = notStarted
	}
	response.DurationMS = durationMS(started)
}

func (c *Core) auditMutationBestEffort(
	ctx context.Context,
	actor, requestID, action, targetID, projectID string,
	success bool,
	errorCode string,
	bytesTransferred int64,
	detail map[string]any,
	duration int64,
) {
	_ = c.recordMutationOutcome(ctx, actor, requestID, action, targetID, projectID, success, errorCode, bytesTransferred, detail, duration)
}

func (c *Core) recordMutationOutcome(
	ctx context.Context,
	actor, requestID, action, targetID, projectID string,
	success bool,
	errorCode string,
	bytesTransferred int64,
	detail map[string]any,
	duration int64,
) error {
	if requestID != "" {
		detail = cloneDetail(detail)
		detail["request_id"] = requestID
	}
	raw, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	target := targetID
	project := projectID
	var code *string
	if errorCode != "" {
		value := errorCode
		code = &value
	}
	var bytes *int64
	if bytesTransferred > 0 {
		value := bytesTransferred
		bytes = &value
	}
	return c.store.RecordActivity(ctx, registry.Activity{
		Actor:            nonEmpty(actor, "mcp-local"),
		Action:           action,
		TargetID:         &target,
		ProjectID:        &project,
		DurationMS:       &duration,
		Success:          success,
		ErrorCode:        code,
		BytesTransferred: bytes,
		Detail:           string(raw),
	})
}

func cloneDetail(detail map[string]any) map[string]any {
	out := make(map[string]any, len(detail)+1)
	for key, value := range detail {
		out[key] = value
	}
	return out
}

// Match only legacy and current managed names, never every file ending .bak.
var mutationBackupName = regexp.MustCompile(`^\d{8}_\d{6}(\.\d{9})?_[0-9a-fA-F]{12}(_[A-Z2-7]+)?\.bak$`)

func (c *Core) backupExistingMutation(ctx context.Context, targetID, projectID, normPath, sha256Hex, content string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	for _, id := range []string{targetID, projectID} {
		valid, err := registry.ValidateStableID(id)
		if err != nil || valid != id {
			return "", fmt.Errorf("invalid recovery identity")
		}
	}
	if normalized, err := policy.ValidateWriteRelativePath(normPath); err != nil || normalized != normPath {
		return "", fmt.Errorf("invalid recovery path")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	// Keep the existing service-home layout; restrict traversal to that home
	// and operate relative to the opened, private destination directory.
	relative := filepath.Join(".local", "share", "mcp-gateway", "backups", targetID, projectID, filepath.FromSlash(normPath))
	dir, err := openMutationBackupDir(home, relative)
	if err != nil {
		return "", err
	}
	defer dir.Close()
	info, err := dir.Stat(".")
	if err != nil {
		return "", err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return "", fmt.Errorf("recovery directory is not private")
	}

	// A partial file cannot be mistaken for a backup. Link publishes the
	// synchronized inode without replacing any existing path.
	name := fmt.Sprintf("%s_%s_%s", time.Now().UTC().Format("20060102_150405.000000000"), prefix(sha256Hex, 12), rand.Text())
	temporary, final := name+".partial", name+".bak"
	file, err := dir.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", err
	}
	defer dir.Remove(temporary)
	_, writeErr := file.WriteString(content)
	if writeErr != nil {
		_ = file.Close()
		return "", writeErr
	}
	if err := errors.Join(file.Sync(), file.Close()); err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := dir.Link(temporary, final); err != nil {
		return "", err
	}
	if err := dir.Remove(temporary); err != nil {
		return "", err
	}
	if err := syncMutationBackupDir(dir); err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	pruneMutationBackups(dir, final)
	return filepath.Join(home, relative, final), nil
}

// Open each component relative to an already opened parent. A linked or
// substituted directory must not redirect a recovery backup or its retention.
func openMutationBackupDir(home, relative string) (*os.Root, error) {
	dir, err := os.OpenRoot(home)
	if err != nil {
		return nil, err
	}
	for _, part := range strings.Split(relative, string(filepath.Separator)) {
		info, err := dir.Lstat(part)
		if os.IsNotExist(err) {
			if err = dir.Mkdir(part, 0700); err != nil && !os.IsExist(err) {
				_ = dir.Close()
				return nil, err
			}
			if err = syncMutationBackupDir(dir); err != nil {
				_ = dir.Close()
				return nil, err
			}
			info, err = dir.Lstat(part)
		}
		if err != nil {
			_ = dir.Close()
			return nil, err
		}
		if !info.IsDir() {
			_ = dir.Close()
			return nil, fmt.Errorf("recovery path component is not a directory")
		}
		next, err := dir.OpenRoot(part)
		_ = dir.Close()
		if err != nil {
			return nil, err
		}
		opened, err := next.Stat(".")
		if err != nil || !os.SameFile(info, opened) {
			_ = next.Close()
			return nil, fmt.Errorf("recovery directory changed during open")
		}
		dir = next
	}
	return dir, nil
}

func syncMutationBackupDir(dir *os.Root) error {
	directory, err := dir.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(directory.Sync(), directory.Close())
}

func pruneMutationBackups(dir *os.Root, preserve string) {
	directory, err := dir.Open(".")
	if err != nil {
		return
	}
	entries, err := directory.ReadDir(-1)
	_ = directory.Close()
	if err != nil {
		return
	}
	var backups []os.FileInfo
	for _, entry := range entries {
		if entry.Name() == preserve || !mutationBackupName.MatchString(entry.Name()) {
			continue
		}
		info, err := entry.Info()
		if err == nil && info.Mode().IsRegular() {
			backups = append(backups, info)
		}
	}
	sort.Slice(backups, func(i, j int) bool {
		if backups[i].ModTime().Equal(backups[j].ModTime()) {
			return backups[i].Name() < backups[j].Name()
		}
		return backups[i].ModTime().Before(backups[j].ModTime())
	})
	// Preserve the backup just created even if the host clock moved backwards.
	for i := 0; i < len(backups)-4; i++ {
		_ = dir.Remove(backups[i].Name())
	}
}

// boundedUnifiedDiff keeps the legacy whole-file replacement hunk format,
// but counts lines without materializing a slice and stops emitting at the
// exact byte budget. Inputs from the file tools are text; don't split a rune.
func boundedUnifiedDiff(name, before, after string, maxBytes int) (string, bool) {
	if before == after {
		return "", false
	}
	if maxBytes <= 0 {
		return "", true
	}
	lineCount := func(text string) int {
		n := strings.Count(text, "\n")
		if text != "" && !strings.HasSuffix(text, "\n") {
			n++
		}
		return n
	}
	var builder strings.Builder
	builder.Grow(min(maxBytes, len(before)+len(after)+64))
	appendPart := func(part string) bool {
		remaining := maxBytes - builder.Len()
		if len(part) <= remaining {
			builder.WriteString(part)
			return true
		}
		// part is valid text, so step back to the start of a cut rune.
		end := remaining
		for end > 0 && !utf8.RuneStart(part[end]) {
			end--
		}
		builder.WriteString(part[:end])
		return false
	}
	oldCount, newCount := lineCount(before), lineCount(after)
	for _, part := range []string{"--- a/", name, "\n+++ b/", name, "\n@@ -", unifiedRange(1, oldCount, oldCount == 0), " +", unifiedRange(1, newCount, newCount == 0), " @@\n"} {
		if !appendPart(part) {
			return builder.String(), true
		}
	}
	for _, section := range []struct{ text, prefix string }{{before, "-"}, {after, "+"}} {
		for line := range strings.SplitAfterSeq(section.text, "\n") {
			if line == "" {
				continue
			}
			if !appendPart(section.prefix) || !appendPart(line) || (!strings.HasSuffix(line, "\n") && !appendPart("\n")) {
				return builder.String(), true
			}
		}
	}
	return builder.String(), false
}

func unifiedRange(start, count int, empty bool) string {
	if empty {
		return "0,0"
	}
	if count == 1 {
		return fmt.Sprintf("%d", start)
	}
	return fmt.Sprintf("%d,%d", start, count)
}

func nullableString(value *string) any {
	if value == nil {
		return nil
	}
	return *value
}

func prefix(value string, n int) string {
	if len(value) <= n {
		return value
	}
	return value[:n]
}
