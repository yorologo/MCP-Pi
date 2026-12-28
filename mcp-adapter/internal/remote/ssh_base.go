package remote

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"mcp-gateway-adapter/internal/discovery"
	"mcp-gateway-adapter/internal/processcapture"
	"mcp-gateway-adapter/internal/registry"
)

const (
	defaultTimeout   = 30 * time.Second
	defaultMaxOutput = CommandOutputHardLimit
	// Preserve the historical per-stream execution budget on ARMv6.
	CommandOutputHardLimit = 256 * 1024
	defaultIdentityRel     = ".ssh/mcp_gateway_ed25519"
)

type targetDiscoverer interface {
	FindMovedTarget(ctx context.Context, target discovery.TargetConfig) (*discovery.DiscoveryResult, error)
}

type SSHTransport struct {
	SSHBinary      string
	IdentityFile   string
	MaxOutputBytes int
	DefaultTimeout time.Duration
	Store          *registry.Store
	Discovery      targetDiscoverer
}

func NewSSHTransport() *SSHTransport {
	identity := strings.TrimSpace(os.Getenv("MCP_GATEWAY_SSH_IDENTITY_FILE"))
	if identity == "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			identity = filepath.Join(home, defaultIdentityRel)
		} else {
			identity = "~/.ssh/mcp_gateway_ed25519"
		}
	}
	return &SSHTransport{
		SSHBinary:      "ssh",
		IdentityFile:   identity,
		MaxOutputBytes: defaultMaxOutput,
		DefaultTimeout: defaultTimeout,
	}
}

func NewSSHTransportWithRecovery(store *registry.Store, targetDiscovery *discovery.TargetDiscovery) *SSHTransport {
	transport := NewSSHTransport()
	transport.Store = store
	transport.Discovery = targetDiscovery
	return transport
}

func classifySSHFailure(stderr string) (bool, string) {
	message := strings.ToLower(stderr)
	for _, pattern := range []string{"permission denied", "authentication failed", "too many authentication failures"} {
		if strings.Contains(message, pattern) {
			return false, "AUTH_FAILURE"
		}
	}
	for _, line := range strings.Split(message, "\n") {
		line = strings.TrimSpace(line)
		if line == "host key verification failed." || line == "warning: remote host identification has changed!" {
			return true, "ENDPOINT_IDENTITY_MISMATCH"
		}
		if strings.HasPrefix(line, "ssh: could not resolve hostname ") {
			return true, "NETWORK_CONNECTIVITY_ERROR"
		}
		if !strings.HasPrefix(line, "ssh: connect to host ") {
			continue
		}
		for _, suffix := range []string{": connection refused", ": connection timed out", ": no route to host", ": network is unreachable", ": host is down", ": operation timed out"} {
			if strings.HasSuffix(line, suffix) {
				return true, "NETWORK_CONNECTIVITY_ERROR"
			}
		}
	}
	return false, "OTHER_ERROR"
}

// commandTimeout resolves the same requested/default timeout for individual
// commands and composite observations.
func (s *SSHTransport) commandTimeout(timeout time.Duration) time.Duration {
	if timeout > 0 {
		return timeout
	}
	if s.DefaultTimeout > 0 {
		return s.DefaultTimeout
	}
	return defaultTimeout
}

func (s *SSHTransport) RunCommand(
	ctx context.Context,
	target registry.Target,
	command string,
	options CommandOptions,
) (CommandResult, error) {
	return s.runCommand(ctx, target, command, options, true)
}

func (s *SSHTransport) runCommand(
	ctx context.Context,
	target registry.Target,
	command string,
	options CommandOptions,
	allowRecovery bool,
) (CommandResult, error) {
	if target.Platform == registry.AndroidADBPlatform {
		return CommandResult{}, NewError("TRANSPORT_UNSUPPORTED", "Android ADB targets do not support SSH", -1)
	}
	timeout := s.commandTimeout(options.Timeout)

	sshBinary := strings.TrimSpace(s.SSHBinary)
	if sshBinary == "" {
		sshBinary = "ssh"
	}
	maxOutput := options.MaxOutputBytes
	if maxOutput <= 0 {
		maxOutput = s.MaxOutputBytes
	}
	if maxOutput <= 0 {
		maxOutput = defaultMaxOutput
	}

	fullCommand := command
	if isWindowsTarget(target) {
		if strings.TrimSpace(options.CWD) != "" || len(options.Env) > 0 {
			var script strings.Builder
			script.WriteString("$ErrorActionPreference='Stop';")
			if strings.TrimSpace(options.CWD) != "" {
				script.WriteString("Set-Location -LiteralPath ")
				script.WriteString(powerShellQuote(options.CWD))
				script.WriteString(";")
			}
			for k, v := range options.Env {
				if !isSafeEnvIdentifier(k) {
					continue
				}
				script.WriteString("$env:")
				script.WriteString(k)
				script.WriteString("=")
				script.WriteString(powerShellQuote(v))
				script.WriteString(";")
			}
			script.WriteString("$cmd=")
			script.WriteString(powerShellQuote(command))
			script.WriteString(";& cmd.exe /d /s /c $cmd; exit $LASTEXITCODE")
			fullCommand = buildPowerShellCommand(script.String())
		}
	} else {
		var prefixes []string
		for k, v := range options.Env {
			if isSafeEnvIdentifier(k) {
				prefixes = append(prefixes, fmt.Sprintf("export %s=%s;", k, shellQuote(v)))
			}
		}
		if strings.TrimSpace(options.CWD) != "" {
			prefixes = append(prefixes, "cd "+shellQuote(options.CWD)+" &&")
		}
		if len(prefixes) > 0 {
			fullCommand = strings.Join(prefixes, " ") + " " + command
		}
	}

	args, err := s.buildSSHArgs(target, timeout)
	if err != nil {
		return CommandResult{}, err
	}
	// OpenSSH -E directs client diagnostics to a private file, not remote
	// stderr. Never infer that a command did not execute from remote text.
	var clientLog *os.File
	if s.Store != nil && s.Discovery != nil {
		clientLog, err = os.CreateTemp("", "mcp-ssh-client-*")
		if err != nil {
			return CommandResult{}, NewError("SSH_FAILED", "Unable to isolate SSH client diagnostics", -1)
		}
		defer os.Remove(clientLog.Name())
		defer clientLog.Close()
		args = append([]string{"-E", clientLog.Name(), "-o", "LogLevel=ERROR"}, args...)
	}
	args = append(args, fullCommand)

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, sshBinary, args...)

	var stdout, stderr processcapture.Buffer
	stdout.Limit = maxOutput
	stderr.Limit = maxOutput

	started := time.Now()
	err = processcapture.Run(runCtx, cmd, options.Stdin, &stdout, &stderr)
	duration := time.Since(started).Milliseconds()

	if ctxErr := sshContextError(runCtx, timeout); ctxErr != nil {
		return CommandResult{}, ctxErr
	}

	remoteOutput := len(stdout.Bytes()) != 0 || len(stderr.Bytes()) != 0
	var clientDiagnostic string
	if clientLog != nil {
		const maxClientLog = 64 * 1024
		data, readErr := io.ReadAll(io.LimitReader(clientLog, maxClientLog+1))
		if readErr == nil && len(data) <= maxClientLog {
			clientDiagnostic = validUTF8(data)
		}
		// Preserve the existing bounded diagnostic envelope even on errors.
		if len(data) > maxClientLog {
			data = data[:maxClientLog]
		}
		if len(data) > 0 {
			if len(stderr.Bytes()) > 0 {
				_, _ = stderr.Write([]byte("\n"))
			}
			_, _ = stderr.Write(data)
		}
	}
	if err == nil && options.RequireUTF8Output && !utf8.Valid(stdout.Bytes()) {
		return CommandResult{}, NewError("SSH_FAILED", "Remote identity output is not valid UTF-8", 0)
	}
	result := CommandResult{
		ExitCode:        0,
		Stdout:          validUTF8(stdout.Bytes()),
		Stderr:          validUTF8(stderr.Bytes()),
		DurationMS:      duration,
		StdoutTruncated: stdout.Truncated,
		StderrTruncated: stderr.Truncated,
	}
	if err == nil {
		return result, nil
	}

	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		result.ExitCode = exitErr.ExitCode()
		if allowRecovery && result.ExitCode == 255 && !remoteOutput && runCtx.Err() == nil {
			if shouldRecover, reason := classifySSHFailure(clientDiagnostic); shouldRecover {
				recovered, recoveryErr, handled := s.attemptRecovery(runCtx, target, command, options, reason)
				if ctxErr := sshContextError(runCtx, timeout); ctxErr != nil {
					return CommandResult{}, ctxErr
				}
				result.DurationMS = time.Since(started).Milliseconds()
				if handled {
					if recoveryErr == nil {
						recovered.DurationMS = result.DurationMS
					}
					return recovered, recoveryErr
				}
			}
		}
		return result, nil
	}
	return CommandResult{}, NewError(
		"SSH_FAILED",
		fmt.Sprintf("Failed to invoke ssh binary '%s': %v", sshBinary, err),
		-1,
	)
}

func sshContextError(ctx context.Context, timeout time.Duration) error {
	switch ctx.Err() {
	case context.Canceled:
		return NewError("SSH_CANCELLED", "SSH execution cancelled; remote completion is not verified", -1)
	case context.DeadlineExceeded:
		return NewError("SSH_TIMEOUT", fmt.Sprintf("SSH command timed out after %s", timeout), -1)
	default:
		return nil
	}
}

func recoveryContextChanged() error {
	return NewError("SSH_RECOVERY_CONTEXT_CHANGED", "Target SSH security context changed. No automatic retry was made; review current access.", -1)
}

func (s *SSHTransport) attemptRecovery(
	ctx context.Context,
	target registry.Target,
	command string,
	options CommandOptions,
	triggerReason string,
) (CommandResult, error, bool) {
	if s.Store == nil || s.Discovery == nil || strings.TrimSpace(target.ID) == "" {
		return CommandResult{}, nil, false
	}

	expectedContext := options.RecoveryTargetRevision
	if expectedContext == "" {
		expectedContext = target.SSHRecoveryRevision()
	}
	checkContext := func() (registry.Target, error) {
		current, err := s.Store.GetTargetRecord(ctx, target.ID, false)
		if registry.ErrorCode(err) == "TARGET_DISABLED" || registry.ErrorCode(err) == "UNKNOWN_TARGET" ||
			(err == nil && current.SSHRecoveryRevision() != expectedContext) {
			return registry.Target{}, recoveryContextChanged()
		}
		if err != nil {
			return registry.Target{}, NewError("SSH_RECOVERY_FAILED", "Target configuration could not be verified safely", -1)
		}
		return current, nil
	}
	if _, err := checkContext(); err != nil {
		return CommandResult{}, err, true
	}

	found, err := s.Discovery.FindMovedTarget(ctx, discovery.TargetConfig{
		ID:       target.ID,
		Host:     target.Host,
		Port:     target.Port,
		SSHAlias: target.SSHAlias,
		User:     target.User,
		Platform: target.Platform,
		Enabled:  target.Enabled,
	})
	if ctx.Err() != nil || err != nil || found == nil || found.Status != "IDENTITY_MATCH" || strings.TrimSpace(found.NewHost) == "" {
		return CommandResult{}, nil, false
	}
	newPort := found.NewPort
	if newPort <= 0 {
		newPort = target.Port
	}
	if found.NewHost == target.Host && newPort == target.Port {
		return CommandResult{}, nil, false
	}

	targetID := target.ID
	duration := int64(found.DurationMs)
	detailBytes, _ := json.Marshal(map[string]any{
		"old_endpoint":      fmt.Sprintf("%s:%d", target.Host, target.Port),
		"new_endpoint":      fmt.Sprintf("%s:%d", found.NewHost, newPort),
		"discovery_method":  found.Method,
		"trigger_reason":    triggerReason,
		"identity_verified": true,
		"host_fingerprint":  found.Fingerprint,
	})
	activity := registry.Activity{
		Actor:      "system",
		Action:     "target_endpoint_recovered",
		TargetID:   &targetID,
		DurationMS: &duration,
		Success:    true,
		Detail:     string(detailBytes),
	}
	updateErr := s.Store.UpdateTargetEndpointAudited(
		ctx,
		target.ID,
		target.Host,
		target.Port,
		expectedContext,
		found.NewHost,
		newPort,
		activity,
	)
	if registry.ErrorCode(updateErr) == "TARGET_ENDPOINT_CONTEXT_CHANGED" {
		return CommandResult{}, recoveryContextChanged(), true
	}
	// Even when the endpoint CAS succeeded, do not retry using a stale
	// configured context. Also allow another recovery to have moved the
	// identical context to the verified endpoint without claiming a new audit.
	current, contextErr := checkContext()
	if contextErr != nil {
		return CommandResult{}, contextErr, true
	}
	if current.Host != found.NewHost || current.Port != newPort {
		message := "Verified Target endpoint changed again before retry; review current endpoint."
		if updateErr != nil {
			message = fmt.Sprintf("verified Target endpoint could not be persisted safely: %v", updateErr)
		}
		return CommandResult{}, NewError("SSH_RECOVERY_FAILED", message, -1), true
	}

	if ctx.Err() != nil {
		return CommandResult{}, nil, false
	}
	receipt := &RecoveredEndpoint{Host: found.NewHost, Port: newPort}
	if options.RecoveryRequiresNewAdmission {
		return CommandResult{RecoveredEndpoint: receipt}, NewError("SSH_RECOVERY_REAUTH_REQUIRED", "Verified Target endpoint recovered. No automatic retry was made; submit a fresh authorized request to verify the current boot.", -1), true
	}
	target.Host = found.NewHost
	target.Port = newPort
	result, retryErr := s.runCommand(ctx, target, command, options, false)
	result.RecoveredEndpoint = receipt
	return result, retryErr, true
}

func (s *SSHTransport) buildSSHArgs(target registry.Target, timeout time.Duration) ([]string, error) {
	host := strings.TrimSpace(target.Host)
	alias := strings.TrimSpace(target.SSHAlias)
	user := strings.TrimSpace(target.User)
	destination := alias
	if destination == "" {
		destination = host
	}
	if destination == "" {
		return nil, NewError("SSH_FAILED", "Target has no SSH host or alias configured", -1)
	}
	if user == "" {
		return nil, NewError("SSH_FAILED", "Target has no SSH user configured", -1)
	}

	totalSeconds := int(timeout / time.Second)
	connectSeconds := totalSeconds
	if connectSeconds < 1 {
		connectSeconds = 1
	}
	if connectSeconds > 10 {
		connectSeconds = 10
	}
	// Leave a small process-level margin on normal Target probes so OpenSSH can
	// report a connection timeout (exit 255) before the whole remote command
	// deadline fires. Short sub-5s operations retain their existing budget.
	if totalSeconds >= 5 && connectSeconds >= totalSeconds {
		connectSeconds = totalSeconds - 1
	}

	identity := strings.TrimSpace(s.IdentityFile)
	if identity == "" {
		identity = NewSSHTransport().IdentityFile
	}

	args := []string{
		"-o", "BatchMode=yes",
		"-o", fmt.Sprintf("ConnectTimeout=%d", connectSeconds),
		"-o", "StrictHostKeyChecking=yes",
		"-o", "IdentitiesOnly=yes",
		"-o", "IdentityFile=" + identity,
		"-o", "User=" + user,
	}
	if host != "" {
		args = append(args, "-o", "HostName="+host)
	}
	port := target.Port
	if port <= 0 {
		port = 22
	}
	args = append(args, "-o", fmt.Sprintf("Port=%d", port))
	if strings.TrimSpace(target.ID) != "" {
		args = append(args, "-o", "HostKeyAlias="+target.ID)
	}
	args = append(args, "--", destination)
	return args, nil
}

func isWindowsTarget(target registry.Target) bool {
	return strings.EqualFold(strings.TrimSpace(target.Platform), "windows")
}

func powerShellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

func buildPowerShellCommand(script string) string {
	runes := utf16.Encode([]rune(script))
	raw := make([]byte, len(runes)*2)
	for i, r := range runes {
		raw[i*2] = byte(r)
		raw[i*2+1] = byte(r >> 8)
	}
	return "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand " + base64.StdEncoding.EncodeToString(raw)
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}

func validUTF8(value []byte) string {
	if utf8.Valid(value) {
		return string(value)
	}
	return strings.ToValidUTF8(string(value), "�")
}

func nonEmptyRemote(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return strings.TrimSpace(value)
}

func isSafeEnvIdentifier(key string) bool {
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

var _ Transport = (*SSHTransport)(nil)
