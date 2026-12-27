package discovery

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"mcp-gateway-adapter/internal/processcapture"
)

// TargetConfig represents the minimal target information needed for discovery.
type TargetConfig struct {
	ID       string `json:"id"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	SSHAlias string `json:"ssh_alias,omitempty"`
	User     string `json:"user,omitempty"`
	Platform string `json:"platform,omitempty"`
	Enabled  bool   `json:"enabled"`
}

// HostKeyEntry represents a parsed line from known_hosts or ssh-keyscan output.
type HostKeyEntry struct {
	Patterns    []string `json:"patterns"`
	KeyType     string   `json:"key_type"`
	KeyB64      string   `json:"key_b64"`
	RawKey      []byte   `json:"-"`
	Fingerprint string   `json:"fingerprint"`
	Marker      string   `json:"marker,omitempty"`
}

// KeyInfo holds the public metadata for a key.
type KeyInfo struct {
	KeyType     string `json:"key_type"`
	Fingerprint string `json:"fingerprint"`
}

// TargetIdentityResult represents the inspection status of a target's SSH identity.
type TargetIdentityResult struct {
	Status       string    `json:"status"` // NOT_CHECKED, TRUSTED, UNTRUSTED, CHANGED, UNAVAILABLE
	TargetID     string    `json:"target_id"`
	Endpoint     string    `json:"endpoint"`
	TrustedKeys  []KeyInfo `json:"trusted_keys"`
	PresentedKey *KeyInfo  `json:"presented_key"`
	PinRevision  string    `json:"pin_revision"`
}

// DiscoveryResult represents the result of network target discovery.
type DiscoveryResult struct {
	Status       string `json:"status"` // IDENTITY_MATCH, TARGET_NOT_FOUND, AMBIGUOUS_TARGET_IDENTITY, ERROR
	NewHost      string `json:"new_host,omitempty"`
	NewPort      int    `json:"new_port,omitempty"`
	Method       string `json:"method,omitempty"`
	DurationMs   int    `json:"duration_ms"`
	Fingerprint  string `json:"fingerprint,omitempty"`
	CandidateKey string `json:"candidate_key,omitempty"`
	Error        string `json:"error,omitempty"`
}

// ComputeSHA256Fingerprint generates the standard OpenSSH SHA256 base64 fingerprint without padding.
func ComputeSHA256Fingerprint(rawKey []byte) string {
	digest := sha256.Sum256(rawKey)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(digest[:])
}

// ValidSHA256Fingerprint accepts only the canonical unpadded OpenSSH form.
// Malformed confirmations must not dispatch a network scan.
func ValidSHA256Fingerprint(value string) bool {
	encoded, ok := strings.CutPrefix(value, "SHA256:")
	if !ok || len(encoded) != base64.RawStdEncoding.EncodedLen(sha256.Size) {
		return false
	}
	raw, err := base64.RawStdEncoding.Strict().DecodeString(encoded)
	return err == nil && len(raw) == sha256.Size && base64.RawStdEncoding.EncodeToString(raw) == encoded
}

// ParseKnownHostsLine parses a known_hosts formatted line.
func ParseKnownHostsLine(line string) *HostKeyEntry {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return nil
	}

	parts := strings.Fields(line)
	if len(parts) < 3 {
		return nil
	}

	idx := 0
	marker := ""
	if strings.HasPrefix(parts[0], "@") {
		marker = parts[0]
		idx++
		if len(parts) < idx+3 {
			return nil
		}
	}

	hostPattern := parts[idx]
	keyType := parts[idx+1]
	keyB64 := parts[idx+2]

	rawKey, err := base64.StdEncoding.DecodeString(keyB64)
	if err != nil {
		return nil
	}

	patterns := strings.Split(hostPattern, ",")
	for i := range patterns {
		patterns[i] = strings.TrimSpace(patterns[i])
	}

	return &HostKeyEntry{
		Patterns:    patterns,
		KeyType:     keyType,
		KeyB64:      keyB64,
		RawKey:      rawKey,
		Fingerprint: ComputeSHA256Fingerprint(rawKey),
		Marker:      marker,
	}
}

// TargetDiscovery manages host-key pinning and target discovery.
const (
	defaultDiscoveryCooldown = 10 * time.Second
	defaultDiscoveryTimeout  = 15 * time.Second
	maxDiscoveryIPv4Hosts    = 2048
	maxKeyscanStdout         = 64 * 1024
	maxKeyscanStderr         = 16 * 1024
	maxSubnetKeyscanStdout   = 512 * 1024
	maxSubnetKeyscanStderr   = 128 * 1024
)

type TargetDiscovery struct {
	KnownHostsPath string
	Cooldown       time.Duration
	mu             sync.Mutex
	khMu           sync.Mutex
	lastAttempt    map[string]time.Time
	lastResult     map[string]DiscoveryResult
}

// NewTargetDiscovery initializes a TargetDiscovery with the specified known_hosts path.
func NewTargetDiscovery(knownHostsPath string) *TargetDiscovery {
	if knownHostsPath == "" {
		home, err := os.UserHomeDir()
		if err == nil {
			defaultPath := filepath.Join(home, ".ssh", "known_hosts")
			knownHostsPath = defaultPath
		} else {
			knownHostsPath = "/home/mcp-gateway/.ssh/known_hosts"
		}
	}
	return &TargetDiscovery{
		KnownHostsPath: knownHostsPath,
		Cooldown:       defaultDiscoveryCooldown,
		lastAttempt:    make(map[string]time.Time),
		lastResult:     make(map[string]DiscoveryResult),
	}
}

func validateKnownHostsName(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || strings.ContainsAny(value, " \t\r\n,") || strings.HasPrefix(value, "@") {
		return "", errors.New("invalid Target ID or SSH alias for known_hosts")
	}
	return value, nil
}

var errNoHostKeys = errors.New("the Target returned no host keys")

var errMarkedKnownHostsRule = errors.New("Target has a marked known_hosts rule; direct pin management requires operator review")

// ErrPinRevisionChanged means the exact local pin set reviewed by the operator is stale.
var ErrPinRevisionChanged = errors.New("Pinned SSH identities changed since inspection. Check the host identity again before retrying.")

// GetCanonicalKeys returns the direct pinned host keys matching targetID or alias from known_hosts.
func (d *TargetDiscovery) GetCanonicalKeys(targetID, alias string) ([]*HostKeyEntry, error) {
	d.khMu.Lock()
	defer d.khMu.Unlock()
	return d.getCanonicalKeysLocked(targetID, alias)
}

func (d *TargetDiscovery) getCanonicalKeysLocked(targetID, alias string) ([]*HostKeyEntry, error) {
	if _, err := os.Stat(d.KnownHostsPath); os.IsNotExist(err) {
		return nil, nil
	}

	f, err := os.Open(d.KnownHostsPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	searchNames := map[string]bool{targetID: true}
	if alias != "" {
		searchNames[alias] = true
	}

	var matches []*HostKeyEntry
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		entry := ParseKnownHostsLine(scanner.Text())
		if entry == nil {
			continue
		}
		for _, p := range entry.Patterns {
			if searchNames[p] {
				if entry.Marker != "" {
					return nil, errMarkedKnownHostsRule
				}
				matches = append(matches, entry)
				break
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return matches, nil
}

// pinRevision binds only the direct matching rules, including all names
// on shared lines because a rewrite can remove the Target/alias from them.
// Record length framing and order make the digest unambiguous.
func pinRevision(targetID, alias string, trusted []*HostKeyEntry) string {
	h := sha256.New()
	field := func(value string) { fmt.Fprintf(h, "%d:%s", len(value), value) }
	field("mcp-ssh-pins-v1")
	field(targetID)
	field(alias)
	field(strconv.Itoa(len(trusted)))
	for _, key := range trusted {
		field(strconv.Itoa(len(key.Patterns)))
		for _, pattern := range key.Patterns {
			field(pattern)
		}
		field(key.KeyType)
		field(key.Fingerprint)
		field(key.Marker)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func validPinRevision(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func preferredKey(keys []*HostKeyEntry) *HostKeyEntry {
	if len(keys) == 0 {
		return nil
	}
	priority := map[string]int{
		"ssh-ed25519":         0,
		"ecdsa-sha2-nistp256": 1,
		"ecdsa-sha2-nistp384": 2,
		"ecdsa-sha2-nistp521": 3,
		"ssh-rsa":             4,
	}
	sorted := make([]*HostKeyEntry, len(keys))
	copy(sorted, keys)
	sort.Slice(sorted, func(i, j int) bool {
		pI, okI := priority[sorted[i].KeyType]
		if !okI {
			pI = 99
		}
		pJ, okJ := priority[sorted[j].KeyType]
		if !okJ {
			pJ = 99
		}
		return pI < pJ
	})
	return sorted[0]
}

// GetRemoteHostKeys queries remote SSH host keys using ssh-keyscan.
func (d *TargetDiscovery) GetRemoteHostKeys(host string, port int, timeout time.Duration) ([]*HostKeyEntry, error) {
	return d.getRemoteHostKeys(context.Background(), host, port, timeout)
}

func (d *TargetDiscovery) getRemoteHostKeys(parent context.Context, host string, port int, timeout time.Duration) ([]*HostKeyEntry, error) {
	return d.scanHostKeys(parent, host, port, timeout, maxKeyscanStdout, maxKeyscanStderr)
}

func (d *TargetDiscovery) scanHostKeys(parent context.Context, host string, port int, timeout time.Duration, stdoutLimit, stderrLimit int) ([]*HostKeyEntry, error) {
	if port <= 0 {
		port = 22
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}

	ctx, cancel := context.WithTimeout(parent, timeout+1*time.Second)
	defer cancel()

	cmd := exec.CommandContext(
		ctx,
		"ssh-keyscan",
		"-p", strconv.Itoa(port),
		"-t", "ed25519,ecdsa,rsa",
		"-T", strconv.Itoa(int(timeout.Seconds())),
		host,
	)

	// Bound the complete transcript by scan scope. Abort a flood rather
	// than retain unlimited output or parse a truncated identity.
	stdout := processcapture.Buffer{Limit: stdoutLimit, OnTruncate: cancel}
	stderr := processcapture.Buffer{Limit: stderrLimit, OnTruncate: cancel}
	err := processcapture.Run(ctx, cmd, nil, &stdout, &stderr)
	if stdout.Truncated || stderr.Truncated {
		return nil, errors.New("SSH host-key scan exceeded its output limit")
	}
	out := stdout.Bytes()
	if ctx.Err() != nil {
		return nil, fmt.Errorf("SSH host-key scan did not complete: %w", ctx.Err())
	}
	if err != nil {
		// ssh-keyscan exits 1 when no keys were obtained. Only a no-output
		// no-result exit is treated as absence; any partial output is unusable.
		var exit *exec.ExitError
		if len(out) == 0 && errors.As(err, &exit) && exit.ExitCode() == 1 {
			return nil, errNoHostKeys
		}
		return nil, fmt.Errorf("SSH host-key scan failed: %w", err)
	}
	var keys []*HostKeyEntry
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		entry := ParseKnownHostsLine(line)
		if entry == nil || entry.Marker != "" {
			return nil, errors.New("SSH host-key scan returned an invalid record")
		}
		keys = append(keys, entry)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("SSH host-key scan output incomplete: %w", err)
	}
	if len(keys) == 0 {
		return nil, errNoHostKeys
	}
	return keys, nil
}

// InspectPinnedIdentity reads only local pins. NOT_CHECKED never asserts
// that the configured endpoint currently presents one of those keys.
func (d *TargetDiscovery) InspectPinnedIdentity(target TargetConfig) (*TargetIdentityResult, error) {
	targetID, err := validateKnownHostsName(target.ID)
	if err != nil {
		return nil, err
	}
	var alias string
	if target.SSHAlias != "" {
		alias, err = validateKnownHostsName(target.SSHAlias)
		if err != nil {
			return nil, err
		}
	}

	host := strings.TrimSpace(target.Host)
	port := target.Port
	if port <= 0 {
		port = 22
	}
	if host == "" || port > 65535 {
		return nil, errors.New("target endpoint is incomplete or invalid")
	}

	trusted, err := d.GetCanonicalKeys(targetID, alias)
	if err != nil {
		return nil, err
	}
	var trustedPub []KeyInfo
	for _, k := range trusted {
		trustedPub = append(trustedPub, KeyInfo{KeyType: k.KeyType, Fingerprint: k.Fingerprint})
	}
	return &TargetIdentityResult{
		Status: "NOT_CHECKED", TargetID: targetID,
		Endpoint: fmt.Sprintf("%s:%d", host, port), TrustedKeys: trustedPub, PinRevision: pinRevision(targetID, alias, trusted),
	}, nil
}

// InspectTargetIdentity explicitly inspects local pins and a fresh presented key.
func (d *TargetDiscovery) InspectTargetIdentity(target TargetConfig) (*TargetIdentityResult, error) {
	return d.InspectTargetIdentityContext(context.Background(), target)
}

func (d *TargetDiscovery) InspectTargetIdentityContext(ctx context.Context, target TargetConfig) (*TargetIdentityResult, error) {
	result, err := d.InspectPinnedIdentity(target)
	if err != nil {
		return nil, err
	}
	host := strings.TrimSpace(target.Host)
	port := target.Port
	if port <= 0 {
		port = 22
	}
	presentedKeys, err := d.getRemoteHostKeys(ctx, host, port, 2*time.Second)
	if err != nil && !errors.Is(err, errNoHostKeys) {
		return nil, err
	}
	// Do not display a live comparison against pins changed during the scan.
	current, err := d.InspectPinnedIdentity(target)
	if err != nil {
		return nil, err
	}
	if current.PinRevision != result.PinRevision {
		return nil, ErrPinRevisionChanged
	}

	trustedFPMap := make(map[string]bool, len(result.TrustedKeys))
	for _, k := range result.TrustedKeys {
		trustedFPMap[k.Fingerprint] = true
	}

	var matched *HostKeyEntry
	for _, pk := range presentedKeys {
		if trustedFPMap[pk.Fingerprint] {
			matched = pk
			break
		}
	}
	presented := matched
	if presented == nil {
		presented = preferredKey(presentedKeys)
	}
	if presented != nil {
		result.PresentedKey = &KeyInfo{KeyType: presented.KeyType, Fingerprint: presented.Fingerprint}
	}

	switch {
	case len(presentedKeys) == 0:
		result.Status = "UNAVAILABLE"
	case len(result.TrustedKeys) == 0:
		result.Status = "UNTRUSTED"
	case matched != nil:
		result.Status = "TRUSTED"
	default:
		result.Status = "CHANGED"
	}
	return result, nil
}

// RewriteKnownHosts safely replaces a target's pin in known_hosts atomically.
func (d *TargetDiscovery) RewriteKnownHosts(targetID, alias, newLine string) error {
	d.khMu.Lock()
	defer d.khMu.Unlock()
	return d.rewriteKnownHostsLocked(targetID, alias, newLine, nil)
}

func (d *TargetDiscovery) rewriteKnownHostsLocked(targetID, alias, newLine string, beforePublish func() error) error {
	targetID, err := validateKnownHostsName(targetID)
	if err != nil {
		return err
	}
	names := map[string]bool{targetID: true}
	if alias != "" {
		aliasClean, err := validateKnownHostsName(alias)
		if err != nil {
			return err
		}
		names[aliasClean] = true
	}

	dir := filepath.Dir(d.KnownHostsPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}

	var kept []string
	if _, err := os.Stat(d.KnownHostsPath); err == nil {
		f, err := os.Open(d.KnownHostsPath)
		if err != nil {
			return err
		}
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			text := scanner.Text()
			parsed := ParseKnownHostsLine(text)
			if parsed != nil {
				remaining := make([]string, 0, len(parsed.Patterns))
				for _, p := range parsed.Patterns {
					if names[p] {
						if parsed.Marker != "" {
							return errors.Join(errMarkedKnownHostsRule, f.Close())
						}
					} else {
						remaining = append(remaining, p)
					}
				}
				if len(remaining) == 0 {
					continue
				}
				if len(remaining) != len(parsed.Patterns) {
					// Remove only the requested names, not the other pins on
					// the same line. Marked rules are never rewritten here.
					pattern := strings.Join(parsed.Patterns, ",")
					text = strings.Replace(text, pattern, strings.Join(remaining, ","), 1)
				}
			}
			kept = append(kept, text)
		}
		if err := errors.Join(scanner.Err(), f.Close()); err != nil {
			return fmt.Errorf("read existing known_hosts: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return err
	}

	if newLine != "" {
		kept = append(kept, strings.TrimRight(newLine, "\n"))
	}

	tmpFile, err := os.CreateTemp(dir, ".known_hosts.*")
	if err != nil {
		return err
	}
	tmpName := tmpFile.Name()
	defer os.Remove(tmpName)

	if err := os.Chmod(tmpName, 0600); err != nil {
		tmpFile.Close()
		return err
	}

	writer := bufio.NewWriter(tmpFile)
	for _, l := range kept {
		if _, err := writer.WriteString(l + "\n"); err != nil {
			tmpFile.Close()
			return err
		}
	}
	if err := writer.Flush(); err != nil {
		tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}

	if beforePublish != nil {
		if err := beforePublish(); err != nil {
			return err
		}
	}
	return os.Rename(tmpName, d.KnownHostsPath)
}

// TrustPinResult distinguishes a published local change from its verification.
// Reachability after pinning is a separate connection check.
type TrustPinResult struct {
	Written bool
}

// TrustPresentedKey pins a reviewed fingerprint only for the reviewed local
// pin revision and a still-current Target. The Admin supplies a Target
// revision check; local compare, publication and readback share khMu.
// Separate out-of-process writers are not serialized by this mutex.
func (d *TargetDiscovery) TrustPresentedKey(ctx context.Context, target TargetConfig, expectedFP string, replace bool, expectedPinRevision string, checkTarget func() error) (*TrustPinResult, error) {
	if !ValidSHA256Fingerprint(expectedFP) {
		return nil, errors.New("a reviewed SHA256 fingerprint is required")
	}
	if !validPinRevision(expectedPinRevision) || checkTarget == nil {
		return nil, errors.New("reviewed SSH pin and Target revisions are required")
	}
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return checkTarget()
	}
	if err := check(); err != nil {
		return nil, err
	}
	initial, err := d.InspectPinnedIdentity(target)
	if err != nil {
		return nil, err
	}
	if initial.PinRevision != expectedPinRevision {
		return nil, ErrPinRevisionChanged
	}

	targetID := initial.TargetID
	alias := strings.TrimSpace(target.SSHAlias)
	host := strings.TrimSpace(target.Host)
	port := target.Port
	if port <= 0 {
		port = 22
	}
	presentedKeys, err := d.getRemoteHostKeys(ctx, host, port, 2*time.Second)
	if err != nil && !errors.Is(err, errNoHostKeys) {
		return nil, err
	}
	if len(presentedKeys) == 0 {
		return nil, errors.New("the Target is unreachable or returned no host keys")
	}

	var presented *HostKeyEntry
	for _, k := range presentedKeys {
		if k.Fingerprint == expectedFP {
			presented = k
			break
		}
	}
	if presented == nil {
		return nil, errors.New("the Target no longer presents the reviewed host fingerprint")
	}

	d.khMu.Lock()
	defer d.khMu.Unlock()
	if err := check(); err != nil {
		return nil, err
	}
	trusted, err := d.getCanonicalKeysLocked(targetID, alias)
	if err != nil {
		return nil, fmt.Errorf("read pinned SSH identities: %w", err)
	}
	if pinRevision(targetID, alias, trusted) != expectedPinRevision {
		return nil, ErrPinRevisionChanged
	}
	for _, k := range trusted {
		if k.Fingerprint == expectedFP {
			if err := check(); err != nil {
				return nil, err
			}
			return &TrustPinResult{}, nil
		}
	}
	if len(trusted) > 0 && !replace {
		return nil, errors.New("a different host fingerprint is already pinned; explicit replacement is required")
	}

	beforePublish := func() error {
		current, err := d.getCanonicalKeysLocked(targetID, alias)
		if err != nil {
			return err
		}
		if pinRevision(targetID, alias, current) != expectedPinRevision {
			return ErrPinRevisionChanged
		}
		return check()
	}
	newLine := fmt.Sprintf("%s %s %s", targetID, presented.KeyType, presented.KeyB64)
	if err := d.rewriteKnownHostsLocked(targetID, alias, newLine, beforePublish); err != nil {
		return nil, err
	}

	result := &TrustPinResult{Written: true}
	verified, err := d.getCanonicalKeysLocked(targetID, alias)
	if err != nil {
		return result, fmt.Errorf("pin published but local readback failed: %w", err)
	}
	if len(verified) != 1 || !hasFingerprint(verified, expectedFP) {
		return result, errors.New("pin published but the reviewed fingerprint could not be verified locally")
	}
	if err := check(); err != nil {
		return result, err
	}
	return result, nil
}

// RemoveTrustedKey removes the local direct pin without probing the endpoint.
// Reachability is independent of whether the operator removed local trust.
func (d *TargetDiscovery) RemoveTrustedKey(targetID, alias string) error {
	return d.RewriteKnownHosts(targetID, alias, "")
}

func discoveryCacheKey(target TargetConfig) (string, error) {
	targetID, err := validateKnownHostsName(target.ID)
	if err != nil {
		return "", err
	}
	port := target.Port
	if port <= 0 {
		port = 22
	}
	return fmt.Sprintf("%s|%s:%d", targetID, strings.TrimSpace(target.Host), port), nil
}

func hasFingerprint(keys []*HostKeyEntry, fingerprint string) bool {
	for _, key := range keys {
		if key.Fingerprint == fingerprint {
			return true
		}
	}
	return false
}

func (d *TargetDiscovery) FindMovedTarget(ctx context.Context, target TargetConfig) (*DiscoveryResult, error) {
	ctx, cancel := context.WithTimeout(ctx, defaultDiscoveryTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cacheKey, err := discoveryCacheKey(target)
	if err != nil {
		return nil, err
	}

	started := time.Now()
	// Serialize scans without queuing work beyond another request's deadline.
	if !d.mu.TryLock() {
		return nil, errors.New("another Target rediscovery is in progress")
	}
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	cooldown := d.Cooldown
	if cooldown <= 0 {
		cooldown = defaultDiscoveryCooldown
	}
	if previousAt, ok := d.lastAttempt[cacheKey]; ok && time.Since(previousAt) < cooldown {
		if previous, ok := d.lastResult[cacheKey]; ok {
			// A cached endpoint is not authority to ignore a changed pin or
			// a newly installed revocation/certificate-authority rule.
			keys, err := d.GetCanonicalKeys(strings.TrimSpace(target.ID), strings.TrimSpace(target.SSHAlias))
			if err != nil {
				return nil, err
			}
			if len(keys) == 0 {
				return nil, errors.New("Target has no pinned SSH identity; safe rediscovery is unavailable")
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if previous.Status != "IDENTITY_MATCH" || hasFingerprint(keys, previous.Fingerprint) {
				cached := previous
				cached.Method = "cached:" + previous.Method
				cached.DurationMs = int(time.Since(started).Milliseconds())
				return &cached, nil
			}
		}
	}

	// A failed fresh scan must never renew an earlier successful endpoint.
	delete(d.lastResult, cacheKey)
	d.lastAttempt[cacheKey] = time.Now()
	probe := func(host string, port int, timeout time.Duration) bool { return probePort(ctx, host, port, timeout) }
	scan := func(host string, port int, timeout time.Duration) ([]*HostKeyEntry, error) {
		return d.getRemoteHostKeys(ctx, host, port, timeout)
	}
	result, err := d.findMovedTarget(ctx, target, GetKernelNeighbors(), probe, scan)
	if err != nil {
		return nil, err
	}
	if result.Status == "TARGET_NOT_FOUND" {
		// The existing bounded LAN fallback scans a CIDR, not a single
		// endpoint. Give only that internal path a larger aggregate cap.
		scanSubnet := func(subnet string, port int, timeout time.Duration) ([]*HostKeyEntry, error) {
			return d.scanHostKeys(ctx, subnet, port, timeout, maxSubnetKeyscanStdout, maxSubnetKeyscanStderr)
		}
		result, err = d.findMovedTargetSubnets(ctx, target, GetActivePrivateIPv4Subnets(target.Host), scanSubnet)
		if err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d.lastResult[cacheKey] = *result
	return result, nil
}

func (d *TargetDiscovery) findMovedTarget(
	ctx context.Context,
	target TargetConfig,
	candidates []string,
	probe func(string, int, time.Duration) bool,
	scan func(string, int, time.Duration) ([]*HostKeyEntry, error),
) (*DiscoveryResult, error) {
	started := time.Now()
	targetID, err := validateKnownHostsName(target.ID)
	if err != nil {
		return nil, err
	}
	alias := strings.TrimSpace(target.SSHAlias)
	if alias != "" {
		if _, err := validateKnownHostsName(alias); err != nil {
			return nil, err
		}
	}

	trusted, err := d.GetCanonicalKeys(targetID, alias)
	if err != nil {
		return nil, err
	}
	if len(trusted) == 0 {
		return nil, errors.New("Target has no pinned SSH identity; safe rediscovery is unavailable")
	}

	port := target.Port
	if port <= 0 {
		port = 22
	}
	if port > 65535 {
		return nil, errors.New("target SSH port is invalid")
	}

	trustedFP := make(map[string]struct{}, len(trusted))
	for _, key := range trusted {
		trustedFP[key.Fingerprint] = struct{}{}
	}

	type match struct {
		host        string
		fingerprint string
	}
	var matches []match
	seen := make(map[string]struct{}, len(candidates))
	for _, candidate := range candidates {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		candidate = strings.TrimSpace(candidate)
		if candidate == "" || candidate == strings.TrimSpace(target.Host) {
			continue
		}
		if _, exists := seen[candidate]; exists {
			continue
		}
		seen[candidate] = struct{}{}

		reachable := probe(candidate, port, 350*time.Millisecond)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !reachable {
			continue
		}
		keys, err := scan(candidate, port, time.Second)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if err != nil {
			if errors.Is(err, errNoHostKeys) && len(keys) == 0 {
				continue
			}
			return nil, fmt.Errorf("neighbor SSH identity scan incomplete: %w", err)
		}
		for _, key := range keys {
			if _, ok := trustedFP[key.Fingerprint]; ok {
				matches = append(matches, match{host: candidate, fingerprint: key.Fingerprint})
				break
			}
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	result := &DiscoveryResult{
		NewPort:    port,
		Method:     "kernel-neighbors+ssh-host-key",
		DurationMs: int(time.Since(started).Milliseconds()),
	}
	switch len(matches) {
	case 0:
		result.Status = "TARGET_NOT_FOUND"
		return result, nil
	case 1:
		result.Status = "IDENTITY_MATCH"
		result.NewHost = matches[0].host
		result.Fingerprint = matches[0].fingerprint
		return result, nil
	default:
		result.Status = "AMBIGUOUS_TARGET_IDENTITY"
		result.Error = "multiple neighboring endpoints present the pinned SSH identity"
		return result, nil
	}
}

func (d *TargetDiscovery) findMovedTargetSubnets(
	ctx context.Context,
	target TargetConfig,
	subnets []string,
	scan func(string, int, time.Duration) ([]*HostKeyEntry, error),
) (*DiscoveryResult, error) {
	started := time.Now()
	targetID, err := validateKnownHostsName(target.ID)
	if err != nil {
		return nil, err
	}
	alias := strings.TrimSpace(target.SSHAlias)
	if alias != "" {
		if _, err := validateKnownHostsName(alias); err != nil {
			return nil, err
		}
	}
	trusted, err := d.GetCanonicalKeys(targetID, alias)
	if err != nil {
		return nil, err
	}
	if len(trusted) == 0 {
		return nil, errors.New("Target has no pinned SSH identity; safe rediscovery is unavailable")
	}

	port := target.Port
	if port <= 0 {
		port = 22
	}
	if port > 65535 {
		return nil, errors.New("target SSH port is invalid")
	}

	trustedFP := make(map[string]struct{}, len(trusted))
	for _, key := range trusted {
		trustedFP[key.Fingerprint] = struct{}{}
	}

	matches := make(map[string]string)
	for _, subnet := range subnets {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		keys, err := scan(subnet, port, 2*time.Second)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if err != nil {
			if errors.Is(err, errNoHostKeys) && len(keys) == 0 {
				continue
			}
			return nil, fmt.Errorf("subnet SSH identity scan incomplete: %w", err)
		}
		for _, key := range keys {
			if _, ok := trustedFP[key.Fingerprint]; !ok {
				continue
			}
			for _, pattern := range key.Patterns {
				host := hostFromKnownHostsPattern(pattern)
				ip := net.ParseIP(host)
				if ip == nil || ip.To4() == nil || host == strings.TrimSpace(target.Host) {
					continue
				}
				matches[host] = key.Fingerprint
			}
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	result := &DiscoveryResult{
		NewPort:    port,
		Method:     "local-subnet+ssh-keyscan",
		DurationMs: int(time.Since(started).Milliseconds()),
	}
	if len(matches) == 0 {
		result.Status = "TARGET_NOT_FOUND"
		return result, nil
	}
	if len(matches) > 1 {
		result.Status = "AMBIGUOUS_TARGET_IDENTITY"
		result.Error = "multiple local endpoints present the pinned SSH identity"
		return result, nil
	}
	for host, fingerprint := range matches {
		result.Status = "IDENTITY_MATCH"
		result.NewHost = host
		result.Fingerprint = fingerprint
	}
	return result, nil
}

func hostFromKnownHostsPattern(pattern string) string {
	pattern = strings.TrimSpace(pattern)
	if strings.HasPrefix(pattern, "[") {
		if host, _, err := net.SplitHostPort(pattern); err == nil {
			return strings.Trim(host, "[]")
		}
	}
	return pattern
}

// GetActivePrivateIPv4Subnets returns directly attached RFC1918 IPv4 networks
// small enough for bounded on-demand discovery. If the stale endpoint belongs
// to one of the local networks, only that network is searched.
func GetActivePrivateIPv4Subnets(currentHost string) []string {
	currentIP := net.ParseIP(strings.TrimSpace(currentHost))
	if currentIP != nil {
		currentIP = currentIP.To4()
	}

	all := make(map[string]struct{})
	preferred := make(map[string]struct{})
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ip, network, err := net.ParseCIDR(addr.String())
			if err != nil {
				continue
			}
			ip4 := ip.To4()
			if ip4 == nil || !ip4.IsPrivate() {
				continue
			}
			ones, bits := network.Mask.Size()
			if bits != 32 || ones < 21 || ones > 32 {
				continue
			}
			hostBits := bits - ones
			hostCount := 1 << hostBits
			if hostCount > maxDiscoveryIPv4Hosts {
				continue
			}
			network.IP = ip4.Mask(network.Mask)
			cidr := network.String()
			all[cidr] = struct{}{}
			if currentIP != nil && network.Contains(currentIP) {
				preferred[cidr] = struct{}{}
			}
		}
	}

	selected := all
	if len(preferred) > 0 {
		selected = preferred
	}
	result := make([]string, 0, len(selected))
	for subnet := range selected {
		result = append(result, subnet)
	}
	sort.Strings(result)
	return result
}

// probePort checks if an IP:port is reachable via TCP with a timeout.
func probePort(ctx context.Context, ip string, port int, timeout time.Duration) bool {
	if timeout <= 0 {
		timeout = 350 * time.Millisecond
	}
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// GetKernelNeighbors reads the Linux kernel ARP cache for fast-path candidates.
func GetKernelNeighbors() []string {
	var ips []string
	f, err := os.Open("/proc/net/arp")
	if err == nil {
		defer f.Close()
		scanner := bufio.NewScanner(f)
		isHeader := true
		for scanner.Scan() {
			if isHeader {
				isHeader = false
				continue
			}
			parts := strings.Fields(scanner.Text())
			if len(parts) >= 4 {
				ip := parts[0]
				flags := parts[2]
				if flags != "0x0" && !strings.HasPrefix(ip, "0.") && !strings.HasPrefix(ip, "127.") {
					ips = append(ips, ip)
				}
			}
		}
	}
	sort.Strings(ips)
	return ips
}
