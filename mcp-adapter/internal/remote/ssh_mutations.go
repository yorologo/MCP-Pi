package remote

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"mcp-gateway-adapter/internal/policy"
	"mcp-gateway-adapter/internal/registry"
)

func parseKVLines(stdout string) (map[string]string, error) {
	frame, ok := strings.CutSuffix(stdout, "\n")
	if !ok {
		return nil, NewError("SSH_FAILED", "Incomplete path probe frame", 0)
	}
	out := make(map[string]string, 10)
	for _, line := range strings.Split(frame, "\n") {
		line = strings.TrimSuffix(line, "\r")
		key, value, ok := strings.Cut(line, "=")
		if !ok || key == "" || strings.ContainsRune(line, '\r') {
			return nil, NewError("SSH_FAILED", "Invalid path probe frame", 0)
		}
		if _, exists := out[key]; exists {
			return nil, NewError("SSH_FAILED", "Duplicate path probe field", 0)
		}
		out[key] = value
	}
	if len(out) != 10 {
		return nil, NewError("SSH_FAILED", "Invalid path probe field count", 0)
	}
	return out, nil
}

func decodeB64(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	raw, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func decodeCanonicalIdentity(value string, windows bool) (string, error) {
	if value == "" {
		return "", nil
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || base64.StdEncoding.EncodeToString(raw) != value || !validCanonicalIdentity(string(raw), windows) {
		return "", NewError("SSH_FAILED", "Invalid canonical path encoding", 0)
	}
	return string(raw), nil
}

func structuredRemoteError(result CommandResult, fallback string) error {
	for _, line := range strings.Split(result.Stdout+"\n"+result.Stderr, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "MCPERR|") {
			continue
		}
		parts := strings.SplitN(line, "|", 3)
		if len(parts) == 3 {
			return NewError(parts[1], parts[2], result.ExitCode)
		}
	}
	return NewError("SSH_FAILED", nonEmptyRemote(result.Stderr, fallback), result.ExitCode)
}

func remoteClean(p string, windows bool) string {
	if windows {
		p = strings.ReplaceAll(p, "/", `\`)
		for strings.Contains(p, `\\`) && !strings.HasPrefix(p, `\\`) {
			p = strings.ReplaceAll(p, `\\`, `\`)
		}
		return strings.TrimRight(p, `\`)
	}
	return path.Clean(p)
}

func remoteDir(p string, windows bool) string {
	p = remoteClean(p, windows)
	if !windows {
		return path.Dir(p)
	}
	if len(p) == 2 && p[1] == ':' {
		return p + `\`
	}
	i := strings.LastIndex(p, `\`)
	if i < 0 {
		return "."
	}
	if i == 2 && len(p) >= 3 && p[1] == ':' {
		return p[:3]
	}
	if i == 0 {
		return `\`
	}
	return p[:i]
}

func remoteBase(p string, windows bool) string {
	p = remoteClean(p, windows)
	if !windows {
		return path.Base(p)
	}
	i := strings.LastIndex(p, `\`)
	if i < 0 {
		return p
	}
	return p[i+1:]
}

func remoteJoin(base, elem string, windows bool) string {
	if !windows {
		return path.Join(base, elem)
	}
	base = strings.TrimRight(remoteClean(base, true), `\`)
	elem = strings.TrimLeft(strings.ReplaceAll(elem, "/", `\`), `\`)
	if len(base) == 2 && base[1] == ':' {
		return base + `\` + elem
	}
	return base + `\` + elem
}

func windowsProbePathScript(candidatePath string) string {
	return "$ErrorActionPreference='Stop';" + windowsReparseAncestryFunction +
		// Share the error handler to preserve room for the path in the encoded
		// command (Windows OpenSSH can launch through cmd.exe).
		"function Fail-Probe($e,$where,$code,$denied=$false){if($denied -or $e -is [System.UnauthorizedAccessException] -or $e.InnerException -is [System.UnauthorizedAccessException]){Write-Output ('MCPERR|PERMISSION_DENIED|Access denied to '+$where.ToLowerInvariant());exit $code};Write-Output ('MCPERR|SSH_FAILED|'+$where+' probe failed: '+$e.Message);exit ($code+1)};" +
		"$p=" + powerShellQuote(candidatePath) + ";" +
		"$exists=$false;$islink=$false;$isfile=$false;$isdir=$false;$canon='';$sha='';$size=0;" +
		"try{$i=Get-Item -LiteralPath $p -Force -ErrorAction Stop;$exists=$true;" +
		"$islink=(($i.Attributes -band [IO.FileAttributes]::ReparsePoint)-ne 0);" +
		"$ancestor=if($i -is [IO.DirectoryInfo]){$i.Parent}else{$i.Directory};" +
		"if(Test-ReparseAncestry $ancestor){Write-Output 'MCPERR|SYMLINK_WRITE_DENIED|Path has a reparse-point ancestor';exit 6};" +
		"$isdir=$i.PSIsContainer -and -not $islink;$isfile=(-not $i.PSIsContainer) -and -not $islink;" +
		"$canon=[IO.Path]::GetFullPath($i.FullName);" +
		"if($isfile){$size=$i.Length;$sha=(Get-FileHash -LiteralPath $p -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()}" +
		"}catch [System.Management.Automation.ItemNotFoundException]{$exists=$false}" +
		"catch [System.UnauthorizedAccessException]{Fail-Probe $_.Exception 'Path' 25 $true}" +
		"catch{Fail-Probe $_.Exception 'Path' 25};" +
		"$parent=Split-Path -Parent $p;if([string]::IsNullOrWhiteSpace($parent)){$parent='.'};" +
		"$parentExists=$false;$parentCanon='';" +
		"try{$pi=Get-Item -LiteralPath $parent -Force -ErrorAction Stop;$parentExists=$true;" +
		"if(Test-ReparseAncestry $pi){Write-Output 'MCPERR|SYMLINK_WRITE_DENIED|Parent has a reparse-point path or ancestor';exit 6};" +
		"$parentCanon=[IO.Path]::GetFullPath($pi.FullName)}" +
		"catch [System.Management.Automation.ItemNotFoundException]{$parentExists=$false}" +
		"catch [System.UnauthorizedAccessException]{Fail-Probe $_.Exception 'Parent path' 27 $true}" +
		"catch{Fail-Probe $_.Exception 'Parent path' 27};" +
		"function B64([string]$v){if([string]::IsNullOrEmpty($v)){return ''};return [Convert]::ToBase64String(([Text.UTF8Encoding]::new($false,$true)).GetBytes($v))};" +
		"Write-Output ('exists='+([int]$exists));Write-Output ('is_symlink='+([int]$islink));Write-Output ('is_file='+([int]$isfile));Write-Output ('is_dir='+([int]$isdir));" +
		"Write-Output ('canonical_b64='+(B64 $canon));Write-Output ('parent_exists='+([int]$parentExists));Write-Output 'parent_is_symlink=0';" +
		"Write-Output ('parent_canonical_b64='+(B64 $parentCanon));Write-Output ('sha256='+$sha);Write-Output ('size='+$size)"
}

func (s *SSHTransport) ProbePath(
	ctx context.Context,
	target registry.Target,
	candidatePath string,
	timeout time.Duration,
) (PathProbe, error) {
	var command string
	if isWindowsTarget(target) {
		command = buildPowerShellCommand(windowsProbePathScript(candidatePath))
	} else {
		command = "p=" + shellQuote(candidatePath) + `; ` +
			`b64(){ printf '%s' "$1" | base64 -w 0; }; nl=$(printf '\n.'); nl=${nl%.}; path_frame(){ case "$1" in *"$nl".) return 0;; *) return 1;; esac; }; ` +
			`exists=0; islink=0; isfile=0; isdir=0; canon=''; sha=''; size=0; ` +
			`if [ -L "$p" ]; then exists=1; islink=1; canon=$(realpath -m -- "$p" && printf .) || exit 9; path_frame "$canon" || exit 9; canon=${canon%??}; ` +
			`elif [ -e "$p" ]; then exists=1; canon=$(realpath -e -- "$p" && printf .) || exit 9; path_frame "$canon" || exit 9; canon=${canon%??}; ` +
			`if [ -f "$p" ]; then isfile=1; size=$(wc -c < "$p") || exit 9; sha=$(sha256sum < "$p") || exit 9; sha=${sha%% *}; ` +
			`elif [ -d "$p" ]; then isdir=1; fi; fi; ` +
			`parent=$(dirname -- "$p" && printf .) || exit 9; path_frame "$parent" || exit 9; parent=${parent%??}; parent_exists=0; parent_link=0; parent_canon=''; ` +
			`if [ -L "$parent" ]; then parent_exists=1; parent_link=1; parent_canon=$(realpath -m -- "$parent" && printf .) || exit 9; path_frame "$parent_canon" || exit 9; parent_canon=${parent_canon%??}; ` +
			`elif [ -e "$parent" ]; then parent_exists=1; parent_canon=$(realpath -e -- "$parent" && printf .) || exit 9; path_frame "$parent_canon" || exit 9; parent_canon=${parent_canon%??}; fi; ` +
			`canon_b64=$(b64 "$canon") || exit 9; parent_b64=$(b64 "$parent_canon") || exit 9; printf 'exists=%s\nis_symlink=%s\nis_file=%s\nis_dir=%s\ncanonical_b64=%s\nparent_exists=%s\nparent_is_symlink=%s\nparent_canonical_b64=%s\nsha256=%s\nsize=%s\n' ` +
			`"$exists" "$islink" "$isfile" "$isdir" "$canon_b64" "$parent_exists" "$parent_link" "$parent_b64" "$sha" "$size"`
	}
	result, err := s.RunCommand(ctx, target, command, CommandOptions{Timeout: timeout})
	if err != nil {
		return PathProbe{}, err
	}
	if !result.OK() {
		return PathProbe{}, structuredRemoteError(result, "Path probe failed")
	}
	if err := rejectTruncatedRead(result); err != nil {
		return PathProbe{}, err
	}
	kv, err := parseKVLines(result.Stdout)
	if err != nil {
		return PathProbe{}, err
	}
	// The probe is a structured precondition for mutations. Missing or
	// contradictory metadata is not evidence that a path is absent or safe.
	for _, key := range []string{"exists", "is_symlink", "is_file", "is_dir", "parent_exists", "parent_is_symlink"} {
		if kv[key] != "0" && kv[key] != "1" {
			return PathProbe{}, NewError("SSH_FAILED", "Invalid path probe flag: "+key, 0)
		}
	}
	for _, key := range []string{"canonical_b64", "parent_canonical_b64", "sha256", "size"} {
		if _, ok := kv[key]; !ok {
			return PathProbe{}, NewError("SSH_FAILED", "Missing path probe field: "+key, 0)
		}
	}
	canonical, err := decodeCanonicalIdentity(kv["canonical_b64"], isWindowsTarget(target))
	if err != nil {
		return PathProbe{}, NewError("SSH_FAILED", "Invalid canonical path encoding in probe", 0)
	}
	parentCanonical, err := decodeCanonicalIdentity(kv["parent_canonical_b64"], isWindowsTarget(target))
	if err != nil {
		return PathProbe{}, NewError("SSH_FAILED", "Invalid parent canonical path encoding in probe", 0)
	}
	size, err := strconv.ParseInt(strings.TrimSpace(kv["size"]), 10, 64)
	if err != nil || size < 0 {
		return PathProbe{}, NewError("SSH_FAILED", "Invalid size in path probe", 0)
	}
	exists, isLink, isFile, isDir := kv["exists"] == "1", kv["is_symlink"] == "1", kv["is_file"] == "1", kv["is_dir"] == "1"
	parentExists, parentLink := kv["parent_exists"] == "1", kv["parent_is_symlink"] == "1"
	if (!exists && (isLink || isFile || isDir || canonical != "")) || (isLink && (isFile || isDir)) || (isFile && isDir) || (parentLink && !parentExists) || (!parentExists && parentCanonical != "") ||
		(exists && !isLink && canonical == "") || (parentExists && !parentLink && parentCanonical == "") {
		return PathProbe{}, NewError("SSH_FAILED", "Inconsistent path probe metadata", 0)
	}
	sha := strings.TrimSpace(kv["sha256"])
	if isFile {
		if digest, err := hex.DecodeString(sha); err != nil || len(digest) != 32 {
			return PathProbe{}, NewError("SSH_FAILED", "Invalid SHA256 in path probe", 0)
		}
	} else if sha != "" || size != 0 {
		return PathProbe{}, NewError("SSH_FAILED", "Unexpected file metadata in path probe", 0)
	}
	return PathProbe{
		Exists:              exists,
		IsSymlink:           isLink,
		IsFile:              isFile,
		IsDir:               isDir,
		CanonicalPath:       canonical,
		ParentExists:        parentExists,
		ParentIsSymlink:     parentLink,
		ParentCanonicalPath: parentCanonical,
		SHA256:              sha,
		Size:                size,
	}, nil
}

func (s *SSHTransport) ResolveSafeDestination(
	ctx context.Context,
	target registry.Target,
	projectRoot, candidatePath string,
	allowMissingParents bool,
	timeout time.Duration,
) (SafeDestination, error) {
	windows := isWindowsTarget(target)
	rootCanonical, err := s.ResolveCanonicalPath(ctx, target, projectRoot, timeout)
	if err != nil {
		return SafeDestination{}, err
	}
	rootProbe, err := s.ProbePath(ctx, target, rootCanonical, timeout)
	if err != nil {
		return SafeDestination{}, err
	}
	if !rootProbe.Exists || !rootProbe.IsDir || rootProbe.IsSymlink {
		return SafeDestination{}, NewError("PROJECT_ROOT_INVALID", "Project root is not a real directory: "+projectRoot, -1)
	}

	parent := remoteDir(candidatePath, windows)
	var missing []string
	cursor := parent
	var parentCanonical string
	for {
		probe, err := s.ProbePath(ctx, target, cursor, timeout)
		if err != nil {
			return SafeDestination{}, err
		}
		if probe.Exists {
			if probe.IsSymlink {
				return SafeDestination{}, NewError("SYMLINK_WRITE_DENIED", "Destination ancestor is a symlink/reparse point: "+cursor, -1)
			}
			if !probe.IsDir {
				return SafeDestination{}, NewError("INVALID_PATH", "Destination ancestor is not a directory: "+cursor, -1)
			}
			parentCanonical = probe.CanonicalPath
			if parentCanonical == "" {
				parentCanonical, err = s.ResolveCanonicalPath(ctx, target, cursor, timeout)
				if err != nil {
					return SafeDestination{}, err
				}
			}
			break
		}
		if !allowMissingParents {
			return SafeDestination{}, NewError("NOT_FOUND", "Parent directory does not exist: "+parent, -1)
		}
		base := remoteBase(cursor, windows)
		next := remoteDir(cursor, windows)
		if base == "" || base == "." || next == cursor {
			return SafeDestination{}, NewError("PATH_OUTSIDE_ALLOWED_ROOT", "Unable to anchor destination beneath project root: "+candidatePath, -1)
		}
		missing = append(missing, base)
		cursor = next
	}
	for i := len(missing) - 1; i >= 0; i-- {
		parentCanonical = remoteJoin(parentCanonical, missing[i], windows)
	}
	destination := remoteJoin(parentCanonical, remoteBase(candidatePath, windows), windows)
	// Prove the parent and reconstructed destination before probing existing
	// destination content. A nested link may otherwise hash an outside file.
	for _, p := range []string{parentCanonical, destination} {
		if policy.ValidateCanonicalPath(p, rootCanonical, target.Platform) != nil {
			return SafeDestination{}, NewError("PATH_OUTSIDE_ALLOWED_ROOT", "Destination resolves outside the authorized Project", -1)
		}
	}
	destProbe, err := s.ProbePath(ctx, target, candidatePath, timeout)
	if err != nil {
		return SafeDestination{}, err
	}
	if destProbe.IsSymlink {
		return SafeDestination{}, NewError("SYMLINK_WRITE_DENIED", "Destination is a symlink/reparse point: "+candidatePath, -1)
	}

	canonical := ""
	if destProbe.Exists {
		canonical = destProbe.CanonicalPath
		if canonical == "" {
			canonical, err = s.ResolveCanonicalPath(ctx, target, candidatePath, timeout)
			if err != nil {
				return SafeDestination{}, err
			}
		}
	}
	if canonical != "" && policy.ValidateCanonicalPath(canonical, rootCanonical, target.Platform) != nil {
		return SafeDestination{}, NewError("PATH_OUTSIDE_ALLOWED_ROOT", "Destination resolves outside the authorized Project", -1)
	}
	return SafeDestination{
		RootCanonical:   rootCanonical,
		ParentCanonical: parentCanonical,
		DestinationPath: destination,
		Exists:          destProbe.Exists,
		CanonicalPath:   canonical,
	}, nil
}

// Read the digest from stdin so filenames never affect sha256sum's framing.
// Do not use a pipeline: a successful formatter cannot attest to a failed hash.
const posixMutationHash = `hash_file(){ h=$(sha256sum < "$1") || return 1; h=${h%% *}; [ "${#h}" -eq 64 ] || return 1; case "$h" in *[!0-9a-f]*) return 1;; esac; printf '%s' "$h"; }; `

// A destination is a file name, never a directory to write into. GNU mv
// versions differ on no-clobber skip exit status; require consumption of the
// source and a regular destination, not just exit 0. No retry with -f.
const posixPublishNewFile = `publish_new_file(){ if mv -n -T -- "$1" "$2"; then if [ ! -e "$1" ] && [ ! -L "$1" ] && [ -f "$2" ] && [ ! -L "$2" ]; then return 0; fi; fi; if { [ -e "$1" ] || [ -L "$1" ]; } && { [ -e "$2" ] || [ -L "$2" ]; }; then printf 'MCPERR|FILE_ALREADY_EXISTS|Destination appeared during publication\n'; return 17; fi; return 24; }; `

func ValidSHA256Digest(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func invalidMutationReceipt() error {
	return NewError("SSH_FAILED", "Remote content mutation returned incomplete or inconsistent evidence; verify current state before repeating", 0)
}

// VerifyAtomicWriteResult also protects the Core boundary when a different
// transport implementation supplies a result.
func VerifyAtomicWriteResult(written AtomicWriteResult, create bool, expectedSHA, proposedSHA string, size int) error {
	if !written.Atomic || written.Created != create || written.BytesWritten != size ||
		!ValidSHA256Digest(written.NewSHA256) || written.NewSHA256 != proposedSHA {
		return invalidMutationReceipt()
	}
	if create {
		if written.OldSHA256 != nil {
			return invalidMutationReceipt()
		}
	} else if written.OldSHA256 == nil || !ValidSHA256Digest(*written.OldSHA256) ||
		*written.OldSHA256 != strings.ToLower(strings.TrimSpace(expectedSHA)) {
		return invalidMutationReceipt()
	}
	return nil
}

func parseAtomicWriteReceipt(result CommandResult, create bool, expectedSHA, proposedSHA string, size int) (AtomicWriteResult, error) {
	if result.StdoutTruncated {
		return AtomicWriteResult{}, invalidMutationReceipt()
	}
	// Both producers emit these three fields in this order, each terminated.
	parts := strings.Split(result.Stdout, "\n")
	if len(parts) != 4 || parts[3] != "" {
		return AtomicWriteResult{}, invalidMutationReceipt()
	}
	for i := 0; i < 3; i++ {
		parts[i] = strings.TrimSuffix(parts[i], "\r")
	}
	old, hasOld := strings.CutPrefix(parts[0], "old_sha256=")
	newSHA, hasNew := strings.CutPrefix(parts[1], "new_sha256=")
	count, hasCount := strings.CutPrefix(parts[2], "bytes=")
	n, validSize := parseMetadataInteger(count)
	if !hasOld || !hasNew || !hasCount || !validSize || n != int64(size) {
		return AtomicWriteResult{}, invalidMutationReceipt()
	}
	written := AtomicWriteResult{Created: create, NewSHA256: newSHA, BytesWritten: size, Atomic: true}
	if old != "" {
		written.OldSHA256 = &old
	}
	if err := VerifyAtomicWriteResult(written, create, expectedSHA, proposedSHA, size); err != nil {
		return AtomicWriteResult{}, err
	}
	return written, nil
}

func parseAppendReceipt(result CommandResult) (string, error) {
	line, rest, complete := strings.Cut(result.Stdout, "\n")
	sha := strings.TrimSuffix(line, "\r")
	if result.StdoutTruncated || !complete || rest != "" || !ValidSHA256Digest(sha) {
		return "", invalidMutationReceipt()
	}
	return sha, nil
}

// Windows PowerShell converts $null to an empty string for File.Replace.
// NullString preserves the actual null backup-name argument; the Core has
// already created and verified recovery evidence before requesting overwrite.
func windowsAtomicWriteScript(destPath, createFlag, expectedSHA256, proposedSHA string, size, maxWriteBytes int) string {
	return "$ErrorActionPreference='Stop';$dest=" + powerShellQuote(destPath) + ";$create=" + createFlag + ";$expected=" + powerShellQuote(expectedSHA256) + ";$proposed=" + powerShellQuote(proposedSHA) + ";$size=" + strconv.Itoa(size) + ";" +
		"$parent=Split-Path -Parent $dest;if(-not (Test-Path -LiteralPath $parent)){Write-Output 'MCPERR|NOT_FOUND|Parent directory does not exist';exit 13};" +
		"$pi=Get-Item -LiteralPath $parent -Force;if(-not $pi.PSIsContainer){Write-Output 'MCPERR|INVALID_PATH|Parent is not a directory';exit 14};" +
		"if(($pi.Attributes -band [IO.FileAttributes]::ReparsePoint)-ne 0){Write-Output 'MCPERR|SYMLINK_WRITE_DENIED|Parent is a reparse point';exit 15};" +
		"$exists=Test-Path -LiteralPath $dest;$old='';" +
		"if($exists){$di=Get-Item -LiteralPath $dest -Force;if(($di.Attributes -band [IO.FileAttributes]::ReparsePoint)-ne 0){Write-Output 'MCPERR|SYMLINK_WRITE_DENIED|Destination is a reparse point';exit 16};" +
		"if($di.PSIsContainer){Write-Output 'MCPERR|INVALID_PATH|Destination is a directory';exit 19};$old=(Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash.ToLowerInvariant()};" +
		"if($create -eq 1 -and $exists){Write-Output 'MCPERR|FILE_ALREADY_EXISTS|File already exists';exit 17};" +
		"if($create -eq 0 -and -not $exists){Write-Output 'MCPERR|NOT_FOUND|File not found';exit 18};" +
		"if($create -eq 0 -and [string]::IsNullOrWhiteSpace($expected)){Write-Output 'MCPERR|WRITE_CONFLICT|Expected SHA256 is required';exit 20};" +
		"if($create -eq 0 -and $old -ne $expected){Write-Output ('MCPERR|WRITE_CONFLICT|Hash mismatch: found '+$old);exit 21};" +
		"$ms=New-Object IO.MemoryStream;[Console]::OpenStandardInput().CopyTo($ms);$bytes=$ms.ToArray();" +
		"if($bytes.Length -gt " + strconv.Itoa(maxWriteBytes) + "){Write-Output 'MCPERR|FILE_TOO_LARGE|Content exceeds configured limit';exit 22};if($bytes.Length -ne $size){exit 24};" +
		"$tmp=Join-Path $parent ('.mcp-gateway.'+[Guid]::NewGuid().ToString('N')+'.tmp');" +
		"try{[IO.File]::WriteAllBytes($tmp,$bytes);$new=(Get-FileHash -LiteralPath $tmp -Algorithm SHA256).Hash.ToLowerInvariant();if($new -ne $proposed){exit 24};" +
		"if($create -eq 1){[IO.File]::Move($tmp,$dest)}else{$now=(Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash.ToLowerInvariant();if($now -ne $expected){Write-Output ('MCPERR|WRITE_CONFLICT|File changed during write: found '+$now);exit 23};[IO.File]::Replace($tmp,$dest,[NullString]::Value)};" +
		"Write-Output ('old_sha256='+$old);Write-Output ('new_sha256='+$new);Write-Output ('bytes='+$bytes.Length)}finally{if(Test-Path -LiteralPath $tmp){Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue}}"
}

func (s *SSHTransport) WriteFileAtomic(
	ctx context.Context,
	target registry.Target,
	destPath string,
	content []byte,
	create bool,
	expectedSHA256 string,
	maxWriteBytes int,
	timeout time.Duration,
) (AtomicWriteResult, error) {
	if maxWriteBytes <= 0 {
		maxWriteBytes = 262144
	}
	if len(content) > maxWriteBytes {
		return AtomicWriteResult{}, NewError("FILE_TOO_LARGE", fmt.Sprintf("Content size (%d) exceeds allowed limit of %d bytes", len(content), maxWriteBytes), -1)
	}
	if !utf8.Valid(content) || strings.IndexByte(string(content), 0) >= 0 {
		return AtomicWriteResult{}, NewError("INVALID_ENCODING", "Content must be valid UTF-8 without NUL bytes", -1)
	}
	expectedSHA256 = strings.ToLower(strings.TrimSpace(expectedSHA256))
	proposedSHA := fmt.Sprintf("%x", sha256.Sum256(content))
	createFlag := "0"
	if create {
		createFlag = "1"
	}
	var command string
	if isWindowsTarget(target) {
		command = buildPowerShellCommand(windowsAtomicWriteScript(destPath, createFlag, expectedSHA256, proposedSHA, len(content), maxWriteBytes))
	} else {
		command = "dest=" + shellQuote(destPath) + "; create=" + createFlag + "; expected=" + shellQuote(expectedSHA256) + "; max=" + strconv.Itoa(maxWriteBytes) + "; proposed=" + shellQuote(proposedSHA) + "; size=" + strconv.Itoa(len(content)) + `; ` + posixMutationHash + posixPublishNewFile +
			`parent=$(dirname -- "$dest"); [ -d "$parent" ] || { printf 'MCPERR|NOT_FOUND|Parent directory does not exist\n'; exit 13; }; ` +
			`[ ! -L "$parent" ] || { printf 'MCPERR|SYMLINK_WRITE_DENIED|Parent is a symlink\n'; exit 15; }; ` +
			`exists=0; old=''; if [ -L "$dest" ]; then printf 'MCPERR|SYMLINK_WRITE_DENIED|Destination is a symlink\n'; exit 16; elif [ -e "$dest" ]; then exists=1; ` +
			`[ -f "$dest" ] || { printf 'MCPERR|INVALID_PATH|Destination is not a regular file\n'; exit 19; }; old=$(hash_file "$dest") || exit 24; fi; ` +
			`if [ "$create" -eq 1 ] && [ "$exists" -eq 1 ]; then printf 'MCPERR|FILE_ALREADY_EXISTS|File already exists\n'; exit 17; fi; ` +
			`if [ "$create" -eq 0 ] && [ "$exists" -eq 0 ]; then printf 'MCPERR|NOT_FOUND|File not found\n'; exit 18; fi; ` +
			`if [ "$create" -eq 0 ] && [ -z "$expected" ]; then printf 'MCPERR|WRITE_CONFLICT|Expected SHA256 is required\n'; exit 20; fi; ` +
			`if [ "$create" -eq 0 ] && [ "$old" != "$expected" ]; then printf 'MCPERR|WRITE_CONFLICT|Hash mismatch: found %s\n' "$old"; exit 21; fi; ` +
			`tmp=$(mktemp "$parent/.mcp-gateway.XXXXXX") || exit 24; trap 'rm -f -- "$tmp"' EXIT HUP INT TERM; cat > "$tmp" || exit 24; ` +
			`bytes=$(wc -c < "$tmp") || exit 24; if [ "$bytes" -gt "$max" ]; then printf 'MCPERR|FILE_TOO_LARGE|Content exceeds configured limit\n'; exit 22; fi; ` +
			`[ "$bytes" -eq "$size" ] || exit 24; new=$(hash_file "$tmp") || exit 24; [ "$new" = "$proposed" ] || exit 24; ` +
			`if [ "$create" -eq 1 ]; then chmod 600 "$tmp" || exit 24; publish_new_file "$tmp" "$dest" || { status=$?; if [ "$status" -ne 17 ]; then printf 'MCPERR|WRITE_FAILED|Atomic create rename failed\n'; fi; exit "$status"; }; ` +
			`else now=$(hash_file "$dest") || exit 24; [ "$now" = "$expected" ] || { printf 'MCPERR|WRITE_CONFLICT|File changed during write: found %s\n' "$now"; exit 23; }; ` +
			`chmod --reference="$dest" "$tmp" 2>/dev/null || chmod 600 "$tmp" || exit 24; mv -f -T -- "$tmp" "$dest" || exit 24; [ ! -e "$tmp" ] && [ ! -L "$tmp" ] && [ -f "$dest" ] && [ ! -L "$dest" ] || exit 24; fi; ` +
			`trap - EXIT HUP INT TERM; printf 'old_sha256=%s\nnew_sha256=%s\nbytes=%s\n' "$old" "$new" "$bytes"`
	}
	result, err := s.RunCommand(ctx, target, command, CommandOptions{Stdin: content, Timeout: timeout})
	if err != nil {
		return AtomicWriteResult{}, err
	}
	if !result.OK() {
		return AtomicWriteResult{}, structuredRemoteError(result, "Atomic write failed")
	}
	return parseAtomicWriteReceipt(result, create, expectedSHA256, proposedSHA, len(content))
}

func windowsAppendScript(destPath, proposedSHA string, size, maxWriteBytes int) string {
	return "$ErrorActionPreference='Stop';$p=" + powerShellQuote(destPath) + ";$proposed=" + powerShellQuote(proposedSHA) + ";$size=" + strconv.Itoa(size) + ";" +
		"if(-not (Test-Path -LiteralPath $p)){Write-Output 'MCPERR|NOT_FOUND|File not found';exit 2};$i=Get-Item -LiteralPath $p -Force;" +
		"if($i.PSIsContainer -or (($i.Attributes -band [IO.FileAttributes]::ReparsePoint)-ne 0)){Write-Output 'MCPERR|INVALID_PATH|Append target is not a regular file';exit 3};" +
		"$ms=New-Object IO.MemoryStream;[Console]::OpenStandardInput().CopyTo($ms);$bytes=$ms.ToArray();if($bytes.Length -gt " + strconv.Itoa(maxWriteBytes) + "){Write-Output 'MCPERR|FILE_TOO_LARGE|Append exceeds configured limit';exit 4};if($bytes.Length -ne $size){exit 5};$hasher=[Security.Cryptography.SHA256]::Create();try{$staged=[BitConverter]::ToString($hasher.ComputeHash($bytes)).Replace('-','').ToLowerInvariant()}finally{$hasher.Dispose()};if($staged -ne $proposed){exit 5};" +
		"$fs=[IO.File]::Open($p,[IO.FileMode]::Append,[IO.FileAccess]::Write,[IO.FileShare]::Read);try{$fs.Write($bytes,0,$bytes.Length);$fs.Flush($true)}finally{$fs.Dispose()};" +
		"(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()"
}

func (s *SSHTransport) AppendFile(
	ctx context.Context,
	target registry.Target,
	destPath string,
	content []byte,
	maxWriteBytes int,
	timeout time.Duration,
) (string, error) {
	if maxWriteBytes <= 0 {
		maxWriteBytes = 262144
	}
	if len(content) > maxWriteBytes {
		return "", NewError("FILE_TOO_LARGE", "Append content exceeds configured limit", -1)
	}
	if !utf8.Valid(content) || strings.IndexByte(string(content), 0) >= 0 {
		return "", NewError("INVALID_ENCODING", "Content must be valid UTF-8 without NUL bytes", -1)
	}
	proposedSHA := fmt.Sprintf("%x", sha256.Sum256(content))
	var command string
	if isWindowsTarget(target) {
		command = buildPowerShellCommand(windowsAppendScript(destPath, proposedSHA, len(content), maxWriteBytes))
	} else {
		command = "p=" + shellQuote(destPath) + "; max=" + strconv.Itoa(maxWriteBytes) + "; proposed=" + shellQuote(proposedSHA) + "; size=" + strconv.Itoa(len(content)) + `; ` + posixMutationHash +
			`[ -e "$p" ] || { printf 'MCPERR|NOT_FOUND|File not found\n'; exit 2; }; [ ! -L "$p" ] && [ -f "$p" ] || { printf 'MCPERR|INVALID_PATH|Append target is not a regular file\n'; exit 3; }; ` +
			`tmp=$(mktemp) || exit 5; trap 'rm -f -- "$tmp"' EXIT HUP INT TERM; cat > "$tmp" || exit 5; bytes=$(wc -c < "$tmp") || exit 5; ` +
			`[ "$bytes" -le "$max" ] || { printf 'MCPERR|FILE_TOO_LARGE|Append exceeds configured limit\n'; exit 4; }; [ "$bytes" -eq "$size" ] || exit 5; staged=$(hash_file "$tmp") || exit 5; [ "$staged" = "$proposed" ] || exit 5; cat "$tmp" >> "$p" || exit 5; ` +
			`new=$(hash_file "$p") || exit 5; printf '%s\n' "$new"`
	}
	result, err := s.RunCommand(ctx, target, command, CommandOptions{Stdin: content, Timeout: timeout})
	if err != nil {
		return "", err
	}
	if !result.OK() {
		return "", structuredRemoteError(result, "Append failed")
	}
	return parseAppendReceipt(result)
}

func (s *SSHTransport) DeletePath(
	ctx context.Context,
	target registry.Target,
	targetPath string,
	timeout time.Duration,
) error {
	var command string
	if isWindowsTarget(target) {
		script := "$ErrorActionPreference='Stop';$p=" + powerShellQuote(targetPath) + ";" +
			"if(-not (Test-Path -LiteralPath $p)){Write-Output 'MCPERR|NOT_FOUND|Path not found';exit 2};$i=Get-Item -LiteralPath $p -Force;" +
			"if(($i.Attributes -band [IO.FileAttributes]::ReparsePoint)-ne 0){Write-Output 'MCPERR|SYMLINK_WRITE_DENIED|Reparse point deletion denied';exit 3};" +
			"if($i.PSIsContainer){[IO.Directory]::Delete($p,$false)}else{[IO.File]::Delete($p)}"
		command = buildPowerShellCommand(script)
	} else {
		command = "p=" + shellQuote(targetPath) + `; ` +
			`if [ -L "$p" ]; then printf 'MCPERR|SYMLINK_WRITE_DENIED|Symlink deletion denied\n'; exit 3; fi; ` +
			`[ -e "$p" ] || { printf 'MCPERR|NOT_FOUND|Path not found\n'; exit 2; }; ` +
			`if [ -d "$p" ]; then rmdir -- "$p"; else rm -- "$p"; fi`
	}
	result, err := s.RunCommand(ctx, target, command, CommandOptions{Timeout: timeout})
	if err != nil {
		return err
	}
	if !result.OK() {
		return structuredRemoteError(result, "Delete failed")
	}
	return nil
}

func windowsCopyMoveScript(sourcePath, destPath, moveFlag string) string {
	return "$ErrorActionPreference='Stop';$src=" + powerShellQuote(sourcePath) + ";$dst=" + powerShellQuote(destPath) + ";$move=" + moveFlag + ";" +
		"if(-not (Test-Path -LiteralPath $src)){Write-Output 'MCPERR|NOT_FOUND|Source file not found';exit 2};$i=Get-Item -LiteralPath $src -Force;" +
		"if($i.PSIsContainer){Write-Output 'MCPERR|INVALID_PATH|Source is not a file';exit 3};if(($i.Attributes -band [IO.FileAttributes]::ReparsePoint)-ne 0){Write-Output 'MCPERR|SYMLINK_WRITE_DENIED|Source reparse point denied';exit 4};" +
		"if(Test-Path -LiteralPath $dst){Write-Output 'MCPERR|FILE_ALREADY_EXISTS|Destination already exists';exit 5};$parent=Split-Path -Parent $dst;if(-not (Test-Path -LiteralPath $parent)){Write-Output 'MCPERR|NOT_FOUND|Destination parent not found';exit 6};" +
		"if($move -eq 1){[IO.File]::Move($src,$dst)}else{[IO.File]::Copy($src,$dst,$false)|Out-Null}"
}

func (s *SSHTransport) CopyMovePath(
	ctx context.Context,
	target registry.Target,
	sourcePath, destPath string,
	move bool,
	timeout time.Duration,
) error {
	moveFlag := "0"
	if move {
		moveFlag = "1"
	}
	var command string
	if isWindowsTarget(target) {
		command = buildPowerShellCommand(windowsCopyMoveScript(sourcePath, destPath, moveFlag))
	} else {
		command = "src=" + shellQuote(sourcePath) + "; dst=" + shellQuote(destPath) + "; move=" + moveFlag + `; ` + posixPublishNewFile +
			`if [ -L "$src" ]; then printf 'MCPERR|SYMLINK_WRITE_DENIED|Source symlink denied\n'; exit 4; fi; ` +
			`[ -f "$src" ] || { printf 'MCPERR|NOT_FOUND|Source file not found or not regular\n'; exit 2; }; ` +
			`[ ! -e "$dst" ] && [ ! -L "$dst" ] || { printf 'MCPERR|FILE_ALREADY_EXISTS|Destination already exists\n'; exit 5; }; ` +
			`parent=$(dirname -- "$dst"); [ -d "$parent" ] && [ ! -L "$parent" ] || { printf 'MCPERR|NOT_FOUND|Destination parent not found\n'; exit 6; }; ` +
			`if [ "$move" -eq 1 ]; then publish_new_file "$src" "$dst" || exit $?; else ` +
			// Copy to a private sibling directory, then use the same no-clobber
			// publication path. In particular, cp must never open a late link.
			`stage=$(mktemp -d "$parent/.mcp-gateway-copy.XXXXXX") || exit 24; ` +
			`trap 'rm -f -- "$stage/content"; rmdir -- "$stage"' EXIT HUP INT TERM; ` +
			`cp -P -p -T -- "$src" "$stage/content" || exit 24; [ -f "$stage/content" ] && [ ! -L "$stage/content" ] || exit 24; ` +
			`publish_new_file "$stage/content" "$dst" || exit $?; rmdir -- "$stage" || exit 24; trap - EXIT HUP INT TERM; fi`
	}
	result, err := s.RunCommand(ctx, target, command, CommandOptions{Timeout: timeout})
	if err != nil {
		return err
	}
	if !result.OK() {
		return structuredRemoteError(result, "Copy/move failed")
	}
	return nil
}

func (s *SSHTransport) Mkdir(
	ctx context.Context,
	target registry.Target,
	targetPath string,
	parents bool,
	timeout time.Duration,
) error {
	parentsFlag := "0"
	if parents {
		parentsFlag = "1"
	}
	var command string
	if isWindowsTarget(target) {
		script := "$ErrorActionPreference='Stop';$p=" + powerShellQuote(targetPath) + ";$parents=" + parentsFlag + ";" +
			"if(Test-Path -LiteralPath $p){Write-Output 'MCPERR|FILE_ALREADY_EXISTS|Path already exists';exit 2};" +
			"if($parents -eq 1){[IO.Directory]::CreateDirectory($p)|Out-Null}else{$parent=Split-Path -Parent $p;if(-not (Test-Path -LiteralPath $parent)){Write-Output 'MCPERR|NOT_FOUND|Parent directory not found';exit 3};[IO.Directory]::CreateDirectory($p)|Out-Null}"
		command = buildPowerShellCommand(script)
	} else {
		command = "p=" + shellQuote(targetPath) + "; parents=" + parentsFlag + `; ` +
			`if [ -e "$p" ] || [ -L "$p" ]; then printf 'MCPERR|FILE_ALREADY_EXISTS|Path already exists\n'; exit 2; fi; ` +
			`if [ "$parents" -eq 1 ]; then mkdir -p -- "$p"; else mkdir -- "$p"; fi`
	}
	result, err := s.RunCommand(ctx, target, command, CommandOptions{Timeout: timeout})
	if err != nil {
		return err
	}
	if !result.OK() {
		return structuredRemoteError(result, "mkdir failed")
	}
	return nil
}
