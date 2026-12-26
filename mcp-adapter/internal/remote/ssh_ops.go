package remote

import (
	"context"
	"encoding/base64"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"mcp-gateway-adapter/internal/registry"
)

// DirectoryInfo.Parent and FileInfo.Directory preserve the lexical ancestry.
// FullName alone can name a child below a junction without exposing that link
// in the child's own attributes. Use one check without extra SSH round trips.
const windowsReparseAncestryFunction = `function Test-ReparseAncestry($entry){while($null -ne $entry){if(($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)-ne 0){return $true};if($entry -is [IO.DirectoryInfo]){$entry=$entry.Parent}else{$entry=$entry.Directory}};return $false};`

func windowsResolveCanonicalPathScript(candidatePath string) string {
	return "$ErrorActionPreference='Stop';" + windowsReparseAncestryFunction + "$p=" + powerShellQuote(candidatePath) + ";" +
		"try{$item=Get-Item -LiteralPath $p -Force -ErrorAction Stop}" +
		"catch [System.Management.Automation.ItemNotFoundException]{Write-Output 'MCPERR|NOT_FOUND|Path does not exist';exit 2}" +
		"catch [System.UnauthorizedAccessException]{Write-Output 'MCPERR|PERMISSION_DENIED|Access denied to path';exit 25}" +
		"catch{if($_.Exception -is [System.UnauthorizedAccessException] -or $_.Exception.InnerException -is [System.UnauthorizedAccessException]){Write-Output 'MCPERR|PERMISSION_DENIED|Access denied to path';exit 25};" +
		"Write-Output ('MCPERR|SSH_FAILED|Canonical path probe failed: '+$_.Exception.Message);exit 26};" +
		"if(Test-ReparseAncestry $item){Write-Output 'MCPERR|SYMLINK_WRITE_DENIED|Reparse-point paths or ancestors are not accepted on Windows';exit 6};" +
		"Write-Output ([Convert]::ToBase64String(([Text.UTF8Encoding]::new($false,$true)).GetBytes([IO.Path]::GetFullPath($item.FullName))))"
}

// Structured reads must use complete transport payloads. A zero exit status
// alone says nothing about the local capture boundary.
func rejectTruncatedRead(result CommandResult) error {
	if result.StdoutTruncated {
		return NewError("SSH_FAILED", "Remote output was truncated; verify the result using a narrower authorized request", result.ExitCode)
	}
	return nil
}

func (s *SSHTransport) ResolveCanonicalPath(
	ctx context.Context,
	target registry.Target,
	candidatePath string,
	timeout time.Duration,
) (string, error) {
	var command string
	if isWindowsTarget(target) {
		command = buildPowerShellCommand(windowsResolveCanonicalPathScript(candidatePath))
	} else {
		command = "p=" + shellQuote(candidatePath) + "; if [ ! -e \"$p\" ] && [ ! -L \"$p\" ]; then exit 2; fi; realpath -e -z -- \"$p\""
	}
	result, err := s.RunCommand(ctx, target, command, CommandOptions{Timeout: timeout, RequireUTF8Output: true})
	if err != nil {
		return "", err
	}
	if !result.OK() {
		if isWindowsTarget(target) {
			return "", structuredRemoteError(result, "Unable to resolve canonical path on target")
		}
		if result.ExitCode == 2 {
			return "", NewError("NOT_FOUND", "Path does not exist: "+candidatePath, result.ExitCode)
		}
		return "", NewError("SSH_FAILED", nonEmptyRemote(result.Stderr, "Unable to resolve canonical path on target"), result.ExitCode)
	}
	if err := rejectTruncatedRead(result); err != nil {
		return "", err
	}
	return parseCanonicalPath(result.Stdout, isWindowsTarget(target))
}

// A POSIX path has one unambiguous NUL terminator. Windows emits one
// base64 UTF-8 line so console code pages cannot substitute path characters.
func parseCanonicalPath(payload string, windows bool) (string, error) {
	invalid := NewError("SSH_FAILED", "Invalid canonical path identity frame", 0)
	var canonical string
	if windows {
		line, ok := strings.CutSuffix(payload, "\n")
		if !ok {
			return "", invalid
		}
		line = strings.TrimSuffix(line, "\r")
		if strings.ContainsAny(line, "\r\n") {
			return "", invalid
		}
		var err error
		canonical, err = decodeCanonicalIdentity(line, true)
		if err != nil {
			return "", invalid
		}
	} else {
		value, ok := strings.CutSuffix(payload, "\x00")
		if !ok {
			return "", invalid
		}
		canonical = value
	}
	if !validCanonicalIdentity(canonical, windows) {
		return "", invalid
	}
	return canonical, nil
}

func validCanonicalIdentity(value string, windows bool) bool {
	if !utf8.ValidString(value) || strings.ContainsRune(value, 0) {
		return false
	}
	if !windows {
		return strings.HasPrefix(value, "/")
	}
	// The native Windows producer returns an absolute drive or UNC path.
	return (len(value) >= 3 && ((value[0] >= 'A' && value[0] <= 'Z') || (value[0] >= 'a' && value[0] <= 'z')) && value[1] == ':' && (value[2] == '\\' || value[2] == '/')) || strings.HasPrefix(value, `\\`)
}

// The Windows producer emits a final marker only after successful enumeration.
// A zero exit with an empty or partial stream is not proof of an empty directory.
const windowsDirectoryEnd = "MCP_DIRECTORY_END"

func windowsDirectoryListingScript(canonicalPath string, limit int) string {
	return "$ErrorActionPreference='Stop';$p=" + powerShellQuote(canonicalPath) + ";" +
		"$limit=" + strconv.Itoa(limit) + ";$utf8=[Text.UTF8Encoding]::new($false,$true);" +
		"if(-not (Test-Path -LiteralPath $p)){exit 2};" +
		"$item=Get-Item -LiteralPath $p -Force;if(-not $item.PSIsContainer){exit 3};" +
		"Get-ChildItem -LiteralPath $p -Force | Sort-Object Name | Select-Object -First $limit | ForEach-Object {" +
		"$name=[Convert]::ToBase64String($utf8.GetBytes($_.Name));" +
		"$type=if(($_.Attributes -band [IO.FileAttributes]::ReparsePoint)-ne 0){'symlink'}elseif($_.PSIsContainer){'directory'}else{'file'};" +
		"$size=if($_.PSIsContainer){''}else{$_.Length};Write-Output ($name+\"`t\"+$type+\"`t\"+$size)};" +
		"Write-Output '" + windowsDirectoryEnd + "'"
}

// Preserve the final tab when a directory or directory symlink has no size.
func parseWindowsDirectoryListing(stdout string, limit int) ([]DirectoryEntry, error) {
	invalid := func() ([]DirectoryEntry, error) {
		return nil, NewError("SSH_FAILED", "Incomplete or invalid Windows directory listing", 0)
	}
	var entries []DirectoryEntry
	seen := map[string]bool{}
	for stdout != "" {
		line, rest, complete := strings.Cut(stdout, "\n")
		if !complete {
			return invalid()
		}
		line = strings.TrimSuffix(line, "\r")
		stdout = rest
		if line == windowsDirectoryEnd {
			if stdout != "" {
				return invalid()
			}
			return entries, nil
		}
		if len(entries) >= limit {
			return invalid()
		}
		parts := strings.Split(line, "\t")
		if len(parts) != 3 {
			return invalid()
		}
		nameBytes, err := base64.StdEncoding.Strict().DecodeString(parts[0])
		name := string(nameBytes)
		if err != nil || !utf8.Valid(nameBytes) || name == "" || name == "." || name == ".." ||
			strings.ContainsAny(name, "/\\\x00") || seen[name] {
			return invalid()
		}
		seen[name] = true
		entry := DirectoryEntry{Name: name, Type: parts[1]}
		switch entry.Type {
		case "file":
			if parts[2] == "" {
				return invalid()
			}
		case "directory":
			if parts[2] != "" {
				return invalid()
			}
		case "symlink":
		default:
			return invalid()
		}
		if parts[2] != "" {
			size, ok := parseMetadataInteger(parts[2])
			if !ok || size < 0 {
				return invalid()
			}
			entry.Size = &size
		}
		entries = append(entries, entry)
	}
	return invalid()
}

func parseMetadataInteger(value string) (int64, bool) {
	n, err := strconv.ParseInt(value, 10, 64)
	return n, err == nil && strconv.FormatInt(n, 10) == value
}

func (s *SSHTransport) ListDirectory(
	ctx context.Context,
	target registry.Target,
	canonicalPath string,
	limit int,
	timeout time.Duration,
) ([]DirectoryEntry, error) {
	if limit <= 0 {
		limit = 200
	}
	var command string
	if isWindowsTarget(target) {
		command = buildPowerShellCommand(windowsDirectoryListingScript(canonicalPath, limit))
	} else {
		command = "p=" + shellQuote(canonicalPath) + "; limit=" + strconv.Itoa(limit) + `; ` +
			`if [ ! -e "$p" ]; then exit 2; fi; if [ ! -d "$p" ]; then exit 3; fi; ` +
			// The empty field is a success marker, impossible as a filename.
			// Read one extra field to prove either completion or the entry cap.
			`(find "$p" -mindepth 1 -maxdepth 1 -printf '%f\0%y\0%s\0' && printf '\000') | head -z -n $((limit * 3 + 1))`
	}
	result, err := s.RunCommand(ctx, target, command, CommandOptions{Timeout: timeout, RequireUTF8Output: true})
	if err != nil {
		return nil, err
	}
	switch result.ExitCode {
	case 0:
	case 2:
		return nil, NewError("NOT_FOUND", "Directory not found: "+canonicalPath, result.ExitCode)
	case 3:
		return nil, NewError("NOT_DIRECTORY", "Path is not a directory: "+canonicalPath, result.ExitCode)
	default:
		return nil, NewError("SSH_FAILED", nonEmptyRemote(result.Stderr, "Failed to list directory"), result.ExitCode)
	}

	if err := rejectTruncatedRead(result); err != nil {
		return nil, err
	}
	if isWindowsTarget(target) {
		return parseWindowsDirectoryListing(result.Stdout, limit)
	}
	return parsePOSIXDirectoryListing(result.Stdout, limit)
}

// A complete enumeration ends with an empty field. When the requested entry
// cap is reached, one additional nonempty name proves there are more entries;
// the producer may then legitimately encounter a closed pipe.
func parsePOSIXDirectoryListing(stdout string, limit int) ([]DirectoryEntry, error) {
	invalid := func() ([]DirectoryEntry, error) {
		return nil, NewError("SSH_FAILED", "Incomplete or invalid POSIX directory listing", 0)
	}
	if !strings.HasSuffix(stdout, "\x00") {
		return invalid()
	}
	fields := strings.Split(strings.TrimSuffix(stdout, "\x00"), "\x00")
	count := (len(fields) - 1) / 3
	if (len(fields)-1)%3 != 0 || count > limit || (fields[len(fields)-1] != "" && count != limit) {
		return invalid()
	}
	var entries []DirectoryEntry
	if count > 0 {
		entries = make([]DirectoryEntry, 0, count)
	}
	validName := func(name string) bool {
		return name != "" && name != "." && name != ".." && utf8.ValidString(name) &&
			!strings.ContainsAny(name, "/\x00")
	}
	for i := 0; i < len(fields)-1; i += 3 {
		if !validName(fields[i]) || len(fields[i+1]) != 1 {
			return invalid()
		}
		size, err := strconv.ParseInt(fields[i+2], 10, 64)
		if err != nil || size < 0 {
			return invalid()
		}
		entryType := "other"
		switch fields[i+1] {
		case "f":
			entryType = "file"
		case "d":
			entryType = "directory"
		case "l":
			entryType = "symlink"
		}
		entry := DirectoryEntry{Name: fields[i], Type: entryType}
		if entryType == "file" {
			entry.Size = &size
		}
		entries = append(entries, entry)
	}
	witness := fields[len(fields)-1]
	if witness != "" && !validName(witness) {
		return invalid()
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	// The existing ordering makes adjacent duplicate detection sufficient,
	// without a second per-entry map on a memory-constrained appliance.
	for i, entry := range entries {
		if entry.Name == witness || (i > 0 && entries[i-1].Name == entry.Name) {
			return invalid()
		}
	}
	return entries, nil
}

func windowsFileStatScript(canonicalPath string) string {
	return "$ErrorActionPreference='Stop';$p=" + powerShellQuote(canonicalPath) + ";" +
		"if(-not (Test-Path -LiteralPath $p)){exit 2};$i=Get-Item -LiteralPath $p -Force;" +
		"$type=if(($i.Attributes -band [IO.FileAttributes]::ReparsePoint)-ne 0){'symlink'}elseif($i.PSIsContainer){'directory'}else{'file'};" +
		"$size=if($i.PSIsContainer){0}else{$i.Length};$mtime=([DateTimeOffset]$i.LastWriteTimeUtc).ToUnixTimeSeconds();" +
		"Write-Output ($type+\"`t\"+$size+\"`t\"+$mtime)"
}

func parseFileStat(stdout string) (FileStat, error) {
	invalid := func() (FileStat, error) {
		return FileStat{}, NewError("SSH_FAILED", "Incomplete or invalid file stat response", 0)
	}
	line, rest, complete := strings.Cut(stdout, "\n")
	if !complete || rest != "" {
		return invalid()
	}
	parts := strings.Split(strings.TrimSuffix(line, "\r"), "\t")
	if len(parts) != 3 {
		return invalid()
	}
	switch parts[0] {
	case "file", "directory", "symlink", "other":
	default:
		return invalid()
	}
	size, validSize := parseMetadataInteger(parts[1])
	mtime, validMTime := parseMetadataInteger(parts[2])
	if !validSize || size < 0 || !validMTime {
		return invalid()
	}
	return FileStat{Exists: true, Type: parts[0], Size: size, MTime: mtime}, nil
}

func (s *SSHTransport) FileStat(
	ctx context.Context,
	target registry.Target,
	canonicalPath string,
	timeout time.Duration,
) (FileStat, error) {
	var command string
	if isWindowsTarget(target) {
		command = buildPowerShellCommand(windowsFileStatScript(canonicalPath))
	} else {
		command = "p=" + shellQuote(canonicalPath) + `; if [ ! -e "$p" ] && [ ! -L "$p" ]; then exit 2; fi; ` +
			`type=other; [ -L "$p" ] && type=symlink || { [ -d "$p" ] && type=directory || { [ -f "$p" ] && type=file || true; }; }; ` +
			`size=$(stat -c %s -- "$p") || exit 4; mtime=$(stat -c %Y -- "$p") || exit 4; printf '%s\t%s\t%s\n' "$type" "$size" "$mtime"`
	}
	result, err := s.RunCommand(ctx, target, command, CommandOptions{Timeout: timeout})
	if err != nil {
		return FileStat{}, err
	}
	if result.ExitCode == 2 {
		return FileStat{}, NewError("NOT_FOUND", "Path not found: "+canonicalPath, result.ExitCode)
	}
	if !result.OK() {
		return FileStat{}, NewError("SSH_FAILED", nonEmptyRemote(result.Stderr, "Stat failed"), result.ExitCode)
	}
	if err := rejectTruncatedRead(result); err != nil {
		return FileStat{}, err
	}
	return parseFileStat(result.Stdout)
}

func (s *SSHTransport) ReadFile(
	ctx context.Context,
	target registry.Target,
	canonicalPath string,
	maxBytes int64,
	timeout time.Duration,
) (string, error) {
	if maxBytes <= 0 {
		maxBytes = 1048576
	}
	var command string
	if isWindowsTarget(target) {
		script := "$p=" + powerShellQuote(canonicalPath) + ";$limit=" + strconv.FormatInt(maxBytes, 10) + ";" +
			"if(-not (Test-Path -LiteralPath $p)){exit 2};$i=Get-Item -LiteralPath $p -Force;if($i.PSIsContainer -or (($i.Attributes -band [IO.FileAttributes]::ReparsePoint)-ne 0)){exit 3};if($i.Length -gt $limit){exit 4};" +
			"[Convert]::ToBase64String([IO.File]::ReadAllBytes($p))"
		command = buildPowerShellCommand(script)
	} else {
		command = "p=" + shellQuote(canonicalPath) + "; limit=" + strconv.FormatInt(maxBytes, 10) + `; ` +
			`if [ ! -e "$p" ]; then exit 2; fi; if [ -L "$p" ] || [ ! -f "$p" ]; then exit 3; fi; size=$(wc -c < "$p") || exit 5; ` +
			`if [ "$size" -gt "$limit" ]; then exit 4; fi; base64 -w 0 < "$p"`
	}
	maxOutput := int(maxBytes + maxBytes/3 + 8192)
	if maxOutput < defaultMaxOutput {
		maxOutput = defaultMaxOutput
	}
	result, err := s.RunCommand(ctx, target, command, CommandOptions{Timeout: timeout, MaxOutputBytes: maxOutput})
	if err != nil {
		return "", err
	}
	switch result.ExitCode {
	case 0:
	case 2:
		return "", NewError("NOT_FOUND", "File not found: "+canonicalPath, result.ExitCode)
	case 3:
		return "", NewError("INVALID_PATH", "Target path is not a regular file: "+canonicalPath, result.ExitCode)
	case 4:
		return "", NewError("FILE_TOO_LARGE", fmt.Sprintf("File size exceeds allowed limit of %d bytes", maxBytes), result.ExitCode)
	default:
		return "", NewError("SSH_FAILED", nonEmptyRemote(result.Stderr, "Error reading file"), result.ExitCode)
	}
	if err := rejectTruncatedRead(result); err != nil {
		return "", err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(result.Stdout))
	if err != nil {
		return "", NewError("SSH_FAILED", "Remote file payload was not valid base64", 0)
	}
	if len(raw) > int(maxBytes) {
		return "", NewError("FILE_TOO_LARGE", fmt.Sprintf("File size exceeds allowed limit of %d bytes", maxBytes), 0)
	}
	if strings.IndexByte(string(raw), 0) >= 0 {
		return "", NewError("BINARY_FILE_NOT_SUPPORTED", "Binary file not supported", 0)
	}
	if !utf8.Valid(raw) {
		return "", NewError("INVALID_ENCODING", "File is not valid UTF-8", 0)
	}
	return string(raw), nil
}

// Scope status to the configured Project directory, even when Git discovers a
// repository above it. Avoid optional index refresh and fsmonitor commands;
// local presentation preferences must not conceal untracked files or XY columns.
const gitStatusCommand = "git --no-optional-locks -c core.fsmonitor=false -c status.relativePaths=true -c color.status=false status --short --untracked-files=normal -- ."

func (s *SSHTransport) GitStatus(
	ctx context.Context,
	target registry.Target,
	canonicalRoot string,
	timeout time.Duration,
) (string, error) {
	result, err := s.RunCommand(
		ctx,
		target,
		gitStatusCommand,
		CommandOptions{CWD: canonicalRoot, Timeout: timeout},
	)
	if err != nil {
		return "", err
	}
	if !result.OK() {
		return "", NewError("SSH_FAILED", strings.TrimSpace(result.Stderr), result.ExitCode)
	}
	if err := rejectTruncatedRead(result); err != nil {
		return "", err
	}
	return result.Stdout, nil
}

// Check the directory's entire ancestry because a lexical FullName may hide
// a junction in an earlier path component. Enumerate immediate children rather
// than relying on PowerShell version-specific recursive reparse behavior.
func windowsSearchScript(projectRoot, searchRoot, pattern string, isRegex bool, limit int) string {
	simple := "$false"
	if !isRegex {
		simple = "$true"
	}
	return "$ErrorActionPreference='Stop';" + windowsReparseAncestryFunction + "$root=" + powerShellQuote(projectRoot) + ";$base=" + powerShellQuote(searchRoot) + ";$pattern=" + powerShellQuote(pattern) + ";$limit=" + strconv.Itoa(limit) + ";$utf8=[Text.UTF8Encoding]::new($false,$true);" +
		`$root=[IO.Path]::GetFullPath($root).TrimEnd([char]92);$base=[IO.Path]::GetFullPath($base);$cmp=[StringComparison]::OrdinalIgnoreCase;` +
		`if(-not ($base.TrimEnd([char]92).Equals($root,$cmp) -or $base.StartsWith($root+[char]92,$cmp))){exit 6};` +
		`if(-not (Test-Path -LiteralPath $base -PathType Container)){exit 2};` +
		`$dir=Get-Item -LiteralPath $base -Force;if(Test-ReparseAncestry $dir){exit 6};` +
		`function Search-Tree([string]$path){Get-ChildItem -LiteralPath $path | ForEach-Object {if(($_.Attributes -band [IO.FileAttributes]::ReparsePoint)-eq 0){if($_.PSIsContainer){Search-Tree $_.FullName}else{Select-String -LiteralPath $_.FullName -Pattern $pattern -SimpleMatch:` + simple + `}}}};` +
		"Search-Tree $base | Select-Object -First $limit | ForEach-Object {$p=[Convert]::ToBase64String($utf8.GetBytes($_.Path));$t=[Convert]::ToBase64String($utf8.GetBytes($_.Line));Write-Output ($p+[char]9+$_.LineNumber+[char]9+$t)}"
}

func (s *SSHTransport) Search(
	ctx context.Context,
	target registry.Target,
	projectRoot, searchRoot, pattern string,
	isRegex bool,
	limit int,
	timeout time.Duration,
) ([]SearchMatch, error) {
	if limit <= 0 {
		limit = 100
	}
	var command string
	if isWindowsTarget(target) {
		command = buildPowerShellCommand(windowsSearchScript(projectRoot, searchRoot, pattern, isRegex, limit))
	} else {
		mode := "-E"
		if !isRegex {
			mode = "-F"
		}
		command = "root=" + shellQuote(projectRoot) + "; base=" + shellQuote(searchRoot) + "; pattern=" + shellQuote(pattern) + "; limit=" + strconv.Itoa(limit) + `; ` +
			`if [ ! -d "$root" ] || [ ! -d "$base" ]; then exit 2; fi; ` +
			// Recheck the canonical operands immediately before recursive search.
			// Lowercase -r deliberately skips symbolic links discovered below base.
			`root_now=$(realpath -e -- "$root") || exit 6; base_now=$root_now; if [ "$base" != "$root" ]; then base_now=$(realpath -e -- "$base") || exit 6; fi; ` +
			`[ "$root_now" = "$root" ] && [ "$base_now" = "$base" ] || exit 6; ` +
			`case "$base" in "$root"|"${root%/}"/*) ;; *) exit 6;; esac; ` +
			// grep -Z separates a filename from its line number with NUL.
			// Only a successful/no-match producer emits the empty final field.
			// One extra filename proves the cap without scanning the full tree.
			`{ grep -rHnIZ ` + mode + ` -- "$pattern" "$base"; status=$?; if [ "$status" -eq 0 ] || [ "$status" -eq 1 ]; then printf '\000'; fi; } | head -z -n "$((limit + 1))"`
	}
	result, err := s.RunCommand(ctx, target, command, CommandOptions{Timeout: timeout, RequireUTF8Output: true})
	if err != nil {
		return nil, err
	}
	if result.ExitCode == 2 {
		return nil, NewError("NOT_FOUND", "Search root not found: "+searchRoot, result.ExitCode)
	}
	if result.ExitCode == 6 {
		return nil, NewError("PATH_OUTSIDE_ALLOWED_ROOT", "Search requires a canonical directory inside the authorized Project without linked ancestors", result.ExitCode)
	}
	if !result.OK() {
		return nil, NewError("SSH_FAILED", nonEmptyRemote(result.Stderr, "Search failed"), result.ExitCode)
	}
	if err := rejectTruncatedRead(result); err != nil {
		return nil, err
	}
	if isWindowsTarget(target) {
		return parseWindowsSearch(result.Stdout, projectRoot, searchRoot, limit)
	}
	return parsePOSIXSearch(result.Stdout, projectRoot, searchRoot, limit)
}
