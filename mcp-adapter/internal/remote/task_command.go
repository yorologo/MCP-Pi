package remote

import (
	"fmt"
	"path"
	"strings"

	"mcp-gateway-adapter/internal/registry"
)

// PrepareTaskCommand takes a previously validated Task argv and canonical
// Project root. Windows argv must not be interpreted by the trusted-shell
// cmd.exe wrapper. The encoded script sets the working directory itself;
// its returned empty execution cwd prevents double wrapping by RunCommand.
func PrepareTaskCommand(target registry.Target, argv []string, cwd string) (command, executionCWD string, err error) {
	if len(argv) == 0 || strings.TrimSpace(cwd) == "" {
		return "", "", fmt.Errorf("Task executable and canonical working directory are required")
	}
	if !isWindowsTarget(target) {
		quoted := make([]string, len(argv))
		for i, arg := range argv {
			quoted[i] = shellQuote(arg)
		}
		return strings.Join(quoted, " "), cwd, nil
	}
	executable := argv[0]
	if strings.TrimSpace(executable) == "" || strings.ContainsRune(executable, '"') {
		return "", "", fmt.Errorf("Task requires a literal Windows executable name")
	}
	switch strings.ToLower(path.Ext(strings.ReplaceAll(executable, "\\", "/"))) {
	case ".bat", ".cmd", ".ps1":
		return "", "", fmt.Errorf("Windows script Tasks require an explicit interpreter executable")
	}
	var arguments strings.Builder
	for i, arg := range argv[1:] {
		if i > 0 {
			arguments.WriteByte(' ')
		}
		appendWindowsArgument(&arguments, arg)
	}
	script := "$ErrorActionPreference='Stop';$cwd=" + powerShellQuote(cwd) + ";Set-Location -LiteralPath $cwd;[Environment]::CurrentDirectory=$cwd;" +
		"$start=New-Object System.Diagnostics.ProcessStartInfo;$start.FileName=" + powerShellQuote(executable) + ";" +
		"$start.Arguments=" + powerShellQuote(arguments.String()) + ";$start.WorkingDirectory=$cwd;$start.UseShellExecute=$false;" +
		"$process=[System.Diagnostics.Process]::Start($start);$process.WaitForExit();$status=$process.ExitCode;$process.Dispose();exit $status"
	return buildPowerShellCommand(script), "", nil
}

// Windows native programs using conventional argv parsing require doubling
// backslashes immediately before quotes and before the closing quote. Always
// quote each arg: this is native command-line encoding, never shell escaping.
func appendWindowsArgument(out *strings.Builder, arg string) {
	out.WriteByte('"')
	slashes := 0
	for i := 0; i < len(arg); i++ {
		if arg[i] == '\\' {
			slashes++
			continue
		}
		if arg[i] == '"' {
			slashes = 2*slashes + 1
		}
		for j := 0; j < slashes; j++ {
			out.WriteByte('\\')
		}
		slashes = 0
		out.WriteByte(arg[i])
	}
	for j := 0; j < 2*slashes; j++ {
		out.WriteByte('\\')
	}
	out.WriteByte('"')
}
