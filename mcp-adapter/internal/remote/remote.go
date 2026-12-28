package remote

import (
	"context"
	"fmt"
	"time"

	"mcp-gateway-adapter/internal/registry"
)

type Error struct {
	Code     string
	Message  string
	ExitCode int
}

func (e *Error) Error() string { return e.Message }

func NewError(code, message string, exitCode int) error {
	return &Error{Code: code, Message: message, ExitCode: exitCode}
}

func ErrorCode(err error) string {
	if e, ok := err.(*Error); ok {
		return e.Code
	}
	return ""
}

type CommandOptions struct {
	CWD            string
	Env            map[string]string
	Stdin          []byte
	Timeout        time.Duration
	MaxOutputBytes int
	// Structured identities must not undergo the lossy text conversion.
	RequireUTF8Output bool
	// The original configured Target revision when a verified alternate SSH
	// login is selected. Ordinary operations leave this empty.
	RecoveryTargetRevision string
	// Boot-scoped execution needs a fresh admission after an endpoint repair;
	// the recovered transport must not replay a command on a possibly new boot.
	RecoveryRequiresNewAdmission bool
}

// RecoveredEndpoint is internal evidence of the exact endpoint selected
// by pinned-identity SSH recovery; it is not a remote output field.
type RecoveredEndpoint struct {
	Host string
	Port int
}

type CommandResult struct {
	RecoveredEndpoint *RecoveredEndpoint `json:"-"`
	ExitCode          int
	Stdout            string
	Stderr            string
	DurationMS        int64
	StdoutTruncated   bool
	StderrTruncated   bool
}

func (r CommandResult) OK() bool { return r.ExitCode == 0 }

type DirectoryEntry struct {
	Name string
	Type string
	Size *int64
}

type FileStat struct {
	Exists bool
	Type   string
	Size   int64
	MTime  int64
}

type SearchMatch struct {
	File string
	Line int
	Text string
}

type PathProbe struct {
	Exists              bool   `json:"exists"`
	IsSymlink           bool   `json:"is_symlink"`
	IsFile              bool   `json:"is_file"`
	IsDir               bool   `json:"is_dir"`
	CanonicalPath       string `json:"canonical_path"`
	ParentExists        bool   `json:"parent_exists"`
	ParentIsSymlink     bool   `json:"parent_is_symlink"`
	ParentCanonicalPath string `json:"parent_canonical_path"`
	SHA256              string `json:"sha256"`
	Size                int64  `json:"size"`
}

type SafeDestination struct {
	RootCanonical   string `json:"root_canonical"`
	ParentCanonical string `json:"parent_canonical"`
	DestinationPath string `json:"destination_path"`
	Exists          bool   `json:"exists"`
	CanonicalPath   string `json:"canonical_path"`
}

type AtomicWriteResult struct {
	Created      bool    `json:"created"`
	OldSHA256    *string `json:"old_sha256"`
	NewSHA256    string  `json:"new_sha256"`
	BytesWritten int     `json:"bytes_written"`
	Atomic       bool    `json:"atomic"`
}

// Transport is the controlled remote execution boundary used by Go Core.
// Production uses system OpenSSH; tests use deterministic fakes.
type Transport interface {
	RunCommand(ctx context.Context, target registry.Target, command string, options CommandOptions) (CommandResult, error)
	ProbeFacts(ctx context.Context, target registry.Target, includeBootID, verifyPrivilegeBackend bool, timeout time.Duration) (map[string]any, error)
	ProbePrivilege(ctx context.Context, target registry.Target, includeBootID, verifyPrivilegeBackend bool, timeout time.Duration) (map[string]any, error)
	ResolveCanonicalPath(ctx context.Context, target registry.Target, candidatePath string, timeout time.Duration) (string, error)
	ListDirectory(ctx context.Context, target registry.Target, canonicalPath string, limit int, timeout time.Duration) ([]DirectoryEntry, error)
	FileStat(ctx context.Context, target registry.Target, canonicalPath string, timeout time.Duration) (FileStat, error)
	ReadFile(ctx context.Context, target registry.Target, canonicalPath string, maxBytes int64, timeout time.Duration) (string, error)
	GitStatus(ctx context.Context, target registry.Target, canonicalRoot string, timeout time.Duration) (string, error)
	Search(ctx context.Context, target registry.Target, projectRoot, searchRoot, pattern string, isRegex bool, limit int, timeout time.Duration) ([]SearchMatch, error)
	ProbePath(ctx context.Context, target registry.Target, candidatePath string, timeout time.Duration) (PathProbe, error)
	ResolveSafeDestination(ctx context.Context, target registry.Target, projectRoot, candidatePath string, allowMissingParents bool, timeout time.Duration) (SafeDestination, error)
	WriteFileAtomic(ctx context.Context, target registry.Target, destPath string, content []byte, create bool, expectedSHA256 string, maxWriteBytes int, timeout time.Duration) (AtomicWriteResult, error)
	AppendFile(ctx context.Context, target registry.Target, destPath string, content []byte, maxWriteBytes int, timeout time.Duration) (string, error)
	DeletePath(ctx context.Context, target registry.Target, path string, timeout time.Duration) error
	CopyMovePath(ctx context.Context, target registry.Target, sourcePath, destPath string, move bool, timeout time.Duration) error
	Mkdir(ctx context.Context, target registry.Target, path string, parents bool, timeout time.Duration) error
}

func Required(t Transport) (Transport, error) {
	if t == nil {
		return nil, fmt.Errorf("remote transport is not configured")
	}
	return t, nil
}
