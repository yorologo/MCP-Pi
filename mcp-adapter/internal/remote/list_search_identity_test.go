package remote

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// A valid replacement character is a legitimate filename. An invalid byte
// in a different name must never be silently converted into that identity.
func TestPOSIXListAndSearchRejectLossyFileIdentity(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX invalid-byte filenames")
	}
	trans := localSSHShim(t)
	ctx := context.Background()
	root := t.TempDir()
	good := "name-�.txt"
	bad := "name-\xff.txt"
	if err := os.WriteFile(filepath.Join(root, good), []byte("fixture needle good\n"), 0600); err != nil {
		t.Fatal(err)
	}
	listed, err := trans.ListDirectory(ctx, localTarget(), root, 20, time.Second)
	if err != nil || len(listed) != 1 || listed[0].Name != good {
		t.Fatalf("valid literal filename lost: %+v %v", listed, err)
	}
	matches, err := trans.Search(ctx, localTarget(), root, root, "needle", false, 20, time.Second)
	if err != nil || len(matches) != 1 || matches[0].File != good {
		t.Fatalf("valid literal search lost: %+v %v", matches, err)
	}
	if err := os.WriteFile(filepath.Join(root, bad), []byte("fixture needle bad\n"), 0600); err != nil {
		t.Fatal(err)
	}
	listed, err = trans.ListDirectory(ctx, localTarget(), root, 20, time.Second)
	if err == nil || listed != nil {
		t.Errorf("directory returned aliased filename: %+v %v", listed, err)
	}
	matches, err = trans.Search(ctx, localTarget(), root, root, "needle", false, 20, time.Second)
	if err == nil || matches != nil {
		t.Errorf("search returned aliased filename: %+v %v", matches, err)
	}
}

func TestPOSIXDirectoryRejectAmbiguousIdentityFrames(t *testing.T) {
	for _, tc := range []struct {
		name, frame string
		limit       int
	}{
		{"invalid UTF8", "bad\xff\x00f\x001\x00\x00", 20},
		{"dot", ".\x00d\x000\x00\x00", 20},
		{"parent", "..\x00d\x000\x00\x00", 20},
		{"slash", "a/b\x00f\x001\x00\x00", 20},
		{"duplicate", "a\x00f\x001\x00a\x00f\x002\x00\x00", 20},
		{"duplicate witness", "a\x00f\x001\x00a\x00", 1},
		{"invalid witness", "a\x00f\x001\x00bad\xff\x00", 1},
		{"slash witness", "a\x00f\x001\x00a/b\x00", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parsePOSIXDirectoryListing(tc.frame, tc.limit)
			if err == nil || got != nil {
				t.Errorf("ambiguous identity accepted: %+v %v", got, err)
			}
		})
	}
}
func TestPOSIXSearchRejectInvalidUTF8Frame(t *testing.T) {
	for _, frame := range []string{
		"/p/bad\xff\x001:needle\n\x00",
		"/p/good\x001:needle \xff\n\x00",
		"/p/good\x001:needle\n/p/bad\xff\x00",
	} {
		got, err := parsePOSIXSearch(frame, "/p", "/p", 1)
		if err == nil || got != nil {
			t.Errorf("invalid search bytes accepted: %+v %v", got, err)
		}
	}
}
func TestWindowsListAndSearchUseStrictFilenameEncoding(t *testing.T) {
	for name, script := range map[string]string{"directory": windowsDirectoryListingScript(`C:\fixture`, 20), "search": windowsSearchScript(`C:\fixture`, `C:\fixture`, "needle", false, 20)} {
		// The strict .NET encoder is the same primitive as canonical path handling.
		if strings.Contains(script, "[Text.Encoding]::UTF8.GetBytes") || !strings.Contains(script, "[Text.UTF8Encoding]::new($false,$true)") {
			t.Errorf("%s still permits lossy UTF-16 conversion", name)
		}
	}
}
