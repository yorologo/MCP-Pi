package core

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestRegistryQuiescenceRequiresCompleteSystemdEvidence(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("systemd observation is Linux-only")
	}
	dir := localProbeFixture(t, "systemctl", `
[ "$#" -eq 12 ] && [ "$1" = show ] && [ "$2" = --no-pager ] && [ "$3" = --property=Id ] && [ "$4" = --property=ActiveState ] && [ "$5" = --property=LoadState ] && [ "$6" = -- ] || exit 2
printf '%s' "$FIXTURE_STATES"
case "$FIXTURE_MODE" in
 failure) exit 3 ;;
 large) printf '%*s' 262144 '' ;;
 inherited) (sleep 1.4) & ;;
esac
`)
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	var records []string
	units := RegistryQuiescenceServiceUnits()
	for _, unit := range units {
		records = append(records, fmt.Sprintf("Id=%s\nLoadState=loaded\nActiveState=inactive", unit))
	}
	complete := strings.Join(records, "\n\n") + "\n"
	for _, tc := range []struct {
		name, frame, mode string
		ok                bool
	}{
		{"complete", complete, "", true},
		{"absent-inactive", strings.Replace(complete, "LoadState=loaded", "LoadState=not-found", 1), "", true},
		{"masked-failed", strings.Replace(complete, "LoadState=loaded\nActiveState=inactive", "LoadState=masked\nActiveState=failed", 1), "", true},
		{"loaded-failed", strings.Replace(complete, "ActiveState=inactive", "ActiveState=failed", 1), "", true},
		{"active", strings.Replace(complete, "ActiveState=inactive", "ActiveState=active", 1), "", false},
		{"activating", strings.Replace(complete, "ActiveState=inactive", "ActiveState=activating", 1), "", false},
		{"deactivating", strings.Replace(complete, "ActiveState=inactive", "ActiveState=deactivating", 1), "", false},
		{"absent-active", strings.Replace(complete, "LoadState=loaded\nActiveState=inactive", "LoadState=not-found\nActiveState=active", 1), "", false},
		{"absent-failed", strings.Replace(complete, "LoadState=loaded\nActiveState=inactive", "LoadState=not-found\nActiveState=failed", 1), "", false},
		{"masked-active", strings.Replace(complete, "LoadState=loaded\nActiveState=inactive", "LoadState=masked\nActiveState=active", 1), "", false},
		{"bad-load", strings.Replace(complete, "LoadState=loaded", "LoadState=error", 1), "", false},
		{"empty", "", "", false},
		{"omitted", strings.Join(records[1:], "\n\n"), "", false},
		{"duplicate", complete + "\n" + records[0], "", false},
		{"extra-invalid", complete + "\nmalformed", "", false},
		{"nonzero", complete, "failure", false},
		{"truncated", complete, "large", false},
		{"pipe-hang", complete, "inherited", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("FIXTURE_STATES", tc.frame)
			t.Setenv("FIXTURE_MODE", tc.mode)
			duration := time.Second
			if tc.mode == "inherited" {
				duration = 150 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), duration)
			defer cancel()
			start := time.Now()
			err := requireRegistryQuiescence(ctx, t.TempDir())
			if (err == nil) != tc.ok {
				t.Fatalf("quiescence=%v want=%v err=%v", err == nil, tc.ok, err)
			}
			if tc.mode == "inherited" && time.Since(start) > 850*time.Millisecond {
				t.Fatalf("deadline exceeded: %v", time.Since(start))
			}
		})
	}
	// Offline test/development hosts are not treated as an unavailable systemd manager.
	if err := requireRegistryQuiescence(context.Background(), filepath.Join(t.TempDir(), "absent")); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "not-directory")
	if err := os.WriteFile(file, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := requireRegistryQuiescence(context.Background(), file); err == nil {
		t.Fatal("invalid manager path accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := requireRegistryQuiescence(ctx, t.TempDir()); err == nil {
		t.Fatal("cancelled observation accepted")
	}
	t.Setenv("PATH", t.TempDir())
	if err := requireRegistryQuiescence(context.Background(), t.TempDir()); err == nil {
		t.Fatal("missing systemctl accepted")
	}
}
