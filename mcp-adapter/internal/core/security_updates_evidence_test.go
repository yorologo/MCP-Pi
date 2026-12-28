package core

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSecurityUpdatesStatusDoesNotInferUnobservedPolicy(t *testing.T) {
	for _, tc := range []struct {
		name, config, log, forbidden string
		hasConfig, hasLog            bool
	}{
		{"automatic_reboot_enabled", `Unattended-Upgrade::Automatic-Reboot "true";`, "", "no reboot", true, false},
		{"other_origins_enabled", `Unattended-Upgrade::Origins-Pattern { "origin=Debian,codename=stable"; };`, "", "security-only", true, false},
		{"unrelated_config", `// empty configuration fixture`, "", "configured (security-only, no reboot)", true, false},
		{"empty_log", "", " \n", "active (idle)", false, true},
		{"absent_observations", "", "", "not installed", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			logPath, confPath := filepath.Join(dir, "updates.log"), filepath.Join(dir, "updates.conf")
			if tc.hasConfig {
				if err := os.WriteFile(confPath, []byte(tc.config), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.hasLog {
				if err := os.WriteFile(logPath, []byte(tc.log), 0600); err != nil {
					t.Fatal(err)
				}
			}
			got := securityUpdatesStatus(context.Background(), logPath, confPath).Summary
			if strings.Contains(got, tc.forbidden) {
				t.Fatalf("unsupported maintenance status %q from config/log evidence", got)
			}
		})
	}
}

func TestSecurityUpdatesEvidenceDistinguishesFilesWithoutClaimingPolicy(t *testing.T) {
	for _, tc := range []struct{ name, log, config, logState, configState string }{
		{"absent", "", "", "absent", "absent"},
		{"blank", "file", "file", "empty", "present"},
		{"log_symlink", "symlink", "directory", "non_regular", "non_regular"},
		{"log_directory", "directory", "symlink", "non_regular", "non_regular"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			logPath, confPath := filepath.Join(dir, "log"), filepath.Join(dir, "config")
			write := func(path, kind string) {
				switch kind {
				case "file":
					if err := os.WriteFile(path, nil, 0600); err != nil {
						t.Fatal(err)
					}
				case "directory":
					if err := os.Mkdir(path, 0700); err != nil {
						t.Fatal(err)
					}
				case "symlink":
					if err := os.Symlink(filepath.Join(dir, "absent"), path); err != nil {
						t.Fatal(err)
					}
				}
			}
			write(logPath, tc.log)
			write(confPath, tc.config)
			evidence := securityUpdatesStatus(context.Background(), logPath, confPath)
			if evidence.LogState != tc.logState || evidence.ConfigurationState != tc.configState || evidence.EffectivePolicyVerified || evidence.AutomaticRebootVerified || evidence.ServiceStateVerified || evidence.PackageInstallationVerified {
				t.Fatalf("unexpected evidence: %+v", evidence)
			}
			data, err := json.Marshal(evidence)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), "Summary") || strings.Contains(string(data), "effective update policy") {
				t.Fatalf("summary unnecessarily duplicated: %s", data)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e := securityUpdatesStatus(ctx, "/path/not/accessed", "/path/not/accessed")
	if e.LogState != "unavailable" || e.ConfigurationState != "unavailable" {
		t.Fatalf("cancelled observation reported data: %+v", e)
	}
}
