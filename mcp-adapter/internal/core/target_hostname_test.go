package core

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mcp-gateway-adapter/internal/registry"
	"mcp-gateway-adapter/internal/remote"
)

func TestHostnameObservationThroughCoreAndDoctor(t *testing.T) {
	c, _, db := seededRemoteCore(t)
	dir := t.TempDir()
	shim := filepath.Join(dir, "ssh")
	marker := filepath.Join(dir, "facts")
	t.Setenv("MCP_FIXTURE_FACTS", marker)
	cases := []struct {
		name, output, expected string
		good                   bool
	}{
		{"linux", "printf 'fixture-linux\\n'", "fixture-linux", true},
		{"windows_crlf", "printf 'FIXTURE-PC\\r\\n'", "FIXTURE-PC", true},
		{"termux", "printf 'localhost'", "localhost", true},
		{"unicode", "printf 'münchen\\n'", "münchen", true},
		{"stderr_warning", "printf 'fixture-linux\\n'; head -c 5000 /dev/zero | tr '\\000' x >&2", "fixture-linux", true},
		{"empty", ":", "", false},
		{"whitespace", "printf '   \\n'", "", false},
		{"multiline", "printf 'banner\\nfixture-host\\n'", "", false},
		{"extra_line", "printf 'fixture-host\\n\\n'", "", false},
		{"control", "printf 'fixture\\000host\\n'", "", false},
		{"invalid_utf8", "printf 'fixture\\377host\\n'", "", false},
		{"truncated", "head -c 300000 /dev/zero | tr '\\000' 'x'", "", false},
		{"over_bound", "head -c 1200 /dev/zero | tr '\\000' 'x'", "", false},
		{"exit", "printf 'connection refused\\n' >&2; exit 7", "", false},
		{"stderr_over_bound", "head -c 5000 /dev/zero | tr '\\000' x >&2; exit 7", "", false},
		{"embedded_space", "printf 'fixture host\\n'", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_ = os.Remove(marker)
			script := "#!/bin/sh\nfor last; do :; done\nif [ \"$last\" = hostname ]; then\n" + tc.output + "\nelse\nprintf 'facts' >> \"$MCP_FIXTURE_FACTS\"\nexit 7\nfi\n"
			if err := os.WriteFile(shim, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			c := NewWithRemote(c.store, c.config, &remote.SSHTransport{SSHBinary: shim, IdentityFile: "/tmp/fixture-key", DefaultTimeout: time.Second, MaxOutputBytes: remote.CommandOutputHardLimit})
			ctx := context.Background()
			result := c.Invoke(ctx, Invocation{ClientID: "client", RequestID: "hostname-fixture"}, "target_status", map[string]any{"target": "t"})
			if (result["ok"] == true) != tc.good {
				t.Errorf("target_status ok=%v want=%t", result["ok"], tc.good)
			}
			if tc.good {
				if got, ok := result["result"].(map[string]any); !ok || got["remote_hostname"] != tc.expected || got["reachable"] != true {
					t.Errorf("unexpected valid status %v", result)
				}
				if _, err := os.Stat(marker); err != nil {
					t.Error("valid status did not request optional facts")
				}
			} else {
				if _, exists := result["result"]; exists {
					t.Errorf("invalid observation returned result")
				}
				if e, ok := result["error"].(map[string]any); !ok || e["code"] != "SSH_FAILED" {
					t.Error("missing SSH_FAILED envelope")
				} else if msg, _ := e["message"].(string); len(msg) > 1100 || strings.Contains(msg, strings.Repeat("x", 100)) {
					t.Error("large/partial remote output escaped into error")
				}
				if _, err := os.Stat(marker); !os.IsNotExist(err) {
					t.Error("invalid hostname triggered optional facts")
				}
			}
			doctor := c.GatewayDoctor(ctx, "doctor-hostname-fixture", DoctorOptions{CheckTargets: true})
			data := doctor.Result.(map[string]any)
			targets := data["control_path"].(map[string]any)["targets"].(map[string]string)
			if tc.good && targets["status"] != "PASS" || !tc.good && targets["status"] != "FAIL" {
				t.Errorf("Doctor targets status=%s", targets["status"])
			}
			found := false
			for _, check := range data["checks"].([]DoctorCheck) {
				if check.Name == "Target t" {
					found = true
					if check.Passed != tc.good || !check.Required {
						t.Errorf("Doctor target Passed=%t Required=%t", check.Passed, check.Required)
					}
					if !tc.good && (len(check.Message) > 1100 || strings.Contains(check.Message, strings.Repeat("x", 100))) {
						t.Error("large/partial remote output escaped into Doctor")
					}
				}
			}
			if !found {
				t.Error("Doctor target check missing")
			}
			if !tc.good {
				if doctor.OK || doctor.Error == nil || doctor.Error.Code != "DOCTOR_FAILED" {
					t.Error("invalid observation not a required Doctor failure")
				}
				var success int
				if err := db.QueryRow("SELECT success FROM activity WHERE action='DOCTOR_CHECK' ORDER BY id DESC LIMIT 1").Scan(&success); err != nil || success != 0 {
					t.Errorf("Doctor audit success=%d err=%v", success, err)
				}
			}
		})
	}
}

// Measure the actual capture and follow-on probe cost with a synthetic
// oversized output. Fixture setup is excluded; no physical host is contacted.
func BenchmarkTargetStatusOversizedHostname(b *testing.B) {
	ctx := context.Background()
	dir := b.TempDir()
	dbPath := filepath.Join(dir, "registry.db")
	if err := registry.MigratePath(ctx, dbPath); err != nil {
		b.Fatal(err)
	}
	store, err := registry.OpenStore(ctx, dbPath)
	if err != nil {
		b.Fatal(err)
	}
	defer store.Close()
	if _, err := store.DB().Exec("INSERT INTO targets(id,display_name,platform,host,port,user,privilege_policy,enabled) VALUES ('t','Fixture','linux','127.0.0.1',22,'fixture','never',1)"); err != nil {
		b.Fatal(err)
	}
	shim := filepath.Join(dir, "ssh")
	if err := os.WriteFile(shim, []byte("#!/bin/sh\nfor last; do :; done\nif [ \"$last\" = hostname ]; then head -c 300000 /dev/zero | tr '\\000' x; else exit 7; fi\n"), 0700); err != nil {
		b.Fatal(err)
	}
	c := NewWithRemote(store, Config{}, &remote.SSHTransport{SSHBinary: shim, IdentityFile: "/tmp/fixture-key", DefaultTimeout: time.Second, MaxOutputBytes: remote.CommandOutputHardLimit})
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if res := c.TargetStatus(ctx, "", "t"); res.OK || res.Error == nil || res.Error.Code != "SSH_FAILED" {
			b.Fatal("oversized observation accepted")
		}
	}
}
