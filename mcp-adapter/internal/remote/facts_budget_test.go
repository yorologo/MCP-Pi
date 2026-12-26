package remote

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mcp-gateway-adapter/internal/registry"
)

// Each phase fits the individual timeout, but the two together do not.
// The fixture writes a completion marker only once the alternate probe
// finishes, so elapsed wall time is not the sole evidence.
func TestFactsProbesShareBackendVerificationBudget(t *testing.T) {
	for _, probe := range []struct {
		name string
		run  func(*SSHTransport, context.Context, registry.Target, bool, bool, time.Duration) (map[string]any, error)
	}{
		{"focused", (*SSHTransport).ProbePrivilege},
		{"inventory", (*SSHTransport).ProbeFacts},
	} {
		t.Run(probe.name, func(t *testing.T) {
			for _, tc := range []struct {
				name, backend                          string
				timeout, defaultTimeout, parentTimeout time.Duration
				verify, ready, attempted               bool
			}{
				{"alternate-shared", "privileged-ssh", 500 * time.Millisecond, time.Second, 0, true, false, true},
				{"default-shared", "privileged-ssh", 0, 500 * time.Millisecond, 0, true, false, true},
				{"earlier-parent", "privileged-ssh", time.Second, time.Second, 500 * time.Millisecond, true, false, true},
				{"shizuku-shared", "shizuku", 500 * time.Millisecond, time.Second, 0, true, false, true},
				{"magisk-shared", "magisk-su", 500 * time.Millisecond, time.Second, 0, true, false, true},
				{"ready-with-budget", "privileged-ssh", 2 * time.Second, time.Second, 0, true, true, true},
				{"unrequested-backend", "privileged-ssh", 500 * time.Millisecond, time.Second, 0, false, false, false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					s := localSSHShim(t)
					s.DefaultTimeout = tc.defaultTimeout
					target := localTarget()
					frame := standardPrivilegeFrame
					uid := "0"
					switch tc.backend {
					case "privileged-ssh":
						target.PrivilegeUser = "alternate"
					case "shizuku", "magisk-su":
						level := "root"
						if tc.backend == "shizuku" {
							level = "elevated"
							uid = "2000"
						}
						frame = strings.NewReplacer("backend=\n", "backend="+tc.backend+"\n",
							"maximum_level=standard", "maximum_level="+level,
							"shell_can_elevate=0", "shell_can_elevate=1",
							"independent_elevator=\n", "independent_elevator="+tc.backend+"\n", "feature_termux=0", "feature_termux=1").Replace(frame)
						if tc.backend == "shizuku" {
							frame = strings.Replace(frame, "feature_shizuku=0", "feature_shizuku=1", 1)
						} else {
							frame = strings.Replace(frame, "feature_magisk=0", "feature_magisk=1", 1)
						}
					}
					marker := filepath.Join(t.TempDir(), "backend")
					script := "#!/bin/sh\nfor last; do :; done\ncase \"$last\" in\n*probe_status=ok*) sleep 0.30; printf '%s' " + shellQuote(frame) + ";;\n*) printf started > " + shellQuote(marker) + "; sleep 0.35; printf completed > " + shellQuote(marker) + "; printf '" + uid + "\\n';;\nesac\n"
					if err := os.WriteFile(s.SSHBinary, []byte(script), 0700); err != nil {
						t.Fatal(err)
					}
					ctx := context.Background()
					if tc.parentTimeout != 0 {
						var cancel context.CancelFunc
						ctx, cancel = context.WithTimeout(ctx, tc.parentTimeout)
						defer cancel()
					}
					start := time.Now()
					got, err := probe.run(s, ctx, target, false, tc.verify, tc.timeout)
					elapsed := time.Since(start)
					if err != nil || got["probe_status"] != "ok" {
						t.Fatalf("base facts lost: %#v %v after %s", got, err, elapsed)
					}
					priv := got["privilege"].(map[string]any)
					if priv["current_level"] != "standard" || priv["backend_ready"] != tc.ready {
						t.Errorf("unexpected privilege: %#v after %s", priv, elapsed)
					}
					if tc.verify && priv["backend"] != tc.backend {
						t.Errorf("backend not selected: %#v", priv)
					}
					reason, _ := priv["backend_reason"].(string)
					if tc.verify && !tc.ready && !strings.Contains(reason, "budget") {
						t.Errorf("budget exhaustion not distinguished: %#v", priv)
					}
					if tc.backend != "privileged-ssh" && priv["independent_elevator"] != tc.backend {
						t.Errorf("guard lost: %#v", priv)
					}
					data, readErr := os.ReadFile(marker)
					switch {
					case !tc.attempted:
						if !os.IsNotExist(readErr) {
							t.Errorf("unrequested backend invoked: %q %v", data, readErr)
						}
					case tc.ready:
						if readErr != nil || string(data) != "completed" {
							t.Errorf("backend did not complete: %q %v", data, readErr)
						}
					default:
						if readErr != nil || string(data) != "started" {
							t.Errorf("backend exceeded original budget: %q %v after %s", data, readErr, elapsed)
						}
						// Tolerate scheduling variation; marker and readiness are
						// the primary regression evidence, not a microbenchmark.
						if elapsed > 900*time.Millisecond {
							t.Errorf("probe elapsed %s exceeds budget with tolerance", elapsed)
						}
					}
				})
			}
		})
	}
}

func TestFactsProbeBaseFailureAndBackendCancellation(t *testing.T) {
	for _, probe := range []struct {
		name string
		run  func(*SSHTransport, context.Context, registry.Target, bool, bool, time.Duration) (map[string]any, error)
	}{
		{"focused", (*SSHTransport).ProbePrivilege},
		{"inventory", (*SSHTransport).ProbeFacts},
	} {
		t.Run(probe.name, func(t *testing.T) {
			t.Run("base-timeout", func(t *testing.T) {
				s := localSSHShim(t)
				target := localTarget()
				target.PrivilegeUser = "alternate"
				marker := filepath.Join(t.TempDir(), "alternate")
				script := "#!/bin/sh\nfor last; do :; done\ncase \"$last\" in\n*probe_status=ok*) sleep 2; printf '%s' " + shellQuote(standardPrivilegeFrame) + ";;\n*) printf unexpected > " + shellQuote(marker) + ";;\nesac\n"
				if err := os.WriteFile(s.SSHBinary, []byte(script), 0700); err != nil {
					t.Fatal(err)
				}
				got, err := probe.run(s, context.Background(), target, false, true, 100*time.Millisecond)
				if ErrorCode(err) != "SSH_TIMEOUT" || got != nil {
					t.Errorf("timed-out base was presented as complete: %#v %v", got, err)
				}
				if _, err := os.Stat(marker); !os.IsNotExist(err) {
					t.Errorf("backend dispatched after base failure: %v", err)
				}
			})
			t.Run("cancel-backend", func(t *testing.T) {
				s := localSSHShim(t)
				target := localTarget()
				target.PrivilegeUser = "alternate"
				marker := filepath.Join(t.TempDir(), "alternate")
				script := "#!/bin/sh\nfor last; do :; done\ncase \"$last\" in\n*probe_status=ok*) printf '%s' " + shellQuote(standardPrivilegeFrame) + ";;\n*) printf started > " + shellQuote(marker) + "; sleep 2; printf completed > " + shellQuote(marker) + "; printf '0\\n';;\nesac\n"
				if err := os.WriteFile(s.SSHBinary, []byte(script), 0700); err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				done := make(chan struct{})
				go func() {
					defer close(done)
					ticker := time.NewTicker(5 * time.Millisecond)
					defer ticker.Stop()
					for {
						select {
						case <-ctx.Done():
							return
						case <-ticker.C:
							if _, err := os.Stat(marker); err == nil {
								cancel()
								return
							}
						}
					}
				}()
				got, err := probe.run(s, ctx, target, false, true, time.Second)
				cancel()
				<-done
				if err != nil || got["probe_status"] != "ok" {
					t.Fatalf("base observation lost: %#v %v", got, err)
				}
				priv := got["privilege"].(map[string]any)
				if priv["backend_ready"] != false || priv["backend_reason"] != "Privilege backend verification cancelled" {
					t.Errorf("cancelled backend reported incorrectly: %#v", priv)
				}
				data, err := os.ReadFile(marker)
				if err != nil || string(data) != "started" {
					t.Errorf("cancelled backend marker: %q %v", data, err)
				}
			})
		})
	}
}
