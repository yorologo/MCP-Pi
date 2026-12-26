package core

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"mcp-gateway-adapter/internal/discovery"
	"mcp-gateway-adapter/internal/registry"
	"mcp-gateway-adapter/internal/remote"
)

type bootRecoveryTransport struct {
	remote.Transport
	boot      string
	alternate bool
}

func (f *bootRecoveryTransport) ResolveCanonicalPath(_ context.Context, _ registry.Target, p string, _ time.Duration) (string, error) {
	return p, nil
}
func (f *bootRecoveryTransport) ProbePrivilege(_ context.Context, _ registry.Target, _, _ bool, _ time.Duration) (map[string]any, error) {
	current, backend := "root", "direct"
	if f.alternate {
		current, backend = "standard", "privileged-ssh"
	}
	return map[string]any{"probe_status": "ok", "boot_id": f.boot, "privilege": map[string]any{"current_level": current, "maximum_level": "root", "backend": backend, "backend_ready": true}}, nil
}

type changedBootDiscovery struct {
	f       *bootRecoveryTransport
	newBoot string
}

func (d changedBootDiscovery) FindMovedTarget(_ context.Context, _ discovery.TargetConfig) (*discovery.DiscoveryResult, error) {
	d.f.boot = d.newBoot
	return &discovery.DiscoveryResult{Status: "IDENTITY_MATCH", NewHost: "new-host", NewPort: 8022, Method: "fixture", Fingerprint: "SHA256:fixture"}, nil
}

func TestBootScopedExecutionDoesNotReplayAfterEndpointRecovery(t *testing.T) {
	for _, tool := range []string{"run_command", "run_task"} {
		for _, boot := range []string{"boot-new", "boot-old"} {
			t.Run(tool+"/"+boot, func(t *testing.T) {
				c, _, ctx := seededExecutionCore(t)
				if _, err := c.store.DB().Exec("UPDATE targets SET host='old-host', privilege_policy='ask_once_per_boot' WHERE id='termux-main'"); err != nil {
					t.Fatal(err)
				}
				for _, capability := range []string{"target_admin", "execute"} {
					if _, err := c.store.AddGrant(ctx, registry.Grant{ClientID: "test-client", TargetID: "termux-main", ProjectID: "MCP_Local", Capability: capability, Enabled: true}); err != nil {
						t.Fatal(err)
					}
				}
				if err := c.store.SetPrivilegeApproval(ctx, "termux-main", "ask_once_per_boot", "test-client", "MCP_Local", "boot-old"); err != nil {
					t.Fatal(err)
				}
				dir := t.TempDir()
				shim := filepath.Join(dir, "ssh")
				counter := filepath.Join(dir, "attempts")
				script := fmt.Sprintf(`#!/bin/sh
printf x >> %q
host=''; log=''; prev=''
for arg; do
  if [ "$prev" = -E ]; then log="$arg"; fi; prev="$arg"
  case "$arg" in HostName=*) host=$(printf '%%s' "$arg" | sed 's/^HostName=//');; esac
done
if [ "$host" = new-host ]; then printf 'unexpected replay\n'; exit 0; fi
printf '%%s\n' 'ssh: connect to host old-host port 8022: Connection refused' >> "$log"
exit 255
`, counter)
				if err := os.WriteFile(shim, []byte(script), 0700); err != nil {
					t.Fatal(err)
				}
				ssh := remote.NewSSHTransport()
				ssh.SSHBinary = shim
				ssh.Store = c.store
				f := &bootRecoveryTransport{Transport: ssh, boot: "boot-old"}
				ssh.Discovery = changedBootDiscovery{f: f, newBoot: boot}
				c.remote = f
				args := map[string]any{"target": "termux-main", "project": "MCP_Local", "command": "fixture", "task": "build"}
				result := c.Invoke(ctx, Invocation{ClientID: "test-client", RequestID: "fixture-recovery"}, tool, args)
				if result["ok"] == true {
					t.Errorf("boot-scoped command replay accepted: %+v", result)
				}
				code, _ := invokeError(t, result)
				if code != "SSH_RECOVERY_REAUTH_REQUIRED" {
					t.Errorf("wrong result: %+v", result)
				}
				attempts, err := os.ReadFile(counter)
				if err != nil || string(attempts) != "x" {
					t.Errorf("attempts=%q %v", attempts, err)
				}
				target, err := c.store.GetTargetRecord(ctx, "termux-main", false)
				if err != nil || target.Host != "new-host" {
					t.Errorf("endpoint not recovered: %+v %v", target, err)
				}
				next := c.Invoke(ctx, Invocation{ClientID: "test-client", RequestID: "fixture-new-boot"}, tool, args)
				wantSuccess := 0
				if boot == "boot-new" {
					if next["ok"] == true {
						t.Error("old boot approval reused by new request")
					}
					attempts, err = os.ReadFile(counter)
					if err != nil || string(attempts) != "x" {
						t.Errorf("new boot dispatched: %q %v", attempts, err)
					}
				} else {
					wantSuccess = 1
					if next["ok"] != true {
						t.Errorf("unchanged boot fresh admission unavailable: %+v", next)
					}
					attempts, err = os.ReadFile(counter)
					if err != nil || string(attempts) != "xx" {
						t.Errorf("fresh admission did not dispatch once: %q %v", attempts, err)
					}
				}
				var n int
				if err := c.store.DB().QueryRow("SELECT count(*) FROM activity WHERE action IN ('RUN_COMMAND','RUN_TASK') AND success=1").Scan(&n); err != nil || n != wantSuccess {
					t.Errorf("success audit: %d want %d %v", n, wantSuccess, err)
				}
			})
		}
	}
}

func TestAlternateSSHExecutionRecoveryUsesConfiguredContext(t *testing.T) {
	c, _, ctx := seededExecutionCore(t)
	if _, err := c.store.DB().Exec("UPDATE targets SET host='old-host', privilege_user='fixture-admin', privilege_policy='always_allow' WHERE id='termux-main'"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.store.AddGrant(ctx, registry.Grant{ClientID: "test-client", TargetID: "termux-main", ProjectID: "MCP_Local", Capability: "target_admin", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	shim := filepath.Join(dir, "ssh")
	counter := filepath.Join(dir, "users")
	script := fmt.Sprintf(`#!/bin/sh
host=''; user=''; log=''; prev=''
for arg; do
 if [ "$prev" = -E ]; then log="$arg"; fi; prev="$arg"
 case "$arg" in HostName=*) host=$(printf '%%s' "$arg" | sed 's/^HostName=//');; User=*) user=$(printf '%%s' "$arg" | sed 's/^User=//');; esac
done
printf '%%s\n' "$user" >> %q
if [ "$host" = new-host ]; then printf 'fixture execution\n'; exit 0; fi
printf '%%s\n' 'ssh: connect to host old-host port 8022: Connection refused' >> "$log"
exit 255
`, counter)
	if err := os.WriteFile(shim, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	ssh := remote.NewSSHTransport()
	ssh.SSHBinary = shim
	ssh.Store = c.store
	f := &bootRecoveryTransport{Transport: ssh, boot: "boot-old", alternate: true}
	ssh.Discovery = changedBootDiscovery{f: f, newBoot: "boot-new"}
	c.remote = f
	result := c.Invoke(ctx, Invocation{ClientID: "test-client", RequestID: "fixture-alternate"}, "run_command", map[string]any{"target": "termux-main", "project": "MCP_Local", "command": "fixture", "privilege": "required"})
	users, err := os.ReadFile(counter)
	if result["ok"] != true || err != nil || string(users) != "fixture-admin\nfixture-admin\n" {
		t.Errorf("alternate login recovery incorrect: %+v %q %v", result, users, err)
	}
	target, err := c.store.GetTargetRecord(ctx, "termux-main", false)
	if err != nil || target.Host != "new-host" || target.User != "u0_a123" || target.PrivilegeUser != "fixture-admin" {
		t.Errorf("registry account changed: %+v %v", target, err)
	}
}
