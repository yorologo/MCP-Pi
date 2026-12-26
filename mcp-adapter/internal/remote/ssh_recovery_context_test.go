package remote

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"mcp-gateway-adapter/internal/discovery"
	"mcp-gateway-adapter/internal/registry"
)

type revisionChangingDiscoverer struct {
	change func() error
	calls  int
}

func (d *revisionChangingDiscoverer) FindMovedTarget(_ context.Context, _ discovery.TargetConfig) (*discovery.DiscoveryResult, error) {
	d.calls++
	if d.change != nil {
		if err := d.change(); err != nil {
			return nil, err
		}
	}
	return &discovery.DiscoveryResult{Status: "IDENTITY_MATCH", NewHost: "new-host", NewPort: 22, Method: "fixture", Fingerprint: "SHA256:fixture"}, nil
}
func TestSSHRecoveryRejectsChangedTargetContext(t *testing.T) {
	for _, tc := range []struct {
		name, sql          string
		before, afterAudit bool
		wantEndpoint       string
	}{
		{"disabled", "UPDATE targets SET enabled=0 WHERE id='pc'", false, false, "old-host"},
		{"user", "UPDATE targets SET user='new-user' WHERE id='pc'", false, false, "old-host"},
		{"alias", "UPDATE targets SET ssh_alias='new-alias' WHERE id='pc'", false, false, "old-host"},
		{"privilege", "UPDATE targets SET privilege_user='new-admin',privilege_policy='never' WHERE id='pc'", false, false, "old-host"},
		{"platform", "UPDATE targets SET platform='windows' WHERE id='pc'", false, false, "old-host"},
		{"concurrent_endpoint_and_user", "UPDATE targets SET host='new-host',user='new-user' WHERE id='pc'", false, false, "new-host"},
		{"disabled_before_discovery", "UPDATE targets SET enabled=0 WHERE id='pc'", true, false, "old-host"},
		{"after_endpoint_audit", "CREATE TRIGGER change_after_repair AFTER INSERT ON activity WHEN NEW.action='target_endpoint_recovered' BEGIN UPDATE targets SET user='new-user' WHERE id='pc'; END", false, true, "new-host"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			initial := registry.Target{ID: "pc", Host: "old-host", Port: 22, User: "user", Platform: "linux", Enabled: true, PrivilegeUser: "fixture-admin", PrivilegePolicy: "ask_always"}
			store := newSSHRecoveryStore(t, initial)
			target, err := store.GetTargetRecord(ctx, "pc", false)
			if err != nil {
				t.Fatal(err)
			}
			change := func() error { _, err := store.DB().Exec(tc.sql); return err }
			disc := &revisionChangingDiscoverer{change: change}
			if tc.before || tc.afterAudit {
				if err := change(); err != nil {
					t.Fatal(err)
				}
				disc.change = nil
			}
			shim, counter := recoverySSHShim(t, true, "ssh: connect to host old-host port 22: Connection refused")
			tr := NewSSHTransport()
			tr.SSHBinary = shim
			tr.Store = store
			tr.Discovery = disc
			result, err := tr.RunCommand(ctx, target, "fixture", CommandOptions{Timeout: 5 * time.Second})
			if err == nil || ErrorCode(err) != "SSH_RECOVERY_CONTEXT_CHANGED" {
				t.Errorf("stale target retry not denied: %+v %v", result, err)
			}
			data, e := os.ReadFile(counter)
			if e != nil || strings.TrimSpace(string(data)) != "1" {
				t.Errorf("unexpected SSH attempts %q %v", data, e)
			}
			if tc.before && disc.calls != 0 {
				t.Errorf("already revoked Target triggered discovery: %d", disc.calls)
			}
			saved, err := store.GetTargetRecord(ctx, "pc", true)
			if err != nil || saved.Host != tc.wantEndpoint {
				t.Errorf("endpoint changed unexpectedly: %+v %v", saved, err)
			}
			var n int
			if err := store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='target_endpoint_recovered'").Scan(&n); err != nil {
				t.Fatal(err)
			}
			want := 0
			if tc.afterAudit {
				want = 1
			}
			if n != want {
				t.Errorf("recovery audit count=%d want %d", n, want)
			}
		})
	}
}

func TestSSHRecoveryAcceptsSameContextConcurrentEndpointMove(t *testing.T) {
	ctx := context.Background()
	store := newSSHRecoveryStore(t, registry.Target{ID: "pc", Host: "old-host", Port: 22, User: "user", Platform: "linux", Enabled: true})
	target, err := store.GetTargetRecord(ctx, "pc", false)
	if err != nil {
		t.Fatal(err)
	}
	disc := &revisionChangingDiscoverer{change: func() error {
		_, err := store.DB().Exec("UPDATE targets SET host='new-host' WHERE id='pc'")
		return err
	}}
	shim, counter := recoverySSHShim(t, true, "ssh: connect to host old-host port 22: Connection refused")
	tr := NewSSHTransport()
	tr.SSHBinary = shim
	tr.Store = store
	tr.Discovery = disc
	result, err := tr.RunCommand(ctx, target, "fixture", CommandOptions{Timeout: 5 * time.Second})
	data, e := os.ReadFile(counter)
	if err != nil || !result.OK() || e != nil || strings.TrimSpace(string(data)) != "2" {
		t.Fatalf("valid recovery failed: %+v %v %q %v", result, err, data, e)
	}
	var n int
	if err := store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='target_endpoint_recovered'").Scan(&n); err != nil || n != 0 {
		t.Errorf("unperformed update was audited: %d %v", n, err)
	}
}

func TestPrivilegedSSHProbeRecoveryRejectsChangedOrdinaryLogin(t *testing.T) {
	for _, change := range []bool{false, true} {
		t.Run(fmt.Sprint(change), func(t *testing.T) {
			ctx := context.Background()
			store := newSSHRecoveryStore(t, registry.Target{ID: "pc", Host: "old-host", Port: 22, User: "user", PrivilegeUser: "fixture-admin", PrivilegePolicy: "ask_always", Platform: "linux", Enabled: true})
			target, err := store.GetTargetRecord(ctx, "pc", false)
			if err != nil {
				t.Fatal(err)
			}
			disc := &revisionChangingDiscoverer{}
			if change {
				disc.change = func() error {
					_, err := store.DB().Exec("UPDATE targets SET user='new-user' WHERE id='pc'")
					return err
				}
			}
			shim, counter := recoverySSHShim(t, true, "ssh: connect to host old-host port 22: Connection refused")
			script, err := os.ReadFile(shim)
			if err != nil {
				t.Fatal(err)
			}
			modified := strings.Replace(string(script), "printf 'recovered\\n'; exit 0", "printf '0\\n'; exit 0", 1)
			if modified == string(script) {
				t.Fatal("fixture unchanged")
			}
			if err := os.WriteFile(shim, []byte(modified), 0700); err != nil {
				t.Fatal(err)
			}
			tr := NewSSHTransport()
			tr.SSHBinary = shim
			tr.Store = store
			tr.Discovery = disc
			level, ready, reason := tr.probePrivilegedSSH(ctx, target, time.Second*5)
			data, e := os.ReadFile(counter)
			if change {
				if ready || level != "" || e != nil || strings.TrimSpace(string(data)) != "1" {
					t.Errorf("stale alternate probe accepted: %s %v %s attempts=%s", level, ready, reason, data)
				}
			} else if !ready || level != "root" || e != nil || strings.TrimSpace(string(data)) != "2" {
				t.Errorf("valid alternate recovery failed: %s %v %s attempts=%s", level, ready, reason, data)
			}
		})
	}
}
