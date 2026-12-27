package core

import (
	"context"
	"testing"
	"time"

	"mcp-gateway-adapter/internal/registry"
	"mcp-gateway-adapter/internal/remote"
)

type statusChangeTransport struct {
	*fakeRemote
	afterHostname func()
	afterFacts    func()
	factCalls     int
	hostnameCalls int
}

func (f *statusChangeTransport) RunCommand(ctx context.Context, target registry.Target, command string, options remote.CommandOptions) (remote.CommandResult, error) {
	got, err := f.fakeRemote.RunCommand(ctx, target, command, options)
	if command == "hostname" {
		f.hostnameCalls++
		if f.afterHostname != nil {
			f.afterHostname()
		}
	}
	return got, err
}
func (f *statusChangeTransport) ProbeFacts(ctx context.Context, target registry.Target, include, verify bool, timeout time.Duration) (map[string]any, error) {
	f.factCalls++
	if f.afterFacts != nil {
		f.afterFacts()
	}
	return f.fakeRemote.ProbeFacts(ctx, target, include, verify, timeout)
}

func TestTargetStatusWithholdsStaleDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		name, stmt         string
		invoke, afterFacts bool
		code               string
	}{
		{"target disabled after hostname", "UPDATE targets SET enabled=0 WHERE id='t'", false, false, "TARGET_CONFIG_CONFLICT"},
		{"endpoint changed after hostname", "UPDATE targets SET host='192.0.2.91' WHERE id='t'", false, false, "TARGET_CONFIG_CONFLICT"},
		{"privilege changed during facts", "UPDATE targets SET privilege_policy='ask_always' WHERE id='t'", false, true, "TARGET_CONFIG_CONFLICT"},
		{"grant revoked after hostname", "UPDATE grants SET enabled=0 WHERE client_id='client'", true, false, "TOOL_NOT_ALLOWED"},
		{"client disabled during facts", "UPDATE ai_clients SET enabled=0 WHERE id='client'", true, true, "TOOL_NOT_ALLOWED"},
		{"gateway disabled after hostname", "UPDATE settings SET value='false' WHERE key='gateway_enabled'", true, false, "GATEWAY_DISABLED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, f, db := seededRemoteCore(t)
			fake := &statusChangeTransport{fakeRemote: f}
			change := func() {
				if _, err := db.Exec(tc.stmt); err != nil {
					t.Fatal(err)
				}
			}
			if tc.afterFacts {
				fake.afterFacts = change
			} else {
				fake.afterHostname = change
			}
			c.remote = fake
			var got map[string]any
			if tc.invoke {
				got = c.Invoke(context.Background(), Invocation{ClientID: "client", RequestID: "fixture"}, "target_status", map[string]any{"target": "t"})
			} else {
				got = responseMap(c.TargetStatus(context.Background(), "fixture", "t"))
			}
			if got["ok"] == true {
				t.Fatalf("stale diagnostic disclosed: facts calls=%d response=%+v", fake.factCalls, got)
			}
			code, _ := invokeError(t, got)
			if code != tc.code || got["result"] != nil {
				t.Fatalf("unexpected rejection: %s %+v", code, got)
			}
			if !tc.afterFacts && fake.factCalls != 0 {
				t.Fatalf("facts started after known revocation: %d", fake.factCalls)
			}
		})
	}
}

func TestTargetStatusForRevisionRejectsBeforeRemoteProbe(t *testing.T) {
	c, f, db := seededRemoteCore(t)
	fake := &statusChangeTransport{fakeRemote: f}
	c.remote = fake
	ctx := context.Background()
	before, err := c.store.GetTargetRecord(ctx, "t", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE targets SET host='192.0.2.91' WHERE id='t'"); err != nil {
		t.Fatal(err)
	}
	got := c.TargetStatusForRevision(ctx, "fixture", "t", before.ConfigRevision())
	if got.OK || got.Error == nil || got.Error.Code != "TARGET_CONFIG_CONFLICT" || fake.hostnameCalls != 0 || fake.factCalls != 0 {
		t.Fatalf("stale selection started diagnostic: %+v calls=%d/%d", got, fake.hostnameCalls, fake.factCalls)
	}
	current, err := c.store.GetTargetRecord(ctx, "t", false)
	if err != nil {
		t.Fatal(err)
	}
	got = c.TargetStatusForRevision(ctx, "fixture", "t", current.ConfigRevision())
	if !got.OK || fake.hostnameCalls != 1 || fake.factCalls != 1 {
		t.Fatalf("current selection not observed: %+v", got)
	}
}

func TestTargetStatusCancellationWithholdsWithoutFalseConflict(t *testing.T) {
	c, f, _ := seededRemoteCore(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fake := &statusChangeTransport{fakeRemote: f, afterFacts: cancel}
	c.remote = fake
	got := c.Invoke(ctx, Invocation{ClientID: "client", RequestID: "fixture"}, "target_status", map[string]any{"target": "t"})
	if got["ok"] == true || got["result"] != nil {
		t.Fatalf("cancelled status disclosed: %+v", got)
	}
	code, _ := invokeError(t, got)
	if code != "REQUEST_CANCELLED" {
		t.Fatalf("false conflict: %s", code)
	}
}
