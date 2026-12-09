package core

import (
	"context"
	"testing"
	"time"

	"mcp-gateway-adapter/internal/registry"
	"mcp-gateway-adapter/internal/remote"
)

type blockingDirectoryRemote struct {
	*fakeRemote
	entered chan struct{}
	release chan struct{}
}

func (f *blockingDirectoryRemote) ResolveCanonicalPath(_ context.Context, _ registry.Target, path string, _ time.Duration) (string, error) {
	return path, nil
}
func (f *blockingDirectoryRemote) ListDirectory(ctx context.Context, _ registry.Target, _ string, _ int, _ time.Duration) ([]remote.DirectoryEntry, error) {
	select {
	case f.entered <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case <-f.release:
		return []remote.DirectoryEntry{}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestInvocationAdmissionRejectsOverloadBeforeRemoteWork(t *testing.T) {
	base, _, _ := seededRemoteCore(t)
	f := &blockingDirectoryRemote{fakeRemote: &fakeRemote{}, entered: make(chan struct{}, 3), release: make(chan struct{})}
	c := NewWithRemote(base.store, base.config, f)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	args := map[string]any{"target": "t", "project": "p", "relative_path": "."}
	invoke := func(actor string) map[string]any {
		return c.Invoke(ctx, Invocation{ClientID: actor, RequestID: "req-admission"}, "list_directory", args)
	}
	results := make(chan map[string]any, 2)
	for i := 0; i < InvocationConcurrencyLimit; i++ {
		go func() { results <- invoke("local") }()
		select {
		case <-f.entered:
		case <-ctx.Done():
			t.Fatal("operation did not enter remote fixture")
		}
	}
	busy := invoke("local")
	code, _ := invokeError(t, busy)
	if code != "GATEWAY_BUSY" || busy["request_id"] != "req-admission" {
		t.Fatalf("unexpected busy response %#v", busy)
	}
	select {
	case <-f.entered:
		t.Fatal("busy operation reached remote")
	default:
	}
	denied := invoke("NONE")
	code, _ = invokeError(t, denied)
	if code != "TOOL_NOT_ALLOWED" {
		t.Fatalf("overload changed authorization precedence %#v", denied)
	}
	health := c.Invoke(ctx, Invocation{ClientID: "local"}, "health", nil)
	if health["ok"] != true {
		t.Fatalf("health unavailable during overload %#v", health)
	}
	close(f.release)
	for i := 0; i < InvocationConcurrencyLimit; i++ {
		select {
		case r := <-results:
			if r["ok"] != true {
				t.Fatalf("admitted operation failed %#v", r)
			}
		case <-ctx.Done():
			t.Fatal("admitted operation did not return")
		}
	}
	if r := invoke("local"); r["ok"] != true {
		t.Fatalf("slot not released %#v", r)
	}
}

func TestInvocationAdmissionReleasesAfterValidationFailure(t *testing.T) {
	c, _, _ := seededRemoteCore(t)
	for i := 0; i < InvocationConcurrencyLimit+2; i++ {
		r := c.Invoke(context.Background(), Invocation{ClientID: "local"}, "read_file", nil)
		code, _ := invokeError(t, r)
		if code != "INVALID_ARGUMENTS" {
			t.Fatalf("invalid invocation leaked capacity: %#v", r)
		}
	}
	if len(c.invocationSlots) != 0 {
		t.Fatal("slot leaked")
	}
}
