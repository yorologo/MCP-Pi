package main

import (
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"mcp-gateway-adapter/internal/buildinfo"
	"mcp-gateway-adapter/internal/core"
	"mcp-gateway-adapter/internal/registry"
	"mcp-gateway-adapter/internal/remote"
)

// Real in-process bridge/Core/SQLite and POSIX transport command producer;
// the SSH shim is deliberately local and all file effects are disposable.
func wireFixture(t *testing.T) (*BridgeConfig, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX fixture")
	}
	b := getTestBridgeConfig(t)
	ctx := context.Background()
	store, err := registry.OpenStore(ctx, b.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	root := t.TempDir()
	if _, err = store.DB().Exec("INSERT INTO targets(id,display_name,platform,host,port,user,privilege_policy,enabled) VALUES('fixture','Fixture','linux','127.0.0.1',22,'tester','never',1)"); err != nil {
		t.Fatal(err)
	}
	if _, err = store.DB().Exec("INSERT INTO projects(id,target_id,display_name,root,read_enabled,write_enabled,enabled) VALUES('fixture','fixture','Fixture',?,1,1,1)", root); err != nil {
		t.Fatal(err)
	}
	if err = store.SetSetting(ctx, "writes_enabled", "true"); err != nil {
		t.Fatal(err)
	}
	shim := filepath.Join(t.TempDir(), "local-ssh")
	if err = os.WriteFile(shim, []byte("#!/bin/sh\nfor last; do :; done\nexec sh -c \"$last\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	transport := &remote.SSHTransport{SSHBinary: shim, IdentityFile: filepath.Join(t.TempDir(), "unused"), MaxOutputBytes: 262144, DefaultTimeout: 5 * time.Second}
	b.Core = core.NewWithRemote(store, core.Config{GatewayVersion: buildinfo.GatewayVersion, CoreAPIVersion: buildinfo.CoreAPIVersion, ToolCatalogVersion: buildinfo.ToolCatalogVersion, MCPProtocol: buildinfo.MCPProtocol, DBPath: b.DBPath}, transport)
	return b, root
}
func expectWireInvalid(t *testing.T, b *BridgeConfig, tool string, raw []byte) {
	t.Helper()
	out, isErr, err := b.CallBridge(context.Background(), tool, raw, "wire-fixture")
	var result map[string]any
	if err != nil || json.Unmarshal(out, &result) != nil {
		t.Fatalf("invalid bridge reply: %v", err)
	}
	detail, _ := result["error"].(map[string]any)
	recovery, _ := detail["recovery"].(map[string]any)
	if !isErr || detail["code"] != "INVALID_ARGUMENTS" || recovery["operation_state"] != "not_started" || result["request_id"] != "wire-fixture" {
		t.Errorf("ambiguous wire accepted: isErr=%t error=%v", isErr, detail)
	}
}
func TestWireAmbiguityNeverDispatchesWrite(t *testing.T) {
	for _, tc := range []struct{ name, fields string }{
		{"duplicate-dry-run", `"relative_path":"fixture.txt","content":"fixture","create":true,"dry_run":true,"dry_run":false`},
		{"escaped-duplicate", `"relative_path":"fixture.txt","content":"fixture","create":true,"dry_run":true,"dr\u0079_run":false`},
		{"duplicate-content", `"relative_path":"fixture.txt","content":"first","content":"second","create":true`},
		{"invalid-name-surrogate", `"relative_path":"fixture-\ud800.txt","content":"fixture","create":true`},
		{"invalid-content-surrogate", `"relative_path":"fixture.txt","content":"\udc00","create":true`},
		{"invalid-utf8", `"relative_path":"fixture.txt","content":"` + "\xff" + `","create":true`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, root := wireFixture(t)
			raw := []byte(`{"target":"fixture","project":"fixture",` + tc.fields + `}`)
			expectWireInvalid(t, b, "write_file", raw)
			entries, err := os.ReadDir(root)
			if err != nil || len(entries) != 0 {
				t.Errorf("ambiguous request changed fixture: %d entries, %v", len(entries), err)
			}
		})
	}
}
func TestWireAmbiguityRejectsNestedNamesAndNull(t *testing.T) {
	b := getTestBridgeConfig(t)
	for _, raw := range []string{`null`, `{"x":{"a":1,"a":2}}`, `{"x":[{"a":1,"\u0061":2}]}`, `{"x":{"\ud800":1}}`, `{"x":"\ud800x"}`} {
		expectWireInvalid(t, b, "health", []byte(raw))
	}
	for _, raw := range []string{"", `{}`, `{"x":"\ud83d\ude00"}`, `{"x":"�","y":"\\ud800"}`, `{"x":{"a":true},"y":[{"a":false}]}`} {
		out, isErr, err := b.CallBridge(context.Background(), "health", []byte(raw), "wire-valid")
		if err != nil || isErr || !strings.Contains(string(out), `"ok":true`) {
			t.Errorf("valid wire rejected: %s %v", out, err)
		}
	}
}

func TestWireValidUnicodeAndPreviewRemainExact(t *testing.T) {
	b, root := wireFixture(t)
	const content = "é😀�\\ud800\n"
	// A real surrogate pair and literal replacement rune must survive, and
	// escaped backslash-u is a literal string, not an invalid surrogate.
	for _, dryRun := range []bool{true, false} {
		raw := []byte(`{"target":"fixture","project":"fixture","relative_path":"fixture-\ud83d\ude00.txt","content":"é\ud83d\ude00�\\ud800\n","create":true,"dry_run":` + map[bool]string{true: "true", false: "false"}[dryRun] + `}`)
		out, isErr, err := b.CallBridge(context.Background(), "write_file", raw, "wire-valid-write")
		if err != nil || isErr {
			t.Fatalf("valid args rejected: %s %v", out, err)
		}
		path := filepath.Join(root, "fixture-😀.txt")
		data, readErr := os.ReadFile(path)
		if dryRun {
			if !os.IsNotExist(readErr) {
				t.Fatalf("dry run wrote fixture: %v", readErr)
			}
		} else if readErr != nil || string(data) != content {
			t.Fatalf("valid content changed: %q %v", data, readErr)
		}
	}
}

// The registered MCP handler carries the raw argument object into Core and
// returns structured tool-level failure (not a protocol/transport error).
func TestWireRawMCPHandlerRejectsDuplicate(t *testing.T) {
	b, root := wireFixture(t)
	state := NewAdapterState()
	state.SetReady(true, "fixture", nil)
	handler := makeToolHandler("write_file", b, state)
	req := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: "write_file", Arguments: json.RawMessage(`{"target":"fixture","project":"fixture","relative_path":"fixture.txt","content":"fixture","create":true,"dry_run":true,"dry_run":false}`)}}
	result, err := handler(context.Background(), req)
	if err != nil || result == nil || !result.IsError {
		t.Fatalf("bad MCP result: %v", err)
	}
	structured, ok := result.StructuredContent.(map[string]any)
	if !ok {
		t.Fatal("missing structured result")
	}
	detail, _ := structured["error"].(map[string]any)
	recovery, _ := detail["recovery"].(map[string]any)
	if detail["code"] != "INVALID_ARGUMENTS" || recovery["operation_state"] != "not_started" || structured["request_id"] == "" {
		t.Fatalf("bad envelope %+v", structured)
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		t.Fatal("ambiguous raw MCP request dispatched")
	}
}
func BenchmarkWireArgumentDecoder(b *testing.B) {
	raw, err := json.Marshal(map[string]any{"target": "fixture", "project": "fixture", "content": strings.Repeat("é😀fixture", 20000), "dry_run": true})
	if err != nil {
		b.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		decode func([]byte, *map[string]any) error
	}{
		{"legacy", func(raw []byte, out *map[string]any) error { return json.Unmarshal(raw, out) }},
		{"strict", func(raw []byte, out *map[string]any) error { return jsonv2.Unmarshal(raw, out) }},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.SetBytes(int64(len(raw)))
			b.ReportAllocs()
			for b.Loop() {
				var decoded map[string]any
				if err := tc.decode(raw, &decoded); err != nil || decoded["dry_run"] != true {
					b.Fatal("invalid fixture")
				}
			}
		})
	}
}
