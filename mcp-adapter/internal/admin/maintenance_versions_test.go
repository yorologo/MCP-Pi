package admin

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"mcp-gateway-adapter/internal/buildinfo"
	"mcp-gateway-adapter/internal/core"
	"mcp-gateway-adapter/internal/registry"
)

func TestMaintenanceContractVersions(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	f := &adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	info := buildinfo.Current()
	sdk := info.MCPSDKVersion
	if sdk == "" {
		sdk = "unknown"
	}
	for _, lang := range []string{"en", "es", "pt"} {
		t.Run(lang, func(t *testing.T) {
			if err := store.SetSetting(context.Background(), "admin_language", lang); err != nil {
				t.Fatal(err)
			}
			rec := f.local(http.MethodGet, "/maintenance", nil)
			if rec.Code != http.StatusOK || rec.Header().Get("Content-Language") != lang {
				t.Fatalf("maintenance status=%d language=%q", rec.Code, rec.Header().Get("Content-Language"))
			}
			body := rec.Body.String()
			fields := map[string]string{
				"Gateway Version:":           info.GatewayVersion,
				"Core API:":                  fmt.Sprintf("v%d", info.CoreAPIVersion),
				"Bridge API:":                fmt.Sprintf("v%d", info.BridgeAPIVersion),
				"Tool Catalog:":              fmt.Sprintf("v%d (%d %s", info.ToolCatalogVersion, len(core.CatalogTools()), translateAdmin(lang, "tools)")),
				"Supported Registry Schema:": fmt.Sprintf("v%d", registry.SchemaVersion),
				"MCP Protocol:":              info.MCPProtocol,
				"MCP SDK:":                   "go-sdk " + sdk,
			}
			for label, want := range fields {
				_, row, found := strings.Cut(body, translateAdmin(lang, label)+"</span>")
				row, _, _ = strings.Cut(row, "</div>")
				_, value, hasSpan := strings.Cut(row, ">")
				value, _, _ = strings.Cut(value, "</span>")
				if !found || !hasSpan || value != want {
					t.Errorf("%s: value=%q want=%q (found=%v)", label, value, want, found)
				}
			}
			if !strings.Contains(body, translateAdmin(lang, "Versions supported by this gateway binary; not a live client compatibility check.")) {
				t.Error("missing distinction between supported versions and verified client compatibility")
			}
		})
	}
}
