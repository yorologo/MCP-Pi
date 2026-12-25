package core

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mcp-gateway-adapter/internal/buildinfo"
)

func validReadyFixture() string {
	return fmt.Sprintf(`{"status":"ready","bridge_api_version":%d,"core_api_version":%d,"gateway_version":%q,"protocol":%q}`, buildinfo.BridgeAPIVersion, buildinfo.CoreAPIVersion, buildinfo.GatewayVersion, buildinfo.MCPProtocol)
}

func TestHTTPMCPReadinessEvidence(t *testing.T) {
	valid := validReadyFixture()
	for _, tc := range []struct {
		name, typ, body string
		code            int
		want            bool
	}{
		{"valid", "application/json", valid, 200, true},
		{"valid parameter", "application/json; charset=utf-8", valid + "\n", 200, true},
		{"invalid UTF-8", "application/json", strings.Replace(valid, "{", "{\"extra\":\"\xff\",", 1), 200, false},
		{"additional field", "application/json", strings.Replace(valid, "{", `{"future":{"nested":true},`, 1), 200, true},
		{"exact bound", "application/json", valid + strings.Repeat(" ", readinessBodyLimit-len(valid)), 200, true},
		{"bound plus one", "application/json", valid + strings.Repeat(" ", readinessBodyLimit-len(valid)+1), 200, false},
		{"unavailable", "application/json", valid, 503, false},
		{"html", "text/html", "<html>private-fixture</html>", 200, false},
		{"wrong media type", "text/plain", valid, 200, false},
		{"not ready", "application/json", strings.Replace(valid, `"ready"`, `"not_ready"`, 1), 200, false},
		{"liveness", "application/json", `{"status":"alive"}`, 200, false},
		{"absent versions", "application/json", `{"status":"ready"}`, 200, false},
		{"wrong bridge", "application/json", strings.Replace(valid, fmt.Sprintf(`"bridge_api_version":%d`, buildinfo.BridgeAPIVersion), `"bridge_api_version":999`, 1), 200, false},
		{"wrong core", "application/json", strings.Replace(valid, fmt.Sprintf(`"core_api_version":%d`, buildinfo.CoreAPIVersion), `"core_api_version":999`, 1), 200, false},
		{"wrong gateway", "application/json", strings.Replace(valid, buildinfo.GatewayVersion, "0.0.0", 1), 200, false},
		{"wrong protocol", "application/json", strings.Replace(valid, buildinfo.MCPProtocol, "bad-protocol", 1), 200, false},
		{"wrong type", "application/json", strings.Replace(valid, fmt.Sprintf(`"core_api_version":%d`, buildinfo.CoreAPIVersion), `"core_api_version":"1"`, 1), 200, false},
		{"null version", "application/json", strings.Replace(valid, fmt.Sprintf(`"core_api_version":%d`, buildinfo.CoreAPIVersion), `"core_api_version":null`, 1), 200, false},
		{"case variant", "application/json", strings.Replace(valid, `"status"`, `"Status"`, 1), 200, false},
		{"duplicate version", "application/json", strings.Replace(valid, "{", `{"core_api_version":999,`, 1), 200, false},
		{"duplicate status", "application/json", strings.Replace(valid, "{", `{"status":"not_ready",`, 1), 200, false},
		{"trailing JSON", "application/json", valid + `{}`, 200, false},
		{"truncated", "application/json", valid[:len(valid)-1], 200, false},
		{"oversize", "application/json", valid + strings.Repeat(" ", 8192), 200, false},
		{"empty", "application/json", "", 200, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", tc.typ)
				w.WriteHeader(tc.code)
				fmt.Fprint(w, tc.body)
			}))
			defer ts.Close()
			got, msg := httpEndpointReady(context.Background(), ts.URL+"/ready")
			if got != tc.want || strings.Contains(msg, "private-fixture") || strings.Contains(msg, "bad-protocol") {
				t.Errorf("ready=%v want=%v message=%q", got, tc.want, msg)
			}
		})
	}
}

func TestHTTPReadinessRedirectScope(t *testing.T) {
	var otherCalls atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, validReadyFixture())
	}))
	defer other.Close()
	for _, tc := range []struct {
		name, path, location string
		want                 bool
		calls                int32
	}{
		{"MCP external", "/ready", other.URL + "/ready", false, 1},
		{"MCP local", "/ready", "/other", false, 1},
		{"Admin external", "/login", other.URL + "/setup", false, 1},
		{"Admin unexpected route", "/login", "/other", false, 1},
		{"Admin bootstrap", "/login", "/setup", true, 2},
		{"Admin bootstrap query", "/login", "/setup?unexpected=1", false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			otherCalls.Store(0)
			var calls atomic.Int32
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path == tc.path {
					http.Redirect(w, r, tc.location, http.StatusFound)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, validReadyFixture())
			}))
			defer ts.Close()
			got, msg := httpEndpointReady(context.Background(), ts.URL+tc.path)
			if got != tc.want || calls.Load() != tc.calls || otherCalls.Load() != 0 {
				t.Errorf("ready=%v same=%d external=%d message=%q", got, calls.Load(), otherCalls.Load(), msg)
			}
		})
	}
}

func TestHTTPReadinessIncompleteBodyAndCancellation(t *testing.T) {
	t.Run("short body", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Length", "999")
			fmt.Fprint(w, validReadyFixture())
		}))
		defer ts.Close()
		if got, msg := httpEndpointReady(context.Background(), ts.URL+"/ready"); got {
			t.Errorf("incomplete body marked ready: %s", msg)
		}
	})
	t.Run("cancel during body", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}))
		defer ts.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		start := time.Now()
		got, msg := httpEndpointReady(ctx, ts.URL+"/ready")
		if got || time.Since(start) > time.Second {
			t.Errorf("cancelled body observation ready=%v elapsed=%s msg=%s", got, time.Since(start), msg)
		}
	})
}

func TestHTTPReadinessAdminBootstrapStopsAtSecondRedirect(t *testing.T) {
	var calls atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path == "/login" {
			http.Redirect(w, r, "/setup", http.StatusFound)
			return
		}
		http.Redirect(w, r, "/login", http.StatusFound)
	}))
	defer ts.Close()
	got, msg := httpEndpointReady(context.Background(), ts.URL+"/login")
	if got || calls.Load() != 2 {
		t.Fatalf("ready=%v requests=%d message=%s", got, calls.Load(), msg)
	}
}

func FuzzMCPReadinessEvidence(f *testing.F) {
	f.Add([]byte(validReadyFixture()))
	f.Add([]byte(`{"status":"ready","status":"not_ready"}`))
	f.Add([]byte("invalid"))
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > readinessBodyLimit {
			return
		}
		if validMCPReadiness(body) {
			var got map[string]any
			if err := json.Unmarshal(body, &got); err != nil || got["status"] != "ready" ||
				got["gateway_version"] != buildinfo.GatewayVersion || got["protocol"] != buildinfo.MCPProtocol ||
				got["bridge_api_version"] != float64(buildinfo.BridgeAPIVersion) ||
				got["core_api_version"] != float64(buildinfo.CoreAPIVersion) {
				t.Fatalf("accepted invalid evidence: %q / %v", body, err)
			}
		}
	})
}

func BenchmarkMCPReadinessEvidence(b *testing.B) {
	body := []byte(validReadyFixture())
	b.ReportAllocs()
	for b.Loop() {
		if !validMCPReadiness(body) {
			b.Fatal("valid fixture rejected")
		}
	}
}
