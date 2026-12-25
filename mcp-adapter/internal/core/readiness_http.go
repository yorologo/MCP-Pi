package core

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"time"
	"unicode/utf8"

	"mcp-gateway-adapter/internal/buildinfo"
)

const readinessBodyLimit = 4096

// Doctor probes fixed local endpoints. The only intended redirect is the
// first-run Admin login to setup, on the same origin.
func httpEndpointReady(ctx context.Context, endpoint string) (bool, string) {
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return false, "invalid readiness endpoint"
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			if len(via) == 1 && req.URL.Path == "/login" &&
				next.Response != nil && next.Response.StatusCode == http.StatusFound &&
				next.URL.Scheme == req.URL.Scheme && next.URL.Host == req.URL.Host &&
				next.URL.User == nil && next.URL.EscapedPath() == "/setup" &&
				next.URL.RawQuery == "" && !next.URL.ForceQuery && next.URL.Fragment == "" {
				return nil
			}
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, endpoint + " unavailable or readiness deadline exceeded"
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Sprintf("%s returned HTTP %d", endpoint, resp.StatusCode)
	}
	if req.URL.Path != "/ready" {
		// Admin is a page availability check, not proof of an authenticated
		// session or of its full rendered contents.
		return true, fmt.Sprintf("%s returned HTTP 200 at %s", endpoint, resp.Request.URL.Path)
	}

	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return false, endpoint + " returned unexpected readiness content type"
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, readinessBodyLimit+1))
	if err != nil || probeCtx.Err() != nil {
		return false, endpoint + " returned incomplete or cancelled readiness response"
	}
	if len(body) > readinessBodyLimit {
		return false, endpoint + " exceeded readiness response limit"
	}
	if !validMCPReadiness(body) {
		return false, endpoint + " returned invalid or incompatible readiness evidence"
	}
	return true, endpoint + " returned HTTP 200 with matching readiness contract"
}

// Decode the exact named fields of the small /ready response, rejecting
// duplicate keys and trailing values rather than accepting contradictory
// status/version evidence. Additional unique fields remain compatible.
func validMCPReadiness(body []byte) bool {
	if !utf8.Valid(body) {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return false
	}
	var status, gatewayVersion, protocol string
	var bridgeVersion, coreVersion int
	seen := make(map[string]bool)
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return false
		}
		seen[key] = true
		var value any
		switch key {
		case "status":
			value = &status
		case "gateway_version":
			value = &gatewayVersion
		case "protocol":
			value = &protocol
		case "bridge_api_version":
			value = &bridgeVersion
		case "core_api_version":
			value = &coreVersion
		default:
			value = new(json.RawMessage)
		}
		if err := decoder.Decode(value); err != nil {
			return false
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return false
	}
	return status == "ready" && gatewayVersion == buildinfo.GatewayVersion &&
		protocol == buildinfo.MCPProtocol && bridgeVersion == buildinfo.BridgeAPIVersion &&
		coreVersion == buildinfo.CoreAPIVersion
}
