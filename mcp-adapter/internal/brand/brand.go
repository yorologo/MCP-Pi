// Package brand provides the canonical, offline MCP-Pi identity.
package brand

import (
	_ "embed"
	"encoding/base64"
	"net/http"
)

//go:embed assets/mini-web.svg
var primary []byte

const Primary = "mini-web.svg"

func Icon() []byte {
	return append([]byte(nil), primary...)
}

func IconDataURI() string {
	return "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString(Icon())
}

// ServeIcon exposes only the fixed public branding resource.
func ServeIcon(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method == http.MethodGet {
		_, _ = w.Write(Icon())
	}
}
