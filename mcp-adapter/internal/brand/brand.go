// Package brand provides the canonical, offline MCP-Pi identity.
package brand

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"fmt"
	"net/http"
	"time"
)

//go:embed assets/mini-web.svg
var primary []byte

const Primary = "mini-web.svg"

func Icon() []byte {
	return append([]byte(nil), primary...)
}

var primaryDataURI = "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString(primary)

func IconDataURI() string { return primaryDataURI }

var primaryETag = fmt.Sprintf(`"%x"`, sha256.Sum256(primary))

// ServeIcon exposes only the fixed public branding resource.
func ServeIcon(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, no-cache")
	w.Header().Del("Pragma")
	w.Header().Set("ETag", primaryETag)
	http.ServeContent(w, r, Primary, time.Time{}, bytes.NewReader(primary))
}
