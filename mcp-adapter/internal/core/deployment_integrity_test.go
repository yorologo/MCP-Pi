package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDeploymentProvenanceRejectsAmbiguousRecordAndUnobservedDigest(t *testing.T) {
	const commit = "0123456789abcdef0123456789abcdef01234567"
	payload := []byte("synthetic runtime")
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])
	valid := fmt.Sprintf(`"commit":%q,"adapter_sha256":%q,"runtime":"go-only","verified":true`, commit, digest)
	for _, tc := range []struct {
		name, record, marker                string
		cancelled, wantVerified, wantDigest bool
	}{
		{"valid", "{" + valid + "}", commit, false, true, true},
		{"duplicate-verified", `{"verified":false,` + valid + "}", commit, false, false, false},
		{"duplicate-commit", `{"commit":"not-the-commit",` + valid + "}", commit, false, false, false},
		{"duplicate-adapter", `{"adapter_sha256":"wrong",` + valid + "}", commit, false, false, false},
		{"duplicate-runtime", `{"runtime":"legacy",` + valid + "}", commit, false, false, false},
		{"duplicate-escaped", `{"verifi\u0065d":false,` + valid + "}", commit, false, false, false},
		{"short-commit", "{" + strings.Replace(valid, commit, "abc123", 1) + "}", "abc123", false, false, false},
		{"nonhex-commit", "{" + strings.Replace(valid, commit, strings.Repeat("z", 40), 1) + "}", strings.Repeat("z", 40), false, false, false},
		{"invalid-adapter-hash", "{" + strings.Replace(valid, digest, strings.Repeat("z", 64), 1) + "}", commit, false, false, false},
		{"short-adapter-hash", "{" + strings.Replace(valid, digest, "abc123", 1) + "}", commit, false, false, false},
		{"forged-current-digest-cancelled", "{" + valid + `,"live_adapter_sha256":"forged"}`, commit, true, false, false},
		{"forged-current-digest-mismatched-commit", "{" + valid + `,"live_adapter_sha256":"forged"}`, strings.Repeat("a", 40), false, false, false},
		{"invalid-utf8", "{" + valid + `,"note":"` + "\xff" + `"}`, commit, false, false, false},
		{"trailing-object", "{" + valid + "}{}", commit, false, false, false},
		{"recorded-metadata-only", "{" + valid + `,"live_adapter_sha256":"forged","verification_message":"forged"}`, commit, false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("MCP_GATEWAY_HOME", home)
			dir := filepath.Join(home, "mcp-gateway")
			if err := os.MkdirAll(filepath.Join(dir, "bin"), 0700); err != nil {
				t.Fatal(err)
			}
			for name, data := range map[string][]byte{".deployment.json": []byte(tc.record), ".deployed-git-sha": []byte(tc.marker + "\n"), "bin/mcp-gateway-adapter": payload} {
				if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.cancelled {
				cancel()
			}
			got := loadDeploymentProvenance(ctx)
			if got["verified"] != tc.wantVerified {
				t.Errorf("verified=%v; want %v: %#v", got["verified"], tc.wantVerified, got)
			}
			if tc.wantDigest && got["live_adapter_sha256"] != digest || !tc.wantDigest && got["live_adapter_sha256"] != nil {
				t.Errorf("incorrect live fingerprint %v; want observed=%v", got["live_adapter_sha256"], tc.wantDigest)
			}
			if !tc.wantVerified && got["verification_message"] == nil {
				t.Error("missing failure reason")
			}
		})
	}
}

func BenchmarkDeploymentInvalidDigest(b *testing.B) {
	const commit = "0123456789abcdef0123456789abcdef01234567"
	home := b.TempDir()
	b.Setenv("MCP_GATEWAY_HOME", home)
	dir := filepath.Join(home, "mcp-gateway")
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0700); err != nil {
		b.Fatal(err)
	}
	for name, data := range map[string]string{".deployment.json": fmt.Sprintf(`{"commit":%q,"adapter_sha256":"malformed","runtime":"go-only","verified":true}`, commit), ".deployed-git-sha": commit + "\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			b.Fatal(err)
		}
	}
	f, err := os.Create(filepath.Join(dir, "bin", "mcp-gateway-adapter"))
	if err != nil {
		b.Fatal(err)
	}
	if err := f.Truncate(16 * 1024 * 1024); err != nil {
		b.Fatal(err)
	}
	if err := f.Close(); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if got := loadDeploymentProvenance(context.Background()); got["verified"] != false {
			b.Fatal("invalid digest verified")
		}
	}
}
