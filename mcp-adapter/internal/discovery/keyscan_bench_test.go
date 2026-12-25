package discovery

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Synthetic transport only: compare Go allocation cost, not network latency.
func BenchmarkKeyscanLargeTranscript(b *testing.B)  { benchmarkKeyscanTranscript(b, 16384) }
func BenchmarkKeyscanNormalTranscript(b *testing.B) { benchmarkKeyscanTranscript(b, 5) }

func benchmarkKeyscanTranscript(b *testing.B, lines int) {
	dir := b.TempDir()
	path := filepath.Join(dir, "fixture")
	const line = "fixture.test ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
	if err := os.WriteFile(path, []byte(line+strings.Repeat("#"+strings.Repeat("x", 62)+"\n", lines)), 0600); err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ssh-keyscan"), []byte("#!/bin/sh\nexec /bin/cat '"+path+"'\n"), 0700); err != nil {
		b.Fatal(err)
	}
	b.Setenv("PATH", dir)
	d := NewTargetDiscovery(filepath.Join(dir, "known_hosts"))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = d.GetRemoteHostKeys("fixture.test", 22, 0)
	}
}
