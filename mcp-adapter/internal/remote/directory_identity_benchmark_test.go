package remote

import (
	"fmt"
	"strings"
	"testing"
)

// Bound the cost of validating the largest normal listing request.
func BenchmarkPOSIXDirectoryIdentity(b *testing.B) {
	var frame strings.Builder
	for i := 199; i >= 0; i-- {
		fmt.Fprintf(&frame, "entry-%03d-é.txt\x00f\x00123\x00", i)
	}
	frame.WriteByte(0)
	data := frame.String()
	b.ReportAllocs()
	for b.Loop() {
		got, err := parsePOSIXDirectoryListing(data, 200)
		if err != nil || len(got) != 200 {
			b.Fatalf("invalid benchmark fixture: %v", err)
		}
	}
}
