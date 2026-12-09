package core

import (
	"os"
	"path/filepath"
	"testing"
)

func TestZRAMStatsUsesKernelMMStat(t *testing.T) {
	dir := t.TempDir()
	if got := readZRAMStats(dir); got.Available {
		t.Fatal("absent zram reported available")
	}
	if err := os.WriteFile(filepath.Join(dir, "mm_stat"), []byte("33554432 2097152 5242880 0 83886080 0 1000 20 300\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "comp_algorithm"), []byte("lzo-rle lzo lz4 [zstd]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got := readZRAMStats(dir)
	if !got.Available || got.OriginalBytes != 33554432 || got.CompressedBytes != 2097152 || got.AllocatedBytes != 5242880 || got.PeakAllocatedBytes != 83886080 || got.Algorithm != "zstd" || got.AllocatedMiB != 5 {
		t.Fatalf("incorrect stats %+v", got)
	}
	for _, raw := range []string{"", "1 2 3", "1 2 -1 0 4", "1 2 no 0 4", "1 2 18446744073709551616 0 4"} {
		if err := os.WriteFile(filepath.Join(dir, "mm_stat"), []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if got := readZRAMStats(dir); got.Available {
			t.Fatal("malformed zram statistic accepted")
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "mm_stat"), []byte("0 0 0 0 0"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := readZRAMStats(dir); !got.Available || got.AllocatedBytes != 0 {
		t.Fatal("valid zero observation treated as unavailable")
	}
}
