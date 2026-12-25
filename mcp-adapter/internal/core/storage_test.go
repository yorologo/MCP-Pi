package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"syscall"
	"testing"
)

func TestDiskObservationDistinguishesUnknownAndZero(t *testing.T) {
	const gib = uint64(1 << 30)
	const mib = uint64(1 << 20)
	for _, tc := range []struct {
		name                   string
		stat                   syscall.Statfs_t
		err                    error
		valid, passed          bool
		total, free, used, pct any
		bytes                  any
	}{
		{"normal", syscall.Statfs_t{Bsize: 4096, Blocks: 524288, Bfree: 300000, Bavail: 262144}, nil, true, true, 2.0, 1.0, 1.0, 50.0, gib},
		{"threshold", syscall.Statfs_t{Bsize: 4096, Blocks: 524288, Bavail: 131072}, nil, true, true, 2.0, 0.5, 1.5, 75.0, 512 * mib},
		{"just-below", syscall.Statfs_t{Bsize: 4096, Blocks: 524288, Bavail: 131071}, nil, true, false, 2.0, 0.5, 1.5, 75.0, 512*mib - 4096},
		{"full", syscall.Statfs_t{Bsize: 4096, Blocks: 524288, Bavail: 0}, nil, true, false, 2.0, 0.0, 2.0, 100.0, uint64(0)},
		{"empty", syscall.Statfs_t{Bsize: 4096, Blocks: 524288, Bavail: 524288}, nil, true, true, 2.0, 2.0, 0.0, 0.0, 2 * gib},
		{"tiny", syscall.Statfs_t{Bsize: 4096, Blocks: 100, Bavail: 50}, nil, true, false, 0.0, 0.0, 0.0, 50.0, uint64(204800)},
		{"stat-failed", syscall.Statfs_t{}, errors.New("unavailable"), false, false, nil, nil, nil, nil, nil},
		{"zero-blocks", syscall.Statfs_t{Bsize: 4096, Blocks: 0}, nil, false, false, nil, nil, nil, nil, nil},
		{"zero-block-size", syscall.Statfs_t{Bsize: 0, Blocks: 100, Bavail: 50}, nil, false, false, nil, nil, nil, nil, nil},
		{"negative-block-size", syscall.Statfs_t{Bsize: -1, Blocks: 100, Bavail: 50}, nil, false, false, nil, nil, nil, nil, nil},
		{"impossible-free", syscall.Statfs_t{Bsize: 4096, Blocks: 100, Bavail: 101}, nil, false, false, nil, nil, nil, nil, nil},
		{"overflow", syscall.Statfs_t{Bsize: 4096, Blocks: ^uint64(0), Bavail: 100}, nil, false, false, nil, nil, nil, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			info := diskInfoFromStat(tc.stat, tc.err)
			for k, want := range map[string]any{"available": tc.valid, "root_total_gb": tc.total, "root_free_gb": tc.free, "root_used_gb": tc.used, "root_used_pct": tc.pct, "root_free_bytes": tc.bytes} {
				if val, exists := info[k]; !exists || val != want {
					t.Errorf("%s=%v want %v", k, val, want)
				}
			}
			data, err := json.Marshal(info)
			if err != nil {
				t.Fatal(err)
			}
			var decoded map[string]any
			if err = json.Unmarshal(data, &decoded); err != nil {
				t.Fatal(err)
			}
			for key, want := range map[string]any{"available": tc.valid, "root_total_gb": tc.total, "root_free_gb": tc.free, "root_used_gb": tc.used, "root_used_pct": tc.pct, "root_free_bytes": tc.bytes} {
				if n, ok := want.(uint64); ok {
					want = float64(n)
				}
				if v, exists := decoded[key]; !exists || v != want {
					t.Errorf("incorrect JSON %s: %s", key, data)
				}
			}
			check := diskResourceCheck(info)
			if check.Passed != tc.passed || check.Required || check.Severity != "warning" {
				t.Errorf("unexpected check: %+v", check)
			}
			if !tc.valid && check.Message != "Root storage observation unavailable" {
				t.Errorf("unknown reported as measurement: %s", check.Message)
			}
			if tc.valid && !tc.passed && check.Message != fmt.Sprintf("Low root disk space: %d MiB available (minimum 512 MiB)", tc.bytes.(uint64)/mib) {
				t.Errorf("low storage message: %s", check.Message)
			}
		})
	}
	missing := getDiskInfo(filepath.Join(t.TempDir(), "missing"))
	if missing["available"] != false || missing["root_free_gb"] != nil {
		t.Errorf("missing path: %#v", missing)
	}
}
