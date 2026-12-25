package core

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
)

func previewForTest(name, before, after string, limit int) (string, bool) {
	return boundedUnifiedDiff(name, before, after, limit)
}

func TestDryRunDiffExactUTF8Budget(t *testing.T) {
	for _, tc := range []struct{ name, before, after, want string }{
		{"file.txt", "", "", ""},
		{"file.txt", "same\n", "same\n", ""},
		{"file.txt", "", "hi\n", "--- a/file.txt\n+++ b/file.txt\n@@ -0,0 +1 @@\n+hi\n"},
		{"file.txt", "a\nb", "c\n", "--- a/file.txt\n+++ b/file.txt\n@@ -1,2 +1 @@\n-a\n-b\n+c\n"},
		{"á.txt", "é\r\n🙂", "漢\n\n", "--- a/á.txt\n+++ b/á.txt\n@@ -1,2 +1,2 @@\n-é\r\n-🙂\n+漢\n+\n"},
	} {
		for limit := 0; limit <= len(tc.want)+1; limit++ {
			want := tc.want
			truncated := len(want) > limit
			if truncated {
				want = want[:limit]
				for !utf8.ValidString(want) {
					want = want[:len(want)-1]
				}
			}
			got, cut := previewForTest(tc.name, tc.before, tc.after, limit)
			if got != want || cut != truncated || len(got) > limit || !utf8.ValidString(got) {
				t.Errorf("%q limit %d: got %q,%t want %q,%t", tc.name, limit, got, cut, want, truncated)
			}
		}
	}
}

func TestDryRunDiffBudgetThroughCore(t *testing.T) {
	c, f, db := seededMutationCore(t)
	ctx := context.Background()
	if err := c.store.SetSetting(ctx, "max_diff_bytes", "1024"); err != nil {
		t.Fatal(err)
	}
	header := "--- a/new.txt\n+++ b/new.txt\n@@ -0,0 +1 @@\n+"
	content := strings.Repeat("x", 1024-len(header)-1) + "🙂"
	r := c.WriteFile(ctx, "fixture", "client", "mock-target", "mock-proj", writeRequest{Path: "new.txt", Content: content, DryRun: true, Create: true})
	if !r.OK {
		t.Fatalf("dry-run failed %+v", r)
	}
	data := r.Result.(map[string]any)
	diff := data["diff"].(string)
	if len(diff) > 1024 || !utf8.ValidString(diff) || diff != header+strings.Repeat("x", 1024-len(header)-1) || data["unified_diff"] != diff || data["diff_truncated"] != true || f.writeCalls != 0 {
		t.Errorf("budget or preview mismatch: len=%d truncated=%v write=%d", len(diff), data["diff_truncated"], f.writeCalls)
	}
	var n int
	if err := db.QueryRow("SELECT count(*) FROM activity WHERE action='WRITE_ATTEMPT'").Scan(&n); err != nil || n != 0 {
		t.Fatalf("preview attempted write: %d %v", n, err)
	}
}

func TestInvalidFileByteLimitsRejectBeforeRemoteWork(t *testing.T) {
	ctx := context.Background()
	for _, value := range []string{"10485761", "2147483647", "fixture-invalid"} {
		t.Run("read/"+value, func(t *testing.T) {
			c, f, _ := seededRemoteCore(t)
			if err := c.store.SetSetting(ctx, "max_file_read_bytes", value); err != nil {
				t.Fatal(err)
			}
			r := c.ReadFile(ctx, "fixture", "t", "p", "a.txt")
			if r.OK || r.Error == nil || r.Error.Code != "INTERNAL_ERROR" || !r.Error.NotStarted || strings.Contains(r.Error.Message, value) || f.lastCanonicalCandidate != "" || f.lastReadLimit != 0 {
				t.Errorf("read preflight: %+v path=%q limit=%d", r, f.lastCanonicalCandidate, f.lastReadLimit)
			}
		})
		for _, tool := range []string{"create", "append", "overwrite-read", "dry-diff"} {
			t.Run(tool+"/"+value, func(t *testing.T) {
				c, f, _ := seededMutationCore(t)
				key := "max_write_bytes"
				if tool == "overwrite-read" {
					key = "max_file_read_bytes"
				} else if tool == "dry-diff" {
					key = "max_diff_bytes"
				}
				if err := c.store.SetSetting(ctx, key, value); err != nil {
					t.Fatal(err)
				}
				var r Response
				switch tool {
				case "append":
					r = c.AppendFile(ctx, "fixture", "client", "mock-target", "mock-proj", "existing.txt", "x")
				case "overwrite-read":
					sum := sha256.Sum256([]byte("hello existing\n"))
					r = c.WriteFile(ctx, "fixture", "client", "mock-target", "mock-proj", writeRequest{Path: "existing.txt", Content: "x", ExpectedSHA256: fmt.Sprintf("%x", sum), DryRun: true})
				default:
					r = c.WriteFile(ctx, "fixture", "client", "mock-target", "mock-proj", writeRequest{Path: "new.txt", Content: "x", Create: true, DryRun: tool == "dry-diff"})
				}
				if r.OK || r.Error == nil || r.Error.Code != "INTERNAL_ERROR" || !r.Error.NotStarted || strings.Contains(r.Error.Message, value) || f.lastCanonicalCandidate != "" || f.writeCalls != 0 {
					t.Errorf("mutation preflight: %+v path=%q writes=%d", r, f.lastCanonicalCandidate, f.writeCalls)
				}
			})
		}
	}
}

func BenchmarkDryRunDiffLineDense(b *testing.B) {
	before := strings.Repeat("a\n", 524288)
	after := strings.Repeat("b\n", 131072)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		diff, cut := previewForTest("file.txt", before, after, 65536)
		if len(diff) != 65536 || !cut {
			b.Fatal("wrong cap")
		}
	}
}

func TestFileByteLimitsPreserveScopeAndValidBoundaries(t *testing.T) {
	ctx := context.Background()
	c, f, _ := seededRemoteCore(t)
	if err := c.store.SetSetting(ctx, "max_file_read_bytes", "10485760"); err != nil {
		t.Fatal(err)
	}
	if r := c.ReadFile(ctx, "fixture", "t", "p", "a.txt"); !r.OK || f.lastReadLimit != 10485760 {
		t.Fatalf("upper bound refused: %+v %d", r, f.lastReadLimit)
	}
	if err := c.store.SetSetting(ctx, "max_file_read_bytes", "0"); err != nil {
		t.Fatal(err)
	}
	f.lastCanonicalCandidate = ""
	f.lastReadLimit = 0
	if r := c.Invoke(ctx, Invocation{ClientID: "NONE", RequestID: "fixture"}, "read_file", map[string]any{"target": "t", "project": "p", "relative_path": "a.txt"}); r["ok"] != false || r["error"].(map[string]any)["code"] != "TOOL_NOT_ALLOWED" || f.lastReadLimit != 0 || f.lastCanonicalCandidate != "" {
		t.Fatalf("auth precedence %+v", r)
	}
	for _, dryRun := range []bool{false, true} {
		c, f, _ := seededMutationCore(t)
		if err := c.store.SetSetting(ctx, "max_file_read_bytes", "fixture-invalid"); err != nil {
			t.Fatal(err)
		}
		if !dryRun {
			if err := c.store.SetSetting(ctx, "max_diff_bytes", "fixture-invalid"); err != nil {
				t.Fatal(err)
			}
		}
		if err := c.store.SetSetting(ctx, "max_write_bytes", "10485760"); err != nil {
			t.Fatal(err)
		}
		r := c.WriteFile(ctx, "fixture", "client", "mock-target", "mock-proj", writeRequest{Path: "new.txt", Content: "x", Create: true, DryRun: dryRun})
		if !r.OK || dryRun && f.writeCalls != 0 || !dryRun && f.writeCalls != 1 {
			t.Fatalf("irrelevant setting blocked operation: %+v", r)
		}
	}
}

func TestFileLimitErrorEnvelopePreDispatch(t *testing.T) {
	c, f, _ := seededRemoteCore(t)
	ctx := context.Background()
	if err := c.store.SetSetting(ctx, "max_file_read_bytes", "2147483647"); err != nil {
		t.Fatal(err)
	}
	r := c.Invoke(ctx, Invocation{ClientID: "client", RequestID: "fixture"}, "read_file", map[string]any{"target": "t", "project": "p", "relative_path": "a.txt"})
	e, ok := r["error"].(map[string]any)
	if !ok || r["ok"] != false || r["request_id"] != "fixture" || e["code"] != "INTERNAL_ERROR" || e["recovery"].(map[string]any)["operation_state"] != "not_started" || f.lastCanonicalCandidate != "" {
		t.Fatalf("unsafe recovery envelope: %+v", r)
	}
}
