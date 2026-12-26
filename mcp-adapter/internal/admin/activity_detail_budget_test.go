package admin

import (
	"context"
	"fmt"
	"mcp-gateway-adapter/internal/registry"
	"net/http"
	"strings"
	"testing"
)

func seedLargeActivityDetails(t testing.TB) (*adminHTTPFixture, string, int64) {
	t.Helper()
	srv, store := setupTestAdminServer(t)
	t.Cleanup(func() { _ = store.Close() })
	// Typical legacy oversized audit text: use synthetic bytes, not real secrets.
	detail := strings.Repeat("fixture-audit-line-é\n", 13000)
	var id int64
	for i := 0; i < 6; i++ {
		res, err := store.DB().Exec("INSERT INTO activity(action,actor,success,detail) VALUES ('fixture_large','fixture',1,?)", detail)
		if err != nil {
			t.Fatal(err)
		}
		id, err = res.LastInsertId()
		if err != nil {
			t.Fatal(err)
		}
	}
	f := &adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	return f, detail, id
}
func TestActivityPageDoesNotHydrateInvisibleLegacyDetails(t *testing.T) {
	f, detail, id := seedLargeActivityDetails(t)
	for _, path := range []string{"/activity", "/activity?live=1"} {
		rec := f.local(http.MethodGet, path, nil)
		if rec.Code != 200 {
			t.Fatalf("status %d", rec.Code)
		}
		t.Logf("%s response bytes=%d six detail payload bytes=%d", path, rec.Body.Len(), 6*len(detail))
		if rec.Body.Len() > 100000 || strings.Contains(rec.Body.String(), detail) {
			t.Errorf("unbounded activity page bytes=%d", rec.Body.Len())
		}
		if !strings.Contains(rec.Body.String(), fmt.Sprintf("/activity/detail?id=%d", id)) {
			t.Error("full detail access missing")
		}
	}
}
func BenchmarkActivityLegacyDetailPage(b *testing.B) {
	f, _, _ := seedLargeActivityDetails(b)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		rec := f.local(http.MethodGet, "/activity", nil)
		if rec.Code != 200 {
			b.Fatal(rec.Code)
		}
	}
}

func TestActivityDetailPagesAndRawBytesAreExactAndPrivate(t *testing.T) {
	f, detail, id := seedLargeActivityDetails(t)
	ctx := context.Background()
	// Unknown and duplicated selectors cannot broaden access.
	for _, tc := range []struct {
		path   string
		status int
	}{
		{"/activity/detail?id=0", 400},
		{"/activity/detail?id=1&id=2", 400},
		{fmt.Sprintf("/activity/detail?id=%d&offset=1", id), 400},
		{fmt.Sprintf("/activity/detail?id=%d&offset=9223372036854775807", id), 400},
		{"/activity/detail?id=9223372036854775807", 404},
	} {
		if rec := f.local(http.MethodGet, tc.path, nil); rec.Code != tc.status {
			t.Errorf("%s status=%d want%d", tc.path, rec.Code, tc.status)
		}
	}
	var assembled strings.Builder
	for off := int64(0); off < int64(len(detail)); off += registry.ActivityDetailChunkBytes {
		path := activityDetailURL(id, off, true)
		rec := f.local(http.MethodGet, path, nil)
		if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/octet-stream" || !strings.Contains(rec.Header().Get("Cache-Control"), "no-store") || rec.Body.Len() > registry.ActivityDetailChunkBytes {
			t.Fatalf("bad raw chunk offset=%d status=%d bytes=%d headers=%v", off, rec.Code, rec.Body.Len(), rec.Header())
		}
		if rec.Header().Get("Content-Length") != fmt.Sprint(rec.Body.Len()) {
			t.Fatal("incorrect raw length")
		}
		assembled.WriteString(rec.Body.String())
	}
	if assembled.String() != detail {
		t.Fatal("original audit bytes were not recoverable across all chunks")
	}
	rec := f.local(http.MethodGet, activityDetailURL(id, 0, false), nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Activity detail") || !strings.Contains(rec.Body.String(), "offset=16384") || !strings.Contains(rec.Body.String(), "Download these exact bytes") || rec.Body.Len() > 120000 {
		t.Fatalf("detail view size=%d status=%d", rec.Body.Len(), rec.Code)
	}
	// A malicious legacy detail must be text, not HTML, and preserve NUL/invalid bytes.
	db := f.srv.cfg.Store.DB()
	raw := "<script>alert(1)</script>\x00\xff"
	result, err := db.ExecContext(ctx, "INSERT INTO activity(action,actor,success,detail) VALUES ('fixture','fixture',1,?)", []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	badID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	rec = f.local(http.MethodGet, activityDetailURL(badID, 0, false), nil)
	body := rec.Body.String()
	if rec.Code != 200 || strings.Contains(body, "<script>alert(1)</script>") || !strings.Contains(body, "Escaped byte representation") {
		t.Fatal("legacy data not safely escaped")
	}
	rec = f.local(http.MethodGet, activityDetailURL(badID, 0, true), nil)
	if rec.Body.String() != raw {
		t.Fatal("invalid UTF8 or NUL lost in raw detail")
	}
	// Full historical API still returns original bytes, no mutation.
	all, err := f.srv.cfg.Store.ListActivity(ctx, 1, 0, registry.ActivityFilter{Actor: "fixture"})
	if err != nil || len(all) != 1 || all[0].Detail != raw {
		t.Fatal("persistent detail changed")
	}
	anon := &adminHTTPFixture{srv: f.srv}
	for _, raw := range []bool{false, true} {
		rec = anon.local(http.MethodGet, activityDetailURL(badID, 0, raw), nil)
		if rec.Code != 302 || strings.Contains(rec.Body.String(), "alert(1)") {
			t.Fatal("anonymous detail exposed")
		}
	}
	if _, err = db.Exec("DELETE FROM activity WHERE id=?", badID); err != nil {
		t.Fatal(err)
	}
	if rec = f.local(http.MethodGet, activityDetailURL(badID, 0, true), nil); rec.Code != 404 {
		t.Fatalf("removed detail status=%d", rec.Code)
	}
}
