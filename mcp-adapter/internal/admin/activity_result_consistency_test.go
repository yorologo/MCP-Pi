package admin

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestActivityResultsConsistentAcrossDashboardAndHistory(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	f := &adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	ctx := context.Background()
	if _, err := store.DB().ExecContext(ctx, `INSERT INTO activity(actor,action,success,detail) VALUES
 ('fixture','fixture_denied',0,'private-fixture'),
 ('fixture',' fixture_attempt ',1,'private-fixture'),
 ('fixture','fixture_invalid',2,'private-fixture'),
 ('fixture','fixture_read',1,'private-fixture'),
 ('fixture','fixture_failed',0,'private-fixture')`); err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "es", "pt"} {
		if err := store.SetSetting(ctx, "admin_language", lang); err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{"/dashboard", "/activity?actor=fixture", "/activity?actor=fixture&live=1", "/activity?actor=fixture&result=deny", "/activity?actor=fixture&result=attempt", "/activity?actor=fixture&result=unknown", "/activity?actor=fixture&result=pass", "/activity?actor=fixture&result=failed"} {
			rec := f.local(http.MethodGet, path, nil)
			if rec.Code != http.StatusOK {
				t.Errorf("%s %s status=%d", lang, path, rec.Code)
				continue
			}
			body := rec.Body.String()
			if path != "/dashboard" && !strings.Contains(body, translateAdmin(lang, "UNKNOWN means the recorded outcome flag is invalid.")) {
				t.Errorf("%s %s missing explanation", lang, path)
			}
			for _, row := range []struct{ action, result string }{{"fixture_denied", "DENY"}, {"fixture_attempt", "ATTEMPT"}, {"fixture_invalid", "UNKNOWN"}, {"fixture_read", "PASS"}, {"fixture_failed", "FAILED"}} {
				filtered := strings.Contains(path, "&result=")
				shouldShow := !filtered || strings.HasSuffix(path, strings.ToLower(row.result))
				_, after, found := strings.Cut(body, row.action)
				if found != shouldShow {
					t.Errorf("%s %s action=%s present=%v want=%v", lang, path, row.action, found, shouldShow)
					continue
				}
				if found {
					tableRow, _, _ := strings.Cut(after, "</tr>")
					if !strings.Contains(tableRow, ">"+row.result+"<") {
						t.Errorf("%s %s action=%s missing %s", lang, path, row.action, row.result)
					}
				}
			}
			if path == "/dashboard" && strings.Contains(body, "private-fixture") {
				t.Error("dashboard disclosed detail")
			}
		}
	}
}
