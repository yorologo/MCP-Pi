package admin

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"
)

// Exercise the public HTTP login path and durable SQLite audit, including
// requests after the rate limiter has already denied the source.
func TestLoginAuditBoundsUntrustedIdentity(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	t.Cleanup(func() { _ = store.Close() })
	f := &adminHTTPFixture{srv: srv}
	rec := f.local(http.MethodGet, "/login", nil)
	csrf := extractCSRFToken(rec.Body.String())
	if csrf == "" {
		t.Fatal("missing CSRF")
	}
	submit := func(user string) {
		t.Helper()
		rec := f.local(http.MethodPost, "/login", url.Values{"username": {user}, "password": {"invalid-fixture"}, "csrf_token": {csrf}})
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d", rec.Code)
		}
	}
	long := strings.Repeat("fixture-user-", 40000)
	for i := 0; i < 6; i++ {
		submit(long)
	}
	rows, err := store.DB().Query("SELECT action,detail FROM activity WHERE action IN ('admin_login_failed','admin_login_rate_limited') ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	total, count := 0, 0
	fingerprint := fmt.Sprintf("%x", sha256.Sum256([]byte(long)))
	for rows.Next() {
		var action, detail string
		if err := rows.Scan(&action, &detail); err != nil {
			t.Fatal(err)
		}
		count++
		total += len(detail)
		want := "admin_login_failed"
		if count == 6 {
			want = "admin_login_rate_limited"
		}
		if action != want {
			t.Errorf("event%d action=%s want=%s", count, action, want)
		}
		if len(detail) > 512 || !strings.Contains(detail, fingerprint) || strings.Contains(detail, "fixture-user-fixture-user-") {
			t.Errorf("event%d unbounded or uncorrelated audit bytes=%d", count, len(detail))
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if count != 6 {
		t.Errorf("audit count=%d want6", count)
	}
	t.Logf("durable detail bytes=%d for %d requests; submitted bytes=%d", total, count, len(long))
	if total > 3072 {
		t.Errorf("audit detail total=%d want<=3072", total)
	}
}

func TestLoginAuditNeutralizesControlCharacters(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	t.Cleanup(func() { _ = store.Close() })
	f := &adminHTTPFixture{srv: srv}
	csrf := extractCSRFToken(f.local(http.MethodGet, "/login", nil).Body.String())
	for _, user := range []string{"alice", "alice\nFORGED SUCCESS", "name\x00tail", "bad\xffutf8"} {
		rec := f.local(http.MethodPost, "/login", url.Values{"username": {user}, "password": {"invalid-fixture"}, "csrf_token": {csrf}})
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d", rec.Code)
		}
		var detail string
		if err := store.DB().QueryRow("SELECT detail FROM activity WHERE action='admin_login_failed' ORDER BY id DESC LIMIT 1").Scan(&detail); err != nil {
			t.Fatal(err)
		}
		if !utf8.ValidString(detail) || strings.ContainsAny(detail, "\n\r\x00") {
			t.Errorf("untrusted raw control or invalid UTF8 for %q", user)
		}
		if !strings.Contains(detail, "alice") && user == "alice" {
			t.Error("ordinary username lost")
		}
	}
}

func TestLoginAuditIdentityBoundary(t *testing.T) {
	for _, tc := range []struct {
		value  string
		hashed bool
	}{
		{"", false},
		{"José", false},
		{strings.Repeat("\x00", 64), false},
		{strings.Repeat("é", 32), false},
		{strings.Repeat("x", 65), true},
		{strings.Repeat("é", 33), true},
	} {
		got := loginAuditIdentity(tc.value)
		if !utf8.ValidString(got) || len(got) > 258 || strings.ContainsAny(got, "\x00\n\r") {
			t.Fatalf("invalid identity audit bytes=%d", len(got))
		}
		if strings.HasPrefix(got, "sha256:") != tc.hashed {
			t.Fatalf("unexpected hash selection for input bytes=%d", len(tc.value))
		}
		if tc.hashed && !strings.Contains(got, fmt.Sprintf("%x", sha256.Sum256([]byte(tc.value)))) {
			t.Fatal("incorrect full identity digest")
		}
	}
}
