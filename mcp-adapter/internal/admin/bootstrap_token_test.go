package admin

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestBootstrapRejectsUnreliableTokenFile(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	defer store.Close()
	ctx := context.Background()
	if _, err := store.DB().Exec("UPDATE admin_users SET enabled=0"); err != nil {
		t.Fatal(err)
	}
	const token = "synthetic-bootstrap-token"
	path := srv.cfg.BootstrapTokenFile
	for _, tc := range []string{"oversized", "future", "expired", "public", "symlink", "fifo", "directory", "empty", "whitespace", "absent"} {
		t.Run(tc, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(token+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			f := &adminHTTPFixture{srv: srv}
			setup := f.local(http.MethodGet, "/setup", nil)
			csrf := extractCSRFToken(setup.Body.String())
			if setup.Code != http.StatusOK || csrf == "" {
				t.Fatal("valid setup unavailable")
			}
			switch tc {
			case "oversized":
				// Accidental whitespace padding previously trimmed to a valid token.
				if err := os.WriteFile(path, []byte(token+strings.Repeat(" ", 2<<20)), 0600); err != nil {
					t.Fatal(err)
				}
			case "future", "expired":
				delta := time.Hour
				if tc == "expired" {
					delta = -time.Hour
				}
				when := time.Now().Add(delta)
				if err := os.Chtimes(path, when, when); err != nil {
					t.Fatal(err)
				}
			case "public":
				if err := os.Chmod(path, 0644); err != nil {
					t.Fatal(err)
				}
			case "symlink", "fifo", "directory", "absent":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				switch tc {
				case "symlink":
					other := filepath.Join(t.TempDir(), "other")
					if err := os.WriteFile(other, []byte(token), 0600); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink(other, path); err != nil {
						t.Fatal(err)
					}
				case "fifo":
					if err := unix.Mkfifo(path, 0600); err != nil {
						t.Fatal(err)
					}
				case "directory":
					if err := os.Mkdir(path, 0700); err != nil {
						t.Fatal(err)
					}
				}
			case "empty", "whitespace":
				raw := ""
				if tc == "whitespace" {
					raw = " \n"
				}
				if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
					t.Fatal(err)
				}
			}
			defer os.Remove(path)
			rec := f.local(http.MethodGet, "/setup", nil)
			if rec.Code != http.StatusServiceUnavailable {
				t.Errorf("GET /setup = %d, want 503", rec.Code)
			}
			if strings.Contains(rec.Body.String(), token) || strings.Contains(rec.Body.String(), `name="bootstrap_token"`) {
				t.Error("unavailable setup exposes token or credential form")
			}
			rec = f.local(http.MethodPost, "/setup", url.Values{"bootstrap_token": {token}, "password": {"synthetic-new-password"}, "password_confirm": {"synthetic-new-password"}, "csrf_token": {csrf}})
			if rec.Code != http.StatusServiceUnavailable {
				t.Errorf("POST /setup = %d, want 503", rec.Code)
			}
			if enabled, err := store.HasEnabledAdmin(ctx); err != nil || enabled {
				t.Errorf("invalid token enabled an Admin: %t, %v", enabled, err)
				// Isolate later cases even when demonstrating the old failure.
				if _, err := store.DB().Exec("UPDATE admin_users SET enabled=0"); err != nil {
					t.Fatal(err)
				}
			}
			var count int
			if err := store.DB().QueryRow("SELECT COUNT(*) FROM activity WHERE action='admin_bootstrap'").Scan(&count); err != nil {
				t.Fatal(err)
			}
			if count != 0 {
				t.Errorf("invalid token created %d successful setup audits", count)
				if _, err := store.DB().Exec("DELETE FROM activity WHERE action='admin_bootstrap'"); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestBootstrapUnavailableExplainsLocalRecovery(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	defer store.Close()
	if _, err := store.DB().Exec("UPDATE admin_users SET enabled=0"); err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "es", "pt"} {
		t.Run(lang, func(t *testing.T) {
			f := &adminHTTPFixture{srv: srv}
			rec := f.local(http.MethodGet, "/login", nil)
			if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/setup" {
				t.Errorf("login without Admin = %d, %q", rec.Code, rec.Header().Get("Location"))
			}
			rec = f.local(http.MethodGet, "/setup", nil)
			csrf := extractCSRFToken(rec.Body.String())
			if csrf == "" {
				t.Error("local recovery page missing language picker")
				return
			}
			rec = f.local(http.MethodPost, "/language", url.Values{"admin_language": {lang}, "return_to": {"/setup"}, "csrf_token": {csrf}})
			if rec.Code != http.StatusFound {
				t.Fatalf("language status=%d", rec.Code)
			}
			rec = f.local(http.MethodGet, "/setup", nil)
			want := translateAdmin(lang, "Initial setup is unavailable. Use the local CLI setup command.")
			if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Content-Language") != lang || !strings.Contains(rec.Body.String(), want) || !strings.Contains(rec.Body.String(), "sudo -u mcp-gateway mcp-gateway setup") || strings.Contains(rec.Body.String(), `name="bootstrap_token"`) {
				t.Errorf("missing localized safe recovery guidance: status %d language %q", rec.Code, rec.Header().Get("Content-Language"))
			}
		})
	}
}

func TestBootstrapTokenBoundaryAndReplacement(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	defer store.Close()
	if _, err := store.DB().Exec("UPDATE admin_users SET enabled=0"); err != nil {
		t.Fatal(err)
	}
	path := srv.cfg.BootstrapTokenFile
	// Installer writes 96 hex characters and a newline; preserve that path
	// and the inclusive file-size boundary of the private format.
	token := strings.Repeat("a", 96)
	for _, size := range []int{97, 4096, 4097} {
		if err := os.WriteFile(path, []byte(token+strings.Repeat(" ", size-len(token)-1)+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		got, err := srv.readBootstrapToken()
		if (size <= 4096 && (err != nil || got != token)) || (size > 4096 && err == nil) {
			t.Fatalf("size %d, accepted=%t", size, err == nil)
		}
	}
	if err := os.WriteFile(path, []byte(token+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	f := &adminHTTPFixture{srv: srv}
	rec := f.local(http.MethodGet, "/setup", nil)
	csrf := extractCSRFToken(rec.Body.String())
	if rec.Code != http.StatusOK || csrf == "" {
		t.Fatal("setup unavailable")
	}
	replacement := strings.Repeat("b", 96)
	if err := os.WriteFile(path, []byte(replacement+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"bootstrap_token": {token}, "password": {"synthetic-new-password"}, "password_confirm": {"synthetic-new-password"}, "csrf_token": {csrf}}
	rec = f.local(http.MethodPost, "/setup", form)
	if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), token) || strings.Contains(rec.Body.String(), replacement) {
		t.Fatalf("stale form status=%d", rec.Code)
	}
	if enabled, err := store.HasEnabledAdmin(context.Background()); err != nil || enabled {
		t.Fatal("stale token changed credentials")
	}
	form.Set("bootstrap_token", replacement)
	rec = f.local(http.MethodPost, "/setup", form)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login" {
		t.Fatalf("valid replacement status=%d", rec.Code)
	}
	if enabled, err := store.HasEnabledAdmin(context.Background()); err != nil || !enabled {
		t.Fatal("valid replacement did not configure Admin")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("token not cleaned after setup")
	}
	f.login(t, "synthetic-new-password")
}

func BenchmarkBootstrapTokenFile(b *testing.B) {
	for _, size := range []int{97, 8 << 20} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			path := filepath.Join(b.TempDir(), "token")
			if err := os.WriteFile(path, []byte("a"+strings.Repeat(" ", size-1)), 0600); err != nil {
				b.Fatal(err)
			}
			srv := &Server{cfg: ServerConfig{BootstrapTokenFile: path}}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_, _ = srv.readBootstrapToken()
			}
		})
	}
}
