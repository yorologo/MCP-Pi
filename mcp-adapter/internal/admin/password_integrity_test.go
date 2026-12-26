package admin

import (
	"context"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"hash"
	"math"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/crypto/scrypt"
)

const credentialFixturePassword = "fixture-password"
const credentialFixtureSalt = "FixtureSalt123456"

func fixturePBKDF2(t testing.TB, algorithm string, iter, size int, salt string) string {
	t.Helper()
	var h func() hash.Hash = sha256.New
	if algorithm == "sha512" {
		h = sha512.New
	}
	key, err := pbkdf2.Key(h, credentialFixturePassword, []byte(salt), iter, size)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("pbkdf2:%s:%d$%s$%s", algorithm, iter, salt, hex.EncodeToString(key))
}
func fixtureScrypt(t testing.TB, n, r, p, size int, salt string) string {
	t.Helper()
	key, err := scrypt.Key([]byte(credentialFixturePassword), []byte(salt), n, r, p, size)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("scrypt:%d:%d:%d$%s$%s", n, r, p, salt, hex.EncodeToString(key))
}

func TestStoredPasswordVerifierIntegrity(t *testing.T) {
	normal := fixturePBKDF2(t, "sha256", 1000, 32, credentialFixtureSalt)
	cases := []struct {
		name, stored string
		valid        bool
	}{
		{"legacy_sha256", normal, true},
		{"legacy_sha512", fixturePBKDF2(t, "sha512", 1000, 64, credentialFixtureSalt), true},
		{"pbkdf2_zero_rounds", strings.Replace(fixturePBKDF2(t, "sha256", 1, 32, credentialFixtureSalt), ":1$", ":0$", 1), false},
		{"pbkdf2_negative_rounds", strings.Replace(fixturePBKDF2(t, "sha256", 1, 32, credentialFixtureSalt), ":1$", ":-1$", 1), false},
		{"pbkdf2_short_digest", fixturePBKDF2(t, "sha256", 1000, 1, credentialFixtureSalt), false},
		{"pbkdf2_long_digest", fixturePBKDF2(t, "sha256", 1000, 64, credentialFixtureSalt), false},
		{"pbkdf2_sha512_short_digest", fixturePBKDF2(t, "sha512", 1000, 32, credentialFixtureSalt), false},
		{"pbkdf2_empty_salt", fixturePBKDF2(t, "sha256", 1000, 32, ""), false},
		{"pbkdf2_excess_rounds", fixturePBKDF2(t, "sha256", 2000001, 32, credentialFixtureSalt), false},
		{"pbkdf2_boundary_rounds", fixturePBKDF2(t, "sha256", 2000000, 32, credentialFixtureSalt), true},
		{"pbkdf2_excess_salt", fixturePBKDF2(t, "sha256", 1000, 32, strings.Repeat("a", 129)), false},
		{"pbkdf2_excess_record", strings.Repeat("a", 513), false},
		{"scrypt_short_digest", fixtureScrypt(t, 1024, 8, 1, 1, credentialFixtureSalt), false},
		{"scrypt_empty_salt", fixtureScrypt(t, 1024, 8, 1, 64, ""), false},
		{"scrypt_excess_memory", fixtureScrypt(t, 65536, 8, 1, 64, credentialFixtureSalt), false},
		{"scrypt_excess_work", fixtureScrypt(t, 8192, 8, 5, 64, credentialFixtureSalt), false},
		{"scrypt_bounded_legacy", fixtureScrypt(t, 8192, 8, 2, 64, credentialFixtureSalt), true},
		{"invalid_hex", "scrypt:32768:8:1$" + credentialFixtureSalt + "$" + strings.Repeat("g", 128), false},
		{"odd_digest", normal + "a", false},
		{"uppercase_digest", normal[:len(normal)-64] + strings.ToUpper(normal[len(normal)-64:]), false},
		{"extra_field", normal + "$extra", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := CheckPasswordHash(tc.stored, credentialFixturePassword); got != tc.valid {
				t.Errorf("verification=%v expected %v", got, tc.valid)
			}
			if tc.valid && CheckPasswordHash(tc.stored, "fixture-wrong") {
				t.Error("wrong password accepted")
			}
		})
	}
}

func TestStoredPasswordVerifierRejectsCorruptWebLogin(t *testing.T) {
	for _, tc := range []struct{ name, hash, lang string }{
		{"truncated", fixturePBKDF2(t, "sha256", 1000, 1, credentialFixtureSalt), "en"},
		{"invalid_rounds", strings.Replace(fixturePBKDF2(t, "sha256", 1, 32, credentialFixtureSalt), ":1$", ":0$", 1), "es"},
		{"scrypt_short", fixtureScrypt(t, 1024, 8, 1, 1, credentialFixtureSalt), "pt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, store := setupTestAdminServer(t)
			if _, err := store.DB().Exec("UPDATE admin_users SET password_hash=? WHERE username='admin'", tc.hash); err != nil {
				t.Fatal(err)
			}
			if err := store.SetSetting(context.Background(), "admin_language", tc.lang); err != nil {
				t.Fatal(err)
			}
			f := adminHTTPFixture{srv: srv}
			login := f.local(http.MethodGet, "/login", nil)
			csrf := extractCSRFToken(login.Body.String())
			if login.Code != http.StatusOK || csrf == "" {
				t.Fatalf("login form: %d", login.Code)
			}
			res := f.local(http.MethodPost, "/login", url.Values{"username": {"admin"}, "password": {credentialFixturePassword}, "csrf_token": {csrf}})
			if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), translateAdmin(tc.lang, "Invalid username or password.")) {
				t.Errorf("malformed hash allowed authentication: %d %s", res.Code, res.Header().Get("Location"))
			}
			if res.Code == http.StatusOK && !strings.Contains(res.Body.String(), translateAdmin(tc.lang, "If you cannot sign in, use the trusted local CLI password recovery procedure.")) {
				t.Error("generic recovery guidance unavailable")
			}
			if strings.Contains(res.Body.String(), tc.hash) {
				t.Error("credential hash exposed")
			}
			dashboard := f.local(http.MethodGet, "/dashboard", nil)
			if dashboard.Code != http.StatusFound || !strings.HasPrefix(dashboard.Header().Get("Location"), "/login") {
				t.Errorf("unexpected dashboard access: %d %s", dashboard.Code, dashboard.Header().Get("Location"))
			}
			setup := f.local(http.MethodGet, "/setup", nil)
			if setup.Code != http.StatusFound || !strings.HasPrefix(setup.Header().Get("Location"), "/login") {
				t.Errorf("corrupted verifier reopened setup: %d %s", setup.Code, setup.Header().Get("Location"))
			}
			var stored string
			if err := store.DB().QueryRow("SELECT password_hash FROM admin_users WHERE username='admin'").Scan(&stored); err != nil || stored != tc.hash {
				t.Errorf("credential unexpectedly changed: %v", err)
			}
			var successes int
			if err := store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='admin_login_success' AND success=1").Scan(&successes); err != nil || successes != 0 {
				t.Errorf("success audit count=%d err=%v", successes, err)
			}
		})
	}
}

func BenchmarkStoredPasswordHashMalformed(b *testing.B) {
	for _, name := range []string{"canonical_cost_invalid_hex", "excess_cost_invalid_hex"} {
		b.Run(name, func(b *testing.B) {
			n := 32768
			if name == "excess_cost_invalid_hex" {
				n = 65536
			}
			stored := fmt.Sprintf("scrypt:%d:8:1$%s$%s", n, credentialFixtureSalt, strings.Repeat("g", 128))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if CheckPasswordHash(stored, credentialFixturePassword) {
					b.Fatal("malformed accepted")
				}
			}
		})
	}
}

func TestScryptBudgetBoundary(t *testing.T) {
	for _, tc := range []struct {
		n, r, p int
		want    bool
	}{
		{32768, 8, 1, true}, {16384, 8, 2, true}, {65536, 4, 1, true},
		{65536, 8, 1, false}, {32768, 8, 2, false}, {2, 131072, 1, false},
		{math.MaxInt, 8, 1, false}, {2, math.MaxInt, math.MaxInt, false},
		{0, 8, 1, false}, {1, 8, 1, false}, {3, 8, 1, false},
		{2, 0, 1, false}, {2, 8, 0, false}, {-2, 8, 1, false},
	} {
		if got := boundedScryptParameters(tc.n, tc.r, tc.p); got != tc.want {
			t.Errorf("scrypt budget %d,%d,%d=%v want %v", tc.n, tc.r, tc.p, got, tc.want)
		}
	}
}

func BenchmarkStoredPasswordHashValid(b *testing.B) {
	for _, tc := range []struct {
		name   string
		stored string
	}{
		{"scrypt", fixtureScrypt(b, 32768, 8, 1, 64, credentialFixtureSalt)},
		{"pbkdf2", fixturePBKDF2(b, "sha256", 1000, 32, credentialFixtureSalt)},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if !CheckPasswordHash(tc.stored, credentialFixturePassword) {
					b.Fatal("valid verifier rejected")
				}
			}
		})
	}
}
