package admin

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestCheckPasswordHashWerkzeugScryptFixture(t *testing.T) {
	fixture := "scrypt:32768:8:1$nFy8eiK0G3rKDNsU$51db85365a7e71dd90777ec22ed09546ca617183b35acbe30309f1d8f32fe937622af6310423ebb6bf55dcc65ed792a36d48b27798228d5b36034c2c69792f9a"
	password := "correcthorsebatterystaple"

	if !CheckPasswordHash(fixture, password) {
		t.Fatal("failed to verify Werkzeug scrypt hash fixture with correct password")
	}

	if CheckPasswordHash(fixture, "wrongpassword") {
		t.Fatal("wrong password unexpectedly passed Werkzeug scrypt hash check")
	}
}

func TestGenerateAndCheckPasswordHashRoundtrip(t *testing.T) {
	password := "SecretP@ssw0rd!"
	hash, err := GeneratePasswordHash(password)
	if err != nil {
		t.Fatalf("GeneratePasswordHash failed: %v", err)
	}

	if !CheckPasswordHash(hash, password) {
		t.Fatal("failed to verify newly generated password hash")
	}

	if CheckPasswordHash(hash, "wrong") {
		t.Fatal("wrong password unexpectedly passed hash check")
	}
}

func TestCheckPasswordHashPBKDF2(t *testing.T) {
	hash := "pbkdf2:sha256:1000$5006Kbx8aYlejJim$78ecbb10bd70f8f0423992f77b4c090c40e1dc207e77f8299a88def532aae45a"
	password := "pbkdf2pass"

	if !CheckPasswordHash(hash, password) {
		t.Fatal("failed to verify Werkzeug PBKDF2 hash with correct password")
	}
	if CheckPasswordHash(hash, "wrong") {
		t.Fatal("wrong password unexpectedly passed PBKDF2 check")
	}
}

func TestLoginLimiter(t *testing.T) {
	limiter := NewLoginLimiter()
	key := "admin-user"

	for i := 0; i < 4; i++ {
		limiter.RecordFailure(key)
		if limiter.IsRateLimited(key) {
			t.Fatalf("unexpected rate limit before threshold on attempt %d", i+1)
		}
	}

	// 5th failure triggers lockout
	limiter.RecordFailure(key)
	if !limiter.IsRateLimited(key) {
		t.Fatal("expected rate limit lockout after 5 failures")
	}

	// Reset clears lockout
	limiter.ResetFailures(key)
	if limiter.IsRateLimited(key) {
		t.Fatal("rate limit should be cleared after reset")
	}
}

func TestSessionManager(t *testing.T) {
	secretFile := filepath.Join(t.TempDir(), "admin-secret")
	sm, err := NewSessionManager(secretFile)
	if err != nil {
		t.Fatalf("NewSessionManager failed: %v", err)
	}

	csrf := GenerateCSRFToken()
	data := SessionData{
		Username:   "admin",
		CSRFToken:  csrf,
		LastActive: time.Now(),
	}

	encoded, err := sm.Encode(data)
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}

	decoded, err := sm.Decode(encoded)
	if err != nil {
		t.Fatalf("Decode failed: %v", err)
	}
	if decoded.Username != "admin" || decoded.CSRFToken != csrf {
		t.Fatalf("decoded session mismatch: %+v", decoded)
	}

	// Verify key persistence: new session manager with same secret dir can decode
	sm2, err := NewSessionManager(secretFile)
	if err != nil {
		t.Fatalf("NewSessionManager 2 failed: %v", err)
	}
	decoded2, err := sm2.Decode(encoded)
	if err != nil || decoded2.Username != "admin" {
		t.Fatalf("second session manager failed to decode with persisted secret: %v, %+v", err, decoded2)
	}

	// Test cookie handling
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)
	if err := sm.SetCookie(rec, req, data); err != nil {
		t.Fatalf("SetCookie failed: %v", err)
	}

	cookie := rec.Result().Cookies()[0]
	if cookie.Name != DefaultSessionCookie || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("unexpected cookie attributes: %+v", cookie)
	}

	// Test CSRF token validation
	if !ValidateCSRFToken(csrf, csrf) {
		t.Fatal("valid CSRF token rejected")
	}
	if ValidateCSRFToken(csrf, "wrong-token") {
		t.Fatal("invalid CSRF token accepted")
	}
}

func TestSessionSecretRejectsUnsafeExistingFiles(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 64)
	for _, tc := range []struct {
		name    string
		mode    os.FileMode
		data    []byte
		symlink bool
	}{
		{name: "group-readable", mode: 0640, data: key},
		{name: "world-readable", mode: 0644, data: key},
		{name: "symlink", mode: 0600, data: key, symlink: true},
		{name: "dangling-symlink", symlink: true},
		{name: "too-short", mode: 0600, data: key[:63]},
		{name: "too-large", mode: 0600, data: bytes.Repeat([]byte{0x42}, 1024*1024)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			secret := filepath.Join(dir, "admin-secret")
			file := secret
			if tc.symlink {
				file = filepath.Join(dir, "other")
				if err := os.Symlink(file, secret); err != nil {
					t.Fatal(err)
				}
			}
			if tc.data != nil {
				if err := os.WriteFile(file, tc.data, tc.mode); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(file, tc.mode); err != nil {
					t.Fatal(err)
				}
			}
			sm, err := NewSessionManager(secret)
			if err == nil || sm != nil {
				t.Errorf("unsafe existing secret accepted: %s", tc.name)
			}
			if tc.data != nil {
				data, err := os.ReadFile(file)
				if err != nil || !bytes.Equal(data, tc.data) {
					t.Fatal("existing fixture modified")
				}
			} else if _, err := os.Lstat(file); !os.IsNotExist(err) {
				t.Fatal("dangling symlink target unexpectedly created")
			}
		})
	}
}

func TestSessionSecretRejectsSpecialFile(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "admin-secret")
	if err := unix.Mkfifo(secret, 0600); err != nil {
		t.Fatal(err)
	}
	if sm, err := NewSessionManager(secret); err == nil || sm != nil {
		t.Fatal("special file accepted")
	}
}

func TestSessionSecretConcurrentCreationPreservesOneKey(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "admin-secret")
	const n = 16
	var wg sync.WaitGroup
	ready := make(chan struct{})
	managers := make([]*SessionManager, n)
	errs := make([]error, n)
	for i := range managers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-ready
			managers[i], errs[i] = NewSessionManager(secret)
		}()
	}
	close(ready)
	wg.Wait()
	for i, err := range errs {
		if err != nil || managers[i] == nil {
			t.Fatalf("manager %d failed: %v", i, err)
		}
	}
	encoded, err := managers[0].Encode(SessionData{Username: "fixture", LastActive: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	for i, sm := range managers {
		decoded, err := sm.Decode(encoded)
		if err != nil || decoded.Username != "fixture" {
			t.Fatalf("manager %d used different key: %v", i, err)
		}
	}
	info, err := os.Lstat(secret)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() != 64 {
		t.Fatal("invalid persisted session secret metadata")
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 {
		t.Fatalf("temporary files remain: %d, %v", len(files), err)
	}
}

func TestLoginLimiterPrunesExpiredUnrevisitedIdentities(t *testing.T) {
	limiter := NewLoginLimiter()
	now := time.Now()
	for i := 0; i < 4096; i++ {
		limiter.records[sha256.Sum256([]byte(fmt.Sprintf("stale-%d", i)))] = loginFailureRecord{Count: 1, LastTime: now.Add(-2 * LoginFailureWindow)}
	}
	limiter.records[sha256.Sum256([]byte("blocked"))] = loginFailureRecord{Count: MaxLoginFailedAttempts, LastTime: now, LockoutUntil: now.Add(LoginLockoutDuration)}
	limiter.records[sha256.Sum256([]byte("recent"))] = loginFailureRecord{Count: MaxLoginFailedAttempts - 1, LastTime: now}
	if !limiter.IsRateLimited("blocked") {
		t.Fatal("active lockout lost")
	}
	if want := 2; len(limiter.records) != want {
		t.Errorf("expired identities retained: %d, want %d", len(limiter.records), want)
	}
	limiter.RecordFailure("recent")
	if !limiter.IsRateLimited("recent") {
		t.Fatal("recent failure history lost")
	}
	if limiter.IsRateLimited("new") {
		t.Fatal("new identity unexpectedly rate limited")
	}
	limiter.ResetFailures("recent")
	if limiter.IsRateLimited("recent") {
		t.Fatal("reset failed")
	}
}

func TestLoginLimiterSweepPreservesBoundaryAndLockout(t *testing.T) {
	limiter := NewLoginLimiter()
	now := time.Now()
	boundary := sha256.Sum256([]byte("boundary"))
	locked := sha256.Sum256([]byte("locked"))
	stale := sha256.Sum256([]byte("stale"))
	limiter.records[boundary] = loginFailureRecord{Count: 4, LastTime: now.Add(-LoginFailureWindow)}
	limiter.records[locked] = loginFailureRecord{Count: 5, LastTime: now.Add(-2 * LoginFailureWindow), LockoutUntil: now.Add(time.Minute)}
	limiter.records[stale] = loginFailureRecord{Count: 1, LastTime: now.Add(-2 * LoginFailureWindow)}
	limiter.pruneExpired(now)
	if len(limiter.records) != 2 || limiter.records[boundary].Count != 4 || limiter.records[locked].Count != 5 {
		t.Fatal("sweep discarded active failure or lockout")
	}
	limiter.records[stale] = loginFailureRecord{Count: 1, LastTime: now.Add(-2 * LoginFailureWindow)}
	limiter.pruneExpired(now.Add(time.Second))
	if len(limiter.records) != 3 {
		t.Fatal("sweep repeated before its interval")
	}
	limiter.pruneExpired(now.Add(LoginFailureWindow))
	if len(limiter.records) != 0 {
		t.Fatal("expired records not removed at next sweep")
	}
}

func TestLoginLimiterLongIdentityAndConcurrentFailures(t *testing.T) {
	limiter := NewLoginLimiter()
	key := strings.Repeat("x", 1<<20)
	hash := sha256.Sum256([]byte(key))
	var wg sync.WaitGroup
	for i := 0; i < MaxLoginFailedAttempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			limiter.RecordFailure(key)
		}()
	}
	wg.Wait()
	if !limiter.IsRateLimited(key) || len(limiter.records) != 1 || limiter.records[hash].Count != MaxLoginFailedAttempts {
		t.Fatal("fixed-size record or concurrent rate limit incorrect")
	}
	if limiter.IsRateLimited(key + "different") {
		t.Fatal("different identity shares lockout")
	}
	limiter.ResetFailures(key)
	if limiter.IsRateLimited(key) || len(limiter.records) != 0 {
		t.Fatal("reset did not remove identity")
	}
}
