package admin

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/securecookie"
	"golang.org/x/crypto/scrypt"
	"golang.org/x/sys/unix"
)

const (
	SessionTimeout         = 30 * time.Minute
	MaxLoginFailedAttempts = 5
	LoginFailureWindow     = 5 * time.Minute
	LoginLockoutDuration   = 1 * time.Minute
	DefaultSessionCookie   = "mcp_admin_session"
)

// The appliance's canonical scrypt parameters are also the maximum legacy
// verification work and primary-array budget. Never let stored parameters
// dictate unbounded allocation or CPU, even with serialized credential work.
const (
	maxStoredPasswordHashBytes = 512
	maxPasswordSaltBytes       = 128
	maxScryptWork              = 32768 * 8
	maxScryptArrayBytes        = 128 * 8 * (32768 + 1 + 2)
	maxPBKDF2Iterations        = 2_000_000
)

// Werkzeug emits a full lowercase hexadecimal digest. Validate the whole
// representation before deriving any key, never compare a truncated prefix.
func storedPasswordDigest(encoded string, size int) []byte {
	if len(encoded) != 2*size {
		return nil
	}
	for _, c := range encoded {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return nil
		}
	}
	digest, err := hex.DecodeString(encoded)
	if err != nil {
		return nil
	}
	return digest
}

func boundedScryptParameters(n, r, p int) bool {
	if n <= 1 || n&(n-1) != 0 || r <= 0 || p <= 0 ||
		n > maxScryptWork || r > maxScryptWork || p > maxScryptWork {
		return false
	}
	// Individual bounds above make each uint64 multiplication overflow-safe.
	// Account for v, xy and b primary arrays, not only v.
	work := uint64(n) * uint64(r) * uint64(p)
	arrays := 128 * uint64(r) * (uint64(n) + uint64(p) + 2)
	return work <= maxScryptWork && arrays <= maxScryptArrayBytes
}

// CheckPasswordHash verifies complete Werkzeug-compatible scrypt and PBKDF2
// verifiers within the appliance's explicit resource budgets.
func CheckPasswordHash(passwordHash, password string) bool {
	if len(passwordHash) > maxStoredPasswordHashBytes {
		return false
	}
	parts := strings.Split(passwordHash, "$")
	if len(parts) != 3 || len(parts[1]) == 0 || len(parts[1]) > maxPasswordSaltBytes {
		return false
	}
	methodParams := strings.Split(parts[0], ":")
	salt := []byte(parts[1])

	switch methodParams[0] {
	case "scrypt":
		if len(methodParams) != 4 {
			return false
		}
		N, err := strconv.Atoi(methodParams[1])
		if err != nil {
			return false
		}
		r, err := strconv.Atoi(methodParams[2])
		if err != nil {
			return false
		}
		p, err := strconv.Atoi(methodParams[3])
		if err != nil || !boundedScryptParameters(N, r, p) {
			return false
		}
		expected := storedPasswordDigest(parts[2], 64)
		if expected == nil {
			return false
		}
		dk, err := scrypt.Key([]byte(password), salt, N, r, p, len(expected))
		return err == nil && subtle.ConstantTimeCompare(dk, expected) == 1

	case "pbkdf2":
		if len(methodParams) != 3 {
			return false
		}
		iter, err := strconv.Atoi(methodParams[2])
		if err != nil || iter <= 0 || iter > maxPBKDF2Iterations {
			return false
		}
		var h func() hash.Hash
		switch methodParams[1] {
		case "sha256":
			h = sha256.New
		case "sha512":
			h = sha512.New
		default:
			return false
		}
		expected := storedPasswordDigest(parts[2], h().Size())
		if expected == nil {
			return false
		}
		dk, err := pbkdf2.Key(h, password, salt, iter, len(expected))
		return err == nil && subtle.ConstantTimeCompare(dk, expected) == 1
	}

	return false
}

// GeneratePasswordHash creates a Werkzeug-compatible scrypt:32768:8:1 password hash.
func GeneratePasswordHash(password string) (string, error) {
	saltBytes := make([]byte, 16)
	if _, err := rand.Read(saltBytes); err != nil {
		return "", err
	}
	salt := hex.EncodeToString(saltBytes)
	dk, err := scrypt.Key([]byte(password), []byte(salt), 32768, 8, 1, 64)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("scrypt:32768:8:1$%s$%s", salt, hex.EncodeToString(dk)), nil
}

// A submitted login identity is not trusted account metadata. Keep audit
// rows bounded even on already rate-limited requests, and escape control
// characters in short identities. Large identities remain correlatable
// without storing input-sized text (or an ambiguous truncated prefix).
func loginAuditIdentity(value string) string {
	const maxLiteralBytes = 64
	if len(value) > maxLiteralBytes {
		return fmt.Sprintf("sha256:%x (%d bytes)", sha256.Sum256([]byte(value)), len(value))
	}
	return strconv.Quote(value)
}

type loginFailureRecord struct {
	Count        int
	LastTime     time.Time
	LockoutUntil time.Time
}

type LoginLimiter struct {
	mu sync.Mutex
	// Fixed-size identities avoid retaining submitted username/form buffers.
	records   map[[sha256.Size]byte]loginFailureRecord
	nextSweep time.Time
}

func NewLoginLimiter() *LoginLimiter {
	return &LoginLimiter{records: make(map[[sha256.Size]byte]loginFailureRecord)}
}

// Called under mu. Do not evict live failures or lockouts to reclaim memory.
// Sweep only once per failure window, not for every submitted identity.
func (l *LoginLimiter) pruneExpired(now time.Time) {
	if now.Before(l.nextSweep) {
		return
	}
	l.nextSweep = now.Add(LoginFailureWindow)
	before := len(l.records)
	for key, rec := range l.records {
		if !now.Before(rec.LockoutUntil) && now.Sub(rec.LastTime) > LoginFailureWindow {
			delete(l.records, key)
		}
	}
	// Go maps do not necessarily release storage after deleting entries.
	// If most of a large map expired, rebuild from only the live records.
	if removed := before - len(l.records); removed >= 64 && removed > len(l.records) {
		remaining := make(map[[sha256.Size]byte]loginFailureRecord, len(l.records))
		for key, rec := range l.records {
			remaining[key] = rec
		}
		l.records = remaining
	}
}

func (l *LoginLimiter) IsRateLimited(key string) bool {
	identity := sha256.Sum256([]byte(key))
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.pruneExpired(now)
	rec, exists := l.records[identity]
	if !exists {
		return false
	}
	if now.Before(rec.LockoutUntil) {
		return true
	}
	if now.Sub(rec.LastTime) > LoginFailureWindow {
		delete(l.records, identity)
		return false
	}
	return false
}

func (l *LoginLimiter) RecordFailure(key string) {
	identity := sha256.Sum256([]byte(key))
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.pruneExpired(now)
	rec, exists := l.records[identity]
	if !exists || now.Sub(rec.LastTime) > LoginFailureWindow {
		l.records[identity] = loginFailureRecord{Count: 1, LastTime: now}
		return
	}
	rec.Count++
	rec.LastTime = now
	if rec.Count >= MaxLoginFailedAttempts {
		rec.LockoutUntil = now.Add(LoginLockoutDuration)
	}
	l.records[identity] = rec
}

func (l *LoginLimiter) ResetFailures(key string) {
	identity := sha256.Sum256([]byte(key))
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.records, identity)
}

// VerifyPassword is an alias for CheckPasswordHash.
func VerifyPassword(passwordHash, password string) bool {
	return CheckPasswordHash(passwordHash, password)
}

type FlashMessage struct {
	Category string `json:"category"`
	Message  string `json:"message"`
}

type SessionData struct {
	PendingLanguage   string                 `json:"pending_language,omitempty"`
	CredentialBinding string                 `json:"credential_binding,omitempty"`
	Username          string                 `json:"username"`
	CSRFToken         string                 `json:"csrf_token"`
	LastActive        time.Time              `json:"last_active"`
	Flashes           []FlashMessage         `json:"flashes,omitempty"`
	Pending           map[string]interface{} `json:"pending,omitempty"`
}

func (s *SessionData) Flash(msg, category string) {
	if s == nil {
		return
	}
	s.Flashes = append(s.Flashes, FlashMessage{
		Category: category,
		Message:  msg,
	})
}

func (s *SessionData) PopFlashes() []FlashMessage {
	if s == nil {
		return nil
	}
	f := s.Flashes
	s.Flashes = nil
	return f
}

type SessionManager struct {
	sc         *securecookie.SecureCookie
	secretPath string
	bindingKey []byte
}

func NewSessionManager(secretFile string) (*SessionManager, error) {
	if secretFile == "" {
		home := os.Getenv("MCP_GATEWAY_HOME")
		if home == "" {
			home = "/home/mcp-gateway"
		}
		secretFile = filepath.Join(home, ".config", "mcp-gateway", "admin-secret")
	}
	if err := os.MkdirAll(filepath.Dir(secretFile), 0o700); err != nil {
		return nil, fmt.Errorf("create secret directory: %w", err)
	}

	data, err := readSessionSecret(secretFile)
	if errors.Is(err, os.ErrNotExist) {
		if err := createSessionSecret(secretFile); err != nil {
			return nil, fmt.Errorf("create session secret: %w", err)
		}
		data, err = readSessionSecret(secretFile)
	}
	if err != nil {
		return nil, fmt.Errorf("read session secret: %w", err)
	}
	hashKey, blockKey := data[:32], data[32:]

	sc := securecookie.New(hashKey, blockKey)
	sc.MaxAge(int(SessionTimeout.Seconds()))
	return &SessionManager{sc: sc, secretPath: secretFile, bindingKey: hashKey}, nil
}

// Verify the opened file, not a separate path lookup. Never follow a symlink
// or block on a special file, and bound the read to the key size plus one byte.
func readSessionSecret(path string) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() != 64 {
		return nil, errors.New("session secret must be a private regular file containing exactly 64 bytes")
	}
	data, err := io.ReadAll(io.LimitReader(f, 65))
	if err != nil || len(data) != 64 {
		return nil, errors.New("invalid session secret content")
	}
	return data, nil
}

// Publish a complete private key without replacing a key created by another
// process in the meantime. Reuse the same no-replace primitive as tunnel setup.
func createSessionSecret(path string) error {
	data := make([]byte, 64)
	if _, err := rand.Read(data); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	temp, err := os.CreateTemp(dir, ".admin-secret-")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	defer temp.Close()
	if err := temp.Chmod(0600); err != nil {
		return err
	}
	if _, err := temp.Write(data); err != nil {
		return err
	}
	if err := temp.Sync(); err != nil {
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	err = unix.Renameat2(unix.AT_FDCWD, temp.Name(), unix.AT_FDCWD, path, unix.RENAME_NOREPLACE)
	if errors.Is(err, os.ErrExist) {
		return nil // NewSessionManager validates the winning file.
	}
	if err != nil {
		return err
	}
	parent, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer parent.Close()
	return parent.Sync()
}

// CredentialBinding is a domain-separated keyed proof of the current
// credential. Never put the password or password hash in session state.
func (sm *SessionManager) CredentialBinding(username, passwordHash string) string {
	mac := hmac.New(sha256.New, sm.bindingKey)
	_, _ = mac.Write([]byte("mcp-admin-credential-v1\x00" + username + "\x00" + passwordHash))
	return hex.EncodeToString(mac.Sum(nil))
}

func (sm *SessionManager) Encode(data SessionData) (string, error) {
	return sm.sc.Encode(DefaultSessionCookie, data)
}

func (sm *SessionManager) Decode(cookieValue string) (*SessionData, error) {
	var data SessionData
	if err := sm.sc.Decode(DefaultSessionCookie, cookieValue, &data); err != nil {
		return nil, err
	}
	if time.Since(data.LastActive) > SessionTimeout {
		return nil, errors.New("session expired")
	}
	return &data, nil
}

func (sm *SessionManager) SetCookie(w http.ResponseWriter, r *http.Request, data SessionData) error {
	data.LastActive = time.Now()
	encoded, err := sm.Encode(data)
	if err != nil {
		return err
	}
	isSecure := r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
	http.SetCookie(w, &http.Cookie{
		Name:     DefaultSessionCookie,
		Value:    encoded,
		Path:     "/",
		MaxAge:   int(SessionTimeout.Seconds()),
		HttpOnly: true,
		Secure:   isSecure,
		SameSite: http.SameSiteStrictMode,
	})
	return nil
}

func (sm *SessionManager) ClearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     DefaultSessionCookie,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

func (sm *SessionManager) GetSession(r *http.Request) *SessionData {
	c, err := r.Cookie(DefaultSessionCookie)
	if err != nil {
		return nil
	}
	data, err := sm.Decode(c.Value)
	if err != nil {
		return nil
	}
	return data
}

func GenerateCSRFToken() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func ValidateCSRFToken(token, expected string) bool {
	if token == "" || expected == "" {
		return false
	}
	return hmac.Equal([]byte(token), []byte(expected))
}
