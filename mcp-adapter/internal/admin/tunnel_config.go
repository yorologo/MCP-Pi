package admin

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/flosch/pongo2/v6"
	"golang.org/x/sys/unix"
)

const tunnelEnvFilename = "tunnel.env"
const tunnelEnvLimit = 64 * 1024
const tunnelIDKey = "CONTROL_PLANE_TUNNEL_ID"
const tunnelAPIKey = "CONTROL_PLANE_API_KEY"

var envName = regexp.MustCompile("^[A-Za-z_][A-Za-z0-9_]*$")
var providerToken = regexp.MustCompile("^[A-Za-z0-9._~+/=:@-]+$")

type tunnelEnv struct {
	lines     []string
	positions map[string]int
	present   map[string]bool
	raw       []byte
	info      os.FileInfo
}

func newTunnelEnv() tunnelEnv {
	return tunnelEnv{positions: map[string]int{}, present: map[string]bool{}}
}

// A deliberately restricted, unambiguous subset of systemd EnvironmentFile.
// Preserve existing single-line assignments and comments verbatim. Never
// interpret the file as a shell script, and reject multiline or duplicate keys.
func parseTunnelEnv(raw []byte) (tunnelEnv, error) {
	doc := newTunnelEnv()
	if len(raw) > tunnelEnvLimit || !utf8.Valid(raw) || bytes.ContainsAny(raw, "\x00\r") || bytes.Contains(raw, []byte("\xef\xbb\xbf")) {
		return doc, errors.New("unsupported tunnel configuration format")
	}
	doc.raw = raw
	doc.lines = strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(raw) == 0 {
		doc.lines = nil
	}
	for i, line := range doc.lines {
		trim := strings.Trim(line, " \t")
		for _, c := range line {
			if c < 32 && c != '\t' {
				return newTunnelEnv(), errors.New("unsupported tunnel configuration format")
			}
		}
		if strings.Contains(trim, "\\") {
			return newTunnelEnv(), errors.New("unsupported tunnel configuration format")
		}
		if trim == "" || strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, ";") {
			continue
		}
		name, value, ok := strings.Cut(trim, "=")
		if !ok || !envName.MatchString(name) {
			return newTunnelEnv(), errors.New("unsupported tunnel configuration format")
		}
		if _, exists := doc.positions[name]; exists {
			return newTunnelEnv(), errors.New("duplicate tunnel configuration entry")
		}
		value = strings.Trim(value, " \t")
		if len(value) > 0 && (value[0] == '"' || value[0] == '\'') {
			quote := value[0]
			if len(value) < 2 || value[len(value)-1] != quote || strings.ContainsRune(value[1:len(value)-1], rune(quote)) {
				return newTunnelEnv(), errors.New("unsupported tunnel configuration format")
			}
			value = value[1 : len(value)-1]
		} else if strings.ContainsAny(value, "\x22'") {
			return newTunnelEnv(), errors.New("unsupported tunnel configuration format")
		}
		doc.positions[name] = i
		doc.present[name] = strings.TrimSpace(value) != ""
	}
	return doc, nil
}

func privateMode(info os.FileInfo, mode os.FileMode, dir bool) bool {
	if dir {
		return info.IsDir() && info.Mode().Perm() == mode
	}
	return info.Mode().IsRegular() && info.Mode().Perm() == mode
}

func openPrivateTunnelDir(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	dir := os.NewFile(uintptr(fd), path)
	var st unix.Stat_t
	info, err := dir.Stat()
	if err != nil || unix.Fstat(fd, &st) != nil || !privateMode(info, 0700, true) || st.Uid != uint32(os.Geteuid()) {
		dir.Close()
		return nil, errors.New("private tunnel directory unavailable")
	}
	return dir, nil
}

func readTunnelEnv(dir *os.File) (tunnelEnv, error) {
	doc := newTunnelEnv()
	fd, err := unix.Openat(int(dir.Fd()), tunnelEnvFilename, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return doc, nil
	}
	if err != nil {
		return doc, errors.New("private tunnel file unavailable")
	}
	f := os.NewFile(uintptr(fd), tunnelEnvFilename)
	defer f.Close()
	info, err := f.Stat()
	var st unix.Stat_t
	if err != nil || unix.Fstat(fd, &st) != nil || !privateMode(info, 0600, false) || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || info.Size() > tunnelEnvLimit {
		return doc, errors.New("invalid private tunnel file metadata")
	}
	raw, err := io.ReadAll(io.LimitReader(f, tunnelEnvLimit+1))
	if err != nil {
		return doc, errors.New("private tunnel file unreadable")
	}
	doc, err = parseTunnelEnv(raw)
	if err != nil {
		return newTunnelEnv(), err
	}
	doc.info = info
	return doc, nil
}

func (doc tunnelEnv) updated(id, key string) ([]byte, error) {
	changes := []struct{ name, value string }{{tunnelIDKey, id}, {tunnelAPIKey, key}}
	if id == "" && key == "" {
		return nil, errors.New("enter at least one replacement")
	}
	lines := append([]string(nil), doc.lines...)
	for _, change := range changes {
		if change.value == "" {
			if !doc.present[change.name] {
				return nil, errors.New("both tunnel credentials are required initially")
			}
			continue
		}
		if len(change.value) > 4096 || !providerToken.MatchString(change.value) {
			return nil, errors.New("invalid tunnel credential format")
		}
		line := change.name + "=" + change.value
		if i, ok := doc.positions[change.name]; ok {
			lines[i] = line
		} else {
			lines = append(lines, line)
		}
	}
	result := []byte(strings.Join(lines, "\n") + "\n")
	if len(result) > tunnelEnvLimit {
		return nil, errors.New("tunnel configuration too large")
	}
	return result, nil
}

// Atomic publication into the existing service directory. No shell, no
// service restart, no alternate secret store. A final audit is required
// before reporting success; a filesystem/DB transaction is not claimed.
func replaceTunnelEnv(ctx context.Context, dir *os.File, previous tunnelEnv, data []byte) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	name := ".tunnel-config-" + rand.Text()
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return false, err
	}
	temp := os.NewFile(uintptr(fd), name)
	defer unix.Unlinkat(int(dir.Fd()), name, 0)
	if err := temp.Chmod(0600); err != nil {
		temp.Close()
		return false, err
	}
	if _, err := temp.Write(data); err != nil {
		temp.Close()
		return false, err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return false, err
	}
	if err := temp.Close(); err != nil {
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	// Detect operator edits since inspection. The trusted host administrator
	// must not edit this file concurrently with Admin; this is not cross-process CAS.
	current, err := readTunnelEnv(dir)
	if err != nil {
		return false, err
	}
	same := current.info == nil && previous.info == nil
	if current.info != nil && previous.info != nil {
		same = os.SameFile(current.info, previous.info) && current.info.ModTime().Equal(previous.info.ModTime()) && bytes.Equal(current.raw, previous.raw)
	}
	if !same {
		return false, errors.New("tunnel configuration changed; reload")
	}
	if previous.info == nil {
		err = unix.Renameat2(int(dir.Fd()), name, int(dir.Fd()), tunnelEnvFilename, unix.RENAME_NOREPLACE)
	} else {
		err = unix.Renameat(int(dir.Fd()), name, int(dir.Fd()), tunnelEnvFilename)
	}
	if err != nil {
		return false, err
	}
	if err := dir.Sync(); err != nil {
		return true, err
	}
	observed, err := readTunnelEnv(dir)
	if err != nil || observed.info == nil || !bytes.Equal(observed.raw, data) {
		return true, errors.New("saved configuration could not be verified")
	}
	return true, nil
}

// Compensate a failed save without retaining a second secret file. Only
// restore if the current file still matches the attempted replacement.
// The trusted host administrator must not edit or restart concurrently.
func restoreTunnelEnv(ctx context.Context, dir *os.File, previous tunnelEnv, replacement []byte) bool {
	current, err := readTunnelEnv(dir)
	if err != nil || current.info == nil || !bytes.Equal(current.raw, replacement) || ctx.Err() != nil {
		return false
	}
	if previous.info != nil {
		changed, err := replaceTunnelEnv(ctx, dir, current, previous.raw)
		return changed && err == nil
	}
	if unix.Unlinkat(int(dir.Fd()), tunnelEnvFilename, 0) != nil || dir.Sync() != nil {
		return false
	}
	observed, err := readTunnelEnv(dir)
	return err == nil && observed.info == nil
}

func confidentialAdminRequest(r *http.Request) bool {
	// Direct TLS or a trusted host-local connection (e.g. SSH port forward).
	// Never grant this gate solely from X-Forwarded-Proto or a Host header.
	if r.TLS != nil {
		return true
	}
	for _, header := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-IP"} {
		if r.Header.Get(header) != "" {
			return false
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		return false
	}
	host = r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	return strings.EqualFold(host, "localhost") || (net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback())
}

func (s *Server) tunnelConfigRevision(doc tunnelEnv) string {
	metadata := "missing"
	if doc.info != nil {
		stat, ok := doc.info.Sys().(*syscall.Stat_t)
		if !ok {
			return ""
		}
		metadata = fmt.Sprintf("%d/%d/%d/%d", stat.Dev, stat.Ino, doc.info.Size(), doc.info.ModTime().UnixNano())
	}
	mac := hmac.New(sha256.New, s.sessionMgr.bindingKey)
	_, _ = mac.Write([]byte("mcp-admin-tunnel-config-v1\x00" + metadata))
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *Server) renderChatGPTConnection(w http.ResponseWriter, r *http.Request, message string, status int) {
	data := pongo2.Context{"section": "clients", "secure_access": confidentialAdminRequest(r), "message": message,
		"binary_state": executableState("/usr/local/bin/openai-tunnel-client"),
		"bearer_state": privateConfigState(filepath.Join(s.cfg.ConfigDir, "tunnel-mcp.token"))}
	dir, err := openPrivateTunnelDir(s.cfg.ConfigDir)
	if err == nil {
		defer dir.Close()
		doc, err := readTunnelEnv(dir)
		if err == nil {
			data["config_editable"] = true
			data["revision"] = s.tunnelConfigRevision(doc)
			data["id_configured"] = doc.present[tunnelIDKey]
			data["key_configured"] = doc.present[tunnelAPIKey]
		}
	}
	s.renderStatus(w, r, "chatgpt_connection.html", data, status)
}

func (s *Server) handleChatGPTConnection(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		s.renderChatGPTConnection(w, r, "", http.StatusOK)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !confidentialAdminRequest(r) {
		s.renderChatGPTConnection(w, r, "Use a confidential local Admin connection to change tunnel credentials.", http.StatusForbidden)
		return
	}
	sess := getSession(r)
	if sess.Username == "" {
		http.Error(w, "Authentication required", http.StatusUnauthorized)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form data", http.StatusBadRequest)
		return
	}
	if len(r.PostForm["tunnel_id"]) != 1 || len(r.PostForm["tunnel_key"]) != 1 || len(r.PostForm["current_password"]) != 1 || len(r.PostForm["revision"]) != 1 {
		s.renderChatGPTConnection(w, r, "Invalid or ambiguous credential form.", http.StatusUnprocessableEntity)
		return
	}
	password := r.PostForm.Get("current_password")
	limiterKey := "tunnel-config:" + sess.Username
	if s.loginLimiter.IsRateLimited(limiterKey) {
		s.renderChatGPTConnection(w, r, "Too many failed attempts. Try again later.", http.StatusTooManyRequests)
		return
	}
	user, err := s.cfg.Store.GetAdminUser(r.Context(), sess.Username)
	if err != nil || user == nil || !user.Enabled {
		http.Error(w, "Account unavailable", http.StatusServiceUnavailable)
		return
	}
	if !s.beginCredentialWork(w, r) {
		return
	}
	defer s.credentialWorkMu.Unlock()
	if len(password) == 0 || len(password) > 1024 || !CheckPasswordHash(user.PasswordHash, password) {
		s.loginLimiter.RecordFailure(limiterKey)
		s.RecordAudit(r, "tunnel_config_denied", "", "", false, "AUTH_FAILED", "Tunnel credential reauthentication rejected", false)
		s.renderChatGPTConnection(w, r, "Current password incorrect.", http.StatusForbidden)
		return
	}
	s.loginLimiter.ResetFailures(limiterKey)
	if !s.tunnelConfigMu.TryLock() {
		s.renderChatGPTConnection(w, r, "Another tunnel configuration change is running.", http.StatusConflict)
		return
	}
	defer s.tunnelConfigMu.Unlock()
	dir, err := openPrivateTunnelDir(s.cfg.ConfigDir)
	if err != nil {
		s.renderChatGPTConnection(w, r, "Private tunnel configuration is unavailable.", http.StatusConflict)
		return
	}
	defer dir.Close()
	doc, err := readTunnelEnv(dir)
	if err != nil {
		s.renderChatGPTConnection(w, r, "Existing tunnel configuration requires local review.", http.StatusConflict)
		return
	}
	if revision := s.tunnelConfigRevision(doc); revision == "" || !hmac.Equal([]byte(revision), []byte(r.PostForm.Get("revision"))) {
		s.renderChatGPTConnection(w, r, "Tunnel configuration changed. Reload the form before saving.", http.StatusConflict)
		return
	}
	replacement, err := doc.updated(r.PostForm.Get("tunnel_id"), r.PostForm.Get("tunnel_key"))
	if err != nil {
		s.renderChatGPTConnection(w, r, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if err := s.cfg.Store.RecordActivity(r.Context(), s.auditEntry(r, "tunnel_config_attempt", "", "", true, "", "Save provider tunnel configuration; no credential values recorded")); err != nil {
		http.Error(w, "Required audit unavailable", http.StatusServiceUnavailable)
		return
	}
	published, err := replaceTunnelEnv(r.Context(), dir, doc, replacement)
	restore := func() bool {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
		defer cancel()
		return restoreTunnelEnv(ctx, dir, doc, replacement)
	}
	restored := false
	code := ""
	detail := "Tunnel configuration save completed; activation separate"
	if err != nil {
		code = "TUNNEL_CONFIG_WRITE_FAILED"
		detail = "Tunnel configuration save not verified"
		if published {
			restored = restore()
			if restored {
				detail += "; previous file state restored"
			}
		}
	}
	if auditErr := s.cfg.Store.RecordActivity(r.Context(), s.auditEntry(r, "tunnel_config_save", "", "", err == nil, code, detail)); auditErr != nil {
		if published && err == nil {
			restored = restore()
		}
		message := "Final audit unavailable. Configuration may have changed; do not activate until reviewed."
		if restored {
			message = "Final audit unavailable. Previous file state restored; live tunnel state is not verified."
		}
		if !published {
			message = "Configuration was not saved. Review and retry."
		}
		s.renderChatGPTConnection(w, r, message, http.StatusServiceUnavailable)
		return
	}
	if err != nil {
		if restored {
			s.renderChatGPTConnection(w, r, "Save verification failed. Previous file state restored; live tunnel state is not verified.", http.StatusServiceUnavailable)
		} else if published {
			s.renderChatGPTConnection(w, r, "Configuration was written but durability could not be verified. Review before activation.", http.StatusServiceUnavailable)
		} else {
			s.renderChatGPTConnection(w, r, "Configuration was not saved. Review and retry.", http.StatusConflict)
		}
		return
	}
	sess.Flash("Tunnel configuration saved. Activation is separate; live connection not verified.", "success")
	http.Redirect(w, r, "/connections/chatgpt", http.StatusFound)
}
