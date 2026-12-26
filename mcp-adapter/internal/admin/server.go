package admin

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/flosch/pongo2/v6"
	"mcp-gateway-adapter/internal/brand"
	"mcp-gateway-adapter/internal/buildinfo"
	"mcp-gateway-adapter/internal/core"
	"mcp-gateway-adapter/internal/discovery"
	"mcp-gateway-adapter/internal/registry"
)

// ServerConfig holds the parameters for running the Admin web console.
type ServerConfig struct {
	Host               string
	Port               int
	AllowedHosts       []string
	SecretFile         string
	BootstrapTokenFile string
	ConfigDir          string
	Store              *registry.Store
	Core               *core.Core
	Discovery          *discovery.TargetDiscovery
	Version            string
	TLSConfig          *tls.Config
}

// Server implements the complete Go-only Admin Web console.
type Server struct {
	cfg              ServerConfig
	mux              *http.ServeMux
	templates        *pongo2.TemplateSet
	sessionMgr       *SessionManager
	loginLimiter     *LoginLimiter
	maintenanceMu    sync.Mutex
	tunnelConfigMu   sync.Mutex
	credentialWorkMu sync.Mutex
}

// BootstrapTokenPath returns the one-time Admin bootstrap token path used by
// both Web and CLI setup. A custom Admin secret keeps both files together.
func BootstrapTokenPath(secretFile string) string {
	if strings.TrimSpace(secretFile) != "" {
		return filepath.Join(filepath.Dir(secretFile), "admin-bootstrap.token")
	}
	home := os.Getenv("MCP_GATEWAY_HOME")
	if home == "" {
		home = "/home/mcp-gateway"
	}
	return filepath.Join(home, ".config", "mcp-gateway", "admin-bootstrap.token")
}

// NewServer initializes a new Admin Web Server with all routes and middleware.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.ConfigDir == "" {
		cfg.ConfigDir = applianceConfigDir
	}
	if cfg.Host == "" {
		cfg.Host = "127.0.0.1"
	}
	if cfg.Port <= 0 {
		cfg.Port = 8080
	}
	if len(cfg.AllowedHosts) == 0 {
		cfg.AllowedHosts = []string{"127.0.0.1", "localhost", cfg.Host}
	}
	if cfg.Discovery == nil {
		cfg.Discovery = discovery.NewTargetDiscovery("")
	}
	if cfg.Version == "" {
		cfg.Version = buildinfo.GatewayVersion
	}
	if strings.TrimSpace(cfg.BootstrapTokenFile) == "" {
		cfg.BootstrapTokenFile = BootstrapTokenPath(cfg.SecretFile)
	}

	sessionMgr, err := NewSessionManager(cfg.SecretFile)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize session manager: %w", err)
	}

	templates := NewTemplateSet()

	s := &Server{
		cfg:          cfg,
		mux:          http.NewServeMux(),
		templates:    templates,
		sessionMgr:   sessionMgr,
		loginLimiter: NewLoginLimiter(),
	}

	s.registerRoutes()
	return s, nil
}

// Handler returns the root HTTP handler wrapped in security middleware.
func (s *Server) Handler() http.Handler {
	return s.securityMiddleware(s.mux)
}

func (s *Server) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.TLSConfig != nil && r.TLS == nil {
			http.Error(w, "HTTPS required", http.StatusBadRequest)
			return
		}

		// 1. Host header validation (prevent DNS rebinding)
		host := r.Host
		if colon := strings.LastIndex(host, ":"); colon != -1 {
			host = host[:colon]
		}
		host = strings.Trim(host, "[]")
		host = strings.ToLower(strings.TrimSpace(host))

		allowed := false
		for _, h := range s.cfg.AllowedHosts {
			cleanH := strings.ToLower(strings.TrimSpace(h))
			if cleanH == "*" || cleanH == host {
				allowed = true
				break
			}
		}
		if !allowed {
			http.Error(w, "Untrusted Host header", http.StatusForbidden)
			return
		}

		// 2. Strict Security Headers
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none';")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
		w.Header().Set("Pragma", "no-cache")

		// Public, immutable branding never creates or refreshes a session.
		if r.URL.Path == "/static/mini-web.svg" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			next.ServeHTTP(w, r)
			return
		}

		// 3. Load Session from Cookie
		sess := s.sessionMgr.GetSession(r)
		if sess == nil {
			sess = &SessionData{
				CSRFToken: GenerateCSRFToken(),
			}
		} else if sess.Username != "" && time.Since(sess.LastActive) > SessionTimeout {
			sess = &SessionData{
				CSRFToken: GenerateCSRFToken(),
			}
			sess.Flash("Session expired due to inactivity. Please log in again.", "warning")
		} else if sess.Username != "" {
			user, err := s.cfg.Store.GetAdminUser(r.Context(), sess.Username)
			if err != nil {
				http.Error(w, "Admin session could not be verified", http.StatusServiceUnavailable)
				return
			}
			if user == nil || !user.Enabled || sess.CredentialBinding == "" || !hmac.Equal([]byte(sess.CredentialBinding), []byte(s.sessionMgr.CredentialBinding(user.Username, user.PasswordHash))) {
				sess = &SessionData{CSRFToken: GenerateCSRFToken()}
				sess.Flash("Credentials changed or session no longer valid. Sign in again.", "warning")
			} else {
				sess.LastActive = time.Now()
			}
		}

		ctx := context.WithValue(r.Context(), sessionContextKey, sess)
		recW := &sessionResponseWriter{
			ResponseWriter: w,
			sess:           sess,
			server:         s,
			req:            r,
		}

		// 4. CSRF Check on mutating methods (POST, PUT, DELETE, PATCH)
		if r.Method == "POST" || r.Method == "PUT" || r.Method == "DELETE" || r.Method == "PATCH" {
			if !strings.HasPrefix(r.URL.Path, "/static/") {
				const maxAdminFormBytes = 1 << 20
				if r.ContentLength > maxAdminFormBytes {
					http.Error(w, "Form too large", http.StatusRequestEntityTooLarge)
					return
				}
				if r.Body != nil {
					r.Body = http.MaxBytesReader(w, r.Body, maxAdminFormBytes)
				}
				if r.ContentLength != 0 {
					media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
					if err != nil || media != "application/x-www-form-urlencoded" {
						http.Error(w, "Unsupported form content type", http.StatusUnsupportedMediaType)
						return
					}
				}
				if err := r.ParseForm(); err != nil {
					var tooLarge *http.MaxBytesError
					if errors.As(err, &tooLarge) {
						http.Error(w, "Form too large", http.StatusRequestEntityTooLarge)
						return
					}
					http.Error(w, "Invalid form data", http.StatusBadRequest)
					return
				}
				token := r.FormValue("csrf_token")
				if token == "" {
					token = r.Header.Get("X-CSRF-Token")
				}
				if !ValidateCSRFToken(token, sess.CSRFToken) {
					http.Error(w, "CSRF token missing or invalid", http.StatusForbidden)
					return
				}
			}
		}

		next.ServeHTTP(recW, r.WithContext(ctx))
	})
}

type sessionContextKeyType struct{}

var sessionContextKey = sessionContextKeyType{}

func getSession(r *http.Request) *SessionData {
	if val := r.Context().Value(sessionContextKey); val != nil {
		if sess, ok := val.(*SessionData); ok {
			return sess
		}
	}
	return &SessionData{CSRFToken: GenerateCSRFToken()}
}

type sessionResponseWriter struct {
	http.ResponseWriter
	sess   *SessionData
	server *Server
	req    *http.Request
	wrote  bool
}

// Unwrap lets the standard ResponseController reach the real HTTP writer.
func (w *sessionResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *sessionResponseWriter) WriteHeader(status int) {
	if !w.wrote {
		if w.sess != nil {
			_ = w.server.sessionMgr.SetCookie(w.ResponseWriter, w.req, *w.sess)
		}
		w.wrote = true
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *sessionResponseWriter) Write(b []byte) (int, error) {
	if !w.wrote {
		if w.sess != nil {
			_ = w.server.sessionMgr.SetCookie(w.ResponseWriter, w.req, *w.sess)
		}
		w.wrote = true
	}
	return w.ResponseWriter.Write(b)
}

// HTTPServer is the single source of Admin HTTP and TLS timeouts.
func (s *Server) HTTPServer() *http.Server {
	return &http.Server{Handler: s.Handler(), ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, TLSConfig: s.cfg.TLSConfig}
}

// ServeHTTPServer uses the explicitly configured transport, without fallback.
func (s *Server) ServeHTTPServer(server *http.Server, listener net.Listener) error {
	if s.cfg.TLSConfig != nil {
		return server.ServeTLS(listener, "", "")
	}
	return server.Serve(listener)
}

func (s *Server) Serve(listener net.Listener) error {
	return s.ServeHTTPServer(s.HTTPServer(), listener)
}

// ListenAndServe binds to Host:Port and serves traffic.
func (s *Server) ListenAndServe() error {
	addr := net.JoinHostPort(s.cfg.Host, fmt.Sprint(s.cfg.Port))
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return s.Serve(l)
}

// RecordAudit logs an activity event to the registry store.
func (s *Server) auditEntry(r *http.Request, action, targetID, projectID string, success bool, errorCode, detail string) registry.Activity {
	sess := getSession(r)
	actor := sess.Username
	if actor == "" {
		actor = "system"
	}
	var tID *string
	if targetID != "" {
		tID = &targetID
	}
	var pID *string
	if projectID != "" {
		pID = &projectID
	}
	var errCode *string
	if errorCode != "" {
		errCode = &errorCode
	}
	return registry.Activity{
		Actor:     actor,
		Action:    action,
		TargetID:  tID,
		ProjectID: pID,
		Success:   success,
		ErrorCode: errCode,
		Detail:    detail,
	}
}

func (s *Server) RecordAudit(r *http.Request, action, targetID, projectID string, success bool, errorCode, detail string, required bool) bool {
	err := s.cfg.Store.RecordActivity(r.Context(), s.auditEntry(r, action, targetID, projectID, success, errorCode, detail))
	if err != nil {
		if required {
			panic(fmt.Sprintf("AUDIT_UNAVAILABLE: %v", err))
		}
		return false
	}
	return true
}

func toTemplateData(v any) any {
	if v == nil {
		return nil
	}
	switch val := v.(type) {
	case string, int, int32, int64, float32, float64, bool:
		return v
	case func() string, func() []map[string]string:
		return v
	case []string:
		return v
	case map[string]string:
		return v
	case pongo2.Context:
		return v
	default:
		b, err := json.Marshal(val)
		if err != nil {
			return v
		}
		var out any
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		if err := dec.Decode(&out); err != nil {
			return v
		}
		return normalizeTemplateNumbers(out)
	}
}

func normalizeTemplateNumbers(v any) any {
	switch value := v.(type) {
	case json.Number:
		if i, err := value.Int64(); err == nil {
			return i
		}
		if f, err := value.Float64(); err == nil {
			return f
		}
		return value.String()
	case []any:
		for i := range value {
			value[i] = normalizeTemplateNumbers(value[i])
		}
		return value
	case map[string]any:
		for key, item := range value {
			value[key] = normalizeTemplateNumbers(item)
		}
		return value
	default:
		return v
	}
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, templateName string, ctx pongo2.Context) {
	s.renderStatus(w, r, templateName, ctx, http.StatusOK)
}

func (s *Server) renderStatus(w http.ResponseWriter, r *http.Request, templateName string, ctx pongo2.Context, status int) {
	sess := getSession(r)

	if ctx == nil {
		ctx = pongo2.Context{}
	}

	locale := s.displayLanguage(r)
	translate := func(message string) string { return translateAdmin(locale, message) }
	w.Header().Set("Content-Language", locale)
	flashes := sess.PopFlashes()
	var flashList []map[string]string
	for _, f := range flashes {
		flashList = append(flashList, map[string]string{
			"category": f.Category,
			"text":     translate(f.Message),
		})
	}

	// Convert data structures to template-friendly map representation (snake_case from json tags)
	for k, v := range ctx {
		if k == "session" || k == "csrf_token" || k == "get_flashed_messages" || k == "request" {
			continue
		}
		ctx[k] = toTemplateData(v)
	}

	if message, ok := ctx["error"].(string); ok {
		ctx["error"] = translate(message)
	}
	ctx["locale"] = locale
	ctx["confidential_access"] = confidentialAdminRequest(r)
	ctx["direct_tls"] = r.TLS != nil
	ctx["tr"] = translate
	ctx["locale_return"] = "/settings"
	if templateName == "setup.html" {
		ctx["locale_return"] = "/setup"
	}
	if templateName == "login.html" {
		ctx["locale_return"] = "/login"
	}
	ctx["session"] = map[string]interface{}{
		"user": sess.Username,
	}
	ctx["csrf_token"] = func() string {
		return sess.CSRFToken
	}
	ctx["get_flashed_messages"] = func() []map[string]string {
		return flashList
	}
	ctx["request"] = map[string]interface{}{
		"host":      r.Host,
		"path":      r.URL.Path,
		"full_path": r.URL.RequestURI(),
	}

	tpl, err := s.templates.FromFile(templateName)
	if err != nil {
		http.Error(w, fmt.Sprintf("Template error: %v", err), http.StatusInternalServerError)
		return
	}

	out, err := tpl.Execute(ctx)
	if err != nil {
		http.Error(w, fmt.Sprintf("Render error: %v", err), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(out))
}

// Admit at most one memory-intensive credential operation per Admin process.
// Do not queue or retry a credential-bearing POST.
func (s *Server) beginCredentialWork(w http.ResponseWriter, r *http.Request) bool {
	if s.credentialWorkMu.TryLock() {
		return true
	}
	w.Header().Set("Retry-After", "5")
	s.renderStatus(w, r, "credential_busy.html", pongo2.Context{"retry_path": r.URL.Path}, http.StatusServiceUnavailable)
	return false
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess := getSession(r)
		if sess.Username == "" {
			// A background activity refresh must not swap the login page into
			// the current view or disguise an expired session as a success.
			if r.Method == http.MethodGet && r.URL.Path == "/activity" && r.URL.Query().Get("live") == "1" && r.Header.Get("HX-Request") == "true" {
				http.Error(w, "Authentication required.", http.StatusUnauthorized)
				return
			}
			nextURL := r.URL.RequestURI()
			http.Redirect(w, r, URLFor("auth.login", nextURL), http.StatusFound)
			return
		}
		next(w, r)
	}
}

func (s *Server) registerRoutes() {
	// Static assets from embed.FS
	subFS, err := fs.Sub(staticFS, "static")
	if err == nil {
		s.mux.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.FS(subFS))))
	}

	s.mux.HandleFunc("GET /static/mini-web.svg", brand.ServeIcon)

	// Auth routes
	s.mux.HandleFunc("/login", s.handleLogin)
	s.mux.HandleFunc("/setup", s.handleSetup)
	s.mux.HandleFunc("/logout", s.handleLogout)
	s.mux.HandleFunc("/language", s.handleLanguage)

	// Dashboard & Main
	s.mux.HandleFunc("/", s.requireAuth(s.handleIndex))
	s.mux.HandleFunc("/dashboard", s.requireAuth(s.handleDashboard))

	// Targets
	s.mux.HandleFunc("/targets", s.requireAuth(s.handleTargetsList))
	s.mux.HandleFunc("/targets/add", s.requireAuth(s.handleTargetAdd))
	s.mux.HandleFunc("/targets/", s.requireAuth(s.handleTargetSubroutes))

	// Projects
	s.mux.HandleFunc("/projects", s.requireAuth(s.handleProjectsList))
	s.mux.HandleFunc("/projects/add", s.requireAuth(s.handleProjectAdd))
	s.mux.HandleFunc("/projects/", s.requireAuth(s.handleProjectSubroutes))

	// Clients
	s.mux.HandleFunc("/clients", s.requireAuth(s.handleClientsList))
	s.mux.HandleFunc("/connections/chatgpt", s.requireAuth(s.handleChatGPTConnection))
	s.mux.HandleFunc("/clients/add", s.requireAuth(s.handleClientAdd))
	s.mux.HandleFunc("/clients/", s.requireAuth(s.handleClientSubroutes))

	// Activity
	s.mux.HandleFunc("/activity", s.requireAuth(s.handleActivity))
	s.mux.HandleFunc("/activity/summary", s.requireAuth(s.handleActivitySummary))
	s.mux.HandleFunc("/activity/detail", s.requireAuth(s.handleActivityDetail))

	// Settings
	s.mux.HandleFunc("/settings", s.requireAuth(s.handleSettings))
	s.mux.HandleFunc("/settings/password", s.requireAuth(s.handleAdminPassword))
	s.mux.HandleFunc("/settings/kill-switch", s.requireAuth(s.handleSettingsKillSwitch))
	s.mux.HandleFunc("/settings/toggle-writes", s.requireAuth(s.handleSettingsToggleWrites))
	s.mux.HandleFunc("/settings/disable-writes", s.requireAuth(s.handleSettingsDisableWrites))
	s.mux.HandleFunc("/settings/toggle-shell", s.requireAuth(s.handleSettingsToggleShell))

	// Maintenance
	s.mux.HandleFunc("/maintenance", s.requireAuth(s.handleMaintenance))
	s.mux.HandleFunc("/maintenance/doctor", s.requireAuth(s.handleMaintenanceDoctor))
	s.mux.HandleFunc("/maintenance/backup", s.requireAuth(s.handleMaintenanceBackup))
	s.mux.HandleFunc("/maintenance/verify-backup", s.requireAuth(s.handleMaintenanceVerifyBackup))
	s.mux.HandleFunc("/maintenance/repair", s.requireAuth(s.handleMaintenanceRepair))

	// System
	s.mux.HandleFunc("/system", s.requireAuth(s.handleSystem))
}
