package admin

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

//go:embed locales.json
var localeData []byte

var adminTranslations = func() map[string]map[string]string {
	var catalog map[string]map[string]string
	if err := json.Unmarshal(localeData, &catalog); err != nil {
		panic("invalid Admin language catalog")
	}
	return catalog
}()

func supportedAdminLanguage(language string) bool {
	return language == "en" || language == "es" || language == "pt"
}
func translateAdmin(language, message string) string {
	if translations, ok := adminTranslations[language]; ok {
		if translated := translations[message]; translated != "" {
			return translated
		}
	}
	return message
}

func (s *Server) displayLanguage(r *http.Request) string {
	sess := getSession(r)
	if sess.Username == "" && supportedAdminLanguage(sess.PendingLanguage) {
		return sess.PendingLanguage
	}
	language, err := s.cfg.Store.GetSetting(r.Context(), "admin_language", "en")
	if err != nil || !supportedAdminLanguage(language) {
		return "en"
	}
	return language
}

// An anonymous language choice affects only the signed browser session.
// The global preference is persisted only after successful authentication.
func (s *Server) handleLanguage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil || len(r.PostForm["admin_language"]) != 1 {
		http.Error(w, "Invalid language form", http.StatusBadRequest)
		return
	}
	language := r.PostForm.Get("admin_language")
	if !supportedAdminLanguage(language) {
		http.Error(w, "Unsupported language", http.StatusBadRequest)
		return
	}
	sess := getSession(r)
	if sess.Username == "" {
		sess.PendingLanguage = language
		target := "/login"
		if r.PostFormValue("return_to") == "/setup" {
			target = "/setup"
		}
		if target == "/login" && strings.TrimSpace(r.PostFormValue("next")) != "" {
			target = URLFor("auth.login", safeLocalRedirect(r.PostFormValue("next")))
		}
		http.Redirect(w, r, target, http.StatusFound)
		return
	}
	if err := s.saveAdminLanguage(r, language); err != nil {
		http.Error(w, "Could not save language preference", http.StatusServiceUnavailable)
		return
	}
	sess.Flash("Language saved.", "success")
	http.Redirect(w, r, "/settings", http.StatusFound)
}
func (s *Server) saveAdminLanguage(r *http.Request, language string) error {
	if getSession(r).Username == "" || !supportedAdminLanguage(language) {
		return fmt.Errorf("invalid authenticated language preference")
	}
	return s.cfg.Store.SetSettingAudited(r.Context(), "admin_language", language, s.auditEntry(r, "admin_language_changed", "", "", true, "", "Admin interface language: "+language))
}
func (s *Server) persistLoginLanguage(r *http.Request) {
	sess := getSession(r)
	language := sess.PendingLanguage
	sess.PendingLanguage = ""
	if supportedAdminLanguage(language) {
		if err := s.saveAdminLanguage(r, language); err != nil {
			sess.Flash("Language preference could not be saved. Change it in Settings.", "warning")
		}
	}
}
