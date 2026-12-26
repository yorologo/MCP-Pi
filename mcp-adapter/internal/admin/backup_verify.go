package admin

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/flosch/pongo2/v6"
	"mcp-gateway-adapter/internal/sqliteutil"
)

// Inspection is deliberately restricted to existing files in the canonical
// backup directory; it cannot restore, delete or download Registry contents.
func backupInspectionPath(dir, name string) (string, os.FileInfo, error) {
	if name == "" || len(name) > 255 || filepath.Base(name) != name || strings.ContainsAny(name, "/\\") || !strings.HasSuffix(name, ".db") || name == ".db" {
		return "", nil, fmt.Errorf("invalid backup filename")
	}
	path := filepath.Join(dir, name)
	info, err := os.Lstat(path)
	if err != nil {
		return "", nil, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Mode().Perm()&0077 != 0 {
		return "", nil, fmt.Errorf("not a private regular backup")
	}
	return path, info, nil
}

func (s *Server) handleMaintenanceVerifyBackup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form data", http.StatusBadRequest)
		return
	}
	name := r.PostForm.Get("backup")
	path, before, err := backupInspectionPath(s.cfg.Core.BackupDirectory(), name)
	if err != nil {
		http.Error(w, "Backup is unavailable or not a private regular file", http.StatusBadRequest)
		return
	}
	ctx, release, ok := s.beginMaintenanceRequest(w, r)
	if !ok {
		return
	}
	defer release()
	if err := s.cfg.Store.RecordActivity(r.Context(), s.auditEntry(r, "verify_backup_attempt", "", "", true, "", "Inspect selected backup")); err != nil {
		http.Error(w, "Required audit unavailable", http.StatusServiceUnavailable)
		return
	}
	result, err := sqliteutil.InspectBackup(ctx, path)
	after, statErr := os.Lstat(path)
	unchanged := statErr == nil && os.SameFile(before, after) && after.Mode().IsRegular() && before.Mode() == after.Mode() && before.Size() == after.Size() && before.ModTime().Equal(after.ModTime())
	verified := err == nil && ctx.Err() == nil && unchanged && result.Integrity == "ok"
	code := ""
	if !verified {
		code = "BACKUP_VERIFICATION_FAILED"
	}
	if err := s.cfg.Store.RecordActivity(r.Context(), s.auditEntry(r, "verify_backup", "", "", verified, code, "Inspect selected backup; no Registry contents retained")); err != nil {
		http.Error(w, "Required audit unavailable", http.StatusServiceUnavailable)
		return
	}
	status := http.StatusOK
	data := pongo2.Context{"section": "maintenance", "backup_name": name, "verified": verified}
	if verified {
		data["schema"] = result.SchemaVersion
		data["bytes"] = result.SizeBytes
		data["sha256"] = result.SHA256
	} else {
		status = http.StatusUnprocessableEntity
	}
	s.renderStatus(w, r, "backup_verification.html", data, status)
}
