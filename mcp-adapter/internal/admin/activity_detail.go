package admin

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/flosch/pongo2/v6"
	"mcp-gateway-adapter/internal/registry"
)

type activityPreview struct {
	registry.ActivityEvent
	Preview string `json:"preview"`
	Escaped bool   `json:"escaped"`
}

// Do not replace invalid bytes or visually interpret terminal controls. A
// fixed byte chunk can split a rune; quoted form preserves the exact bytes.
func formatAuditBytes(raw string) (string, bool) {
	if !utf8.ValidString(raw) || strings.ContainsFunc(raw, func(r rune) bool {
		return (!unicode.IsPrint(r) && r != '\n' && r != '\r' && r != '\t') || unicode.Is(unicode.Cf, r)
	}) {
		return strconv.Quote(raw), true
	}
	return raw, false
}

func activityDetailURL(id, offset int64, raw bool) string {
	query := url.Values{"id": {strconv.FormatInt(id, 10)}}
	if offset > 0 {
		query.Set("offset", strconv.FormatInt(offset, 10))
	}
	if raw {
		query.Set("raw", "1")
	}
	return "/activity/detail?" + query.Encode()
}
func (s *Server) handleActivityDetail(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	id, err := strconv.ParseInt(q.Get("id"), 10, 64)
	if err != nil || len(q["id"]) != 1 || id <= 0 || len(q["offset"]) > 1 || len(q["raw"]) > 1 {
		http.Error(w, "Invalid activity detail selection.", http.StatusBadRequest)
		return
	}
	var offset int64
	if q.Has("offset") {
		offset, err = strconv.ParseInt(q.Get("offset"), 10, 64)
		if err != nil {
			http.Error(w, "Invalid activity detail selection.", http.StatusBadRequest)
			return
		}
	}
	if q.Has("raw") && q.Get("raw") != "1" {
		http.Error(w, "Invalid activity detail selection.", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	item, err := s.cfg.Store.ActivityDetail(ctx, id, offset)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if registry.ErrorCode(err) == "INVALID_ARGUMENTS" {
		http.Error(w, "Invalid activity detail range.", http.StatusBadRequest)
		return
	}
	if err != nil {
		http.Error(w, "Activity detail unavailable.", http.StatusServiceUnavailable)
		return
	}
	if q.Get("raw") == "1" {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=activity-%d-offset-%d.bin", id, offset))
		w.Header().Set("Content-Length", strconv.Itoa(len(item.Data)))
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(item.Data)
		}
		return
	}
	text, escaped := formatAuditBytes(string(item.Data))
	end := offset + int64(len(item.Data))
	prev, next := "", ""
	if offset > 0 {
		prev = activityDetailURL(id, offset-registry.ActivityDetailChunkBytes, false)
	}
	if end < item.TotalBytes {
		next = activityDetailURL(id, end, false)
	}
	s.render(w, r, "activity_detail.html", pongo2.Context{
		"section": "activity", "event_id": item.ID, "actor": item.Actor, "action": item.Action, "timestamp": item.Timestamp,
		"start": offset, "end": end, "total": item.TotalBytes, "detail": text, "escaped": escaped,
		"prev_url": prev, "next_url": next, "raw_url": activityDetailURL(id, offset, true),
	})
}
