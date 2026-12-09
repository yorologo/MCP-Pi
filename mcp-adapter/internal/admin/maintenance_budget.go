package admin

import (
	"context"
	"errors"
	"net/http"
	"time"
)

const adminMaintenanceBudget = 3 * time.Minute

// Only explicit heavy Admin operations receive an extended response deadline.
// The ordinary HTTP server retains its 30-second write timeout. Browser
// disconnect cancels the operation, and the lock is local to this Admin
// process; Core still owns its cross-process maintenance lock.
func (s *Server) beginMaintenanceRequest(w http.ResponseWriter, r *http.Request) (context.Context, func(), bool) {
	if !s.maintenanceMu.TryLock() {
		http.Error(w, "Another Admin maintenance or diagnostic operation is running. Review its result before retrying.", http.StatusConflict)
		return nil, nil, false
	}
	budget := adminMaintenanceBudget
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(budget + 15*time.Second)); err != nil {
		if !errors.Is(err, http.ErrNotSupported) {
			s.maintenanceMu.Unlock()
			http.Error(w, "Could not establish maintenance response budget", http.StatusServiceUnavailable)
			return nil, nil, false
		}
		// Wrappers without deadline support retain the previous short budget.
		budget = 25 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), budget)
	return ctx, func() { cancel(); s.maintenanceMu.Unlock() }, true
}
