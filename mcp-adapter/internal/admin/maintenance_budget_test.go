package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMaintenanceBudgetUsesRealHTTPWriterAndUnwrap(t *testing.T) {
	srv := &Server{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wrapped := &sessionResponseWriter{ResponseWriter: w, server: srv, req: r}
		ctx, release, ok := srv.beginMaintenanceRequest(wrapped, r)
		if !ok {
			return
		}
		defer release()
		deadline, exists := ctx.Deadline()
		remaining := time.Until(deadline)
		if !exists || remaining < 170*time.Second || remaining > adminMaintenanceBudget {
			t.Errorf("wrong request budget %v", remaining)
			http.Error(w, "wrong budget", 500)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	httpServer := httptest.NewServer(handler)
	defer httpServer.Close()
	resp, err := httpServer.Client().Get(httpServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("HTTP budget status=%d", resp.StatusCode)
	}
}

func TestMaintenanceBudgetSerializesAndCancels(t *testing.T) {
	srv := &Server{}
	parent, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest(http.MethodPost, "/maintenance/backup", nil).WithContext(parent)
	ctx, release, ok := srv.beginMaintenanceRequest(httptest.NewRecorder(), req)
	if !ok {
		t.Fatal("first request rejected")
	}
	defer release()
	deadline, _ := ctx.Deadline()
	if time.Until(deadline) > 25*time.Second {
		t.Fatal("unsupported writer widened budget")
	}
	rec := httptest.NewRecorder()
	_, _, ok = srv.beginMaintenanceRequest(rec, req)
	if ok || rec.Code != http.StatusConflict {
		t.Fatal("parallel heavy operation accepted")
	}
	cancel()
	if ctx.Err() != context.Canceled {
		t.Fatal("client cancellation not propagated")
	}
}

func TestMaintenancePageDoesNotRunDoctorImplicitly(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	rec := httptest.NewRecorder()
	srv.handleMaintenance(rec, adminTestRequest(http.MethodGet, "/maintenance"))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "NOT RUN") {
		t.Fatalf("unexpected maintenance overview %d", rec.Code)
	}
	var n int
	if err := store.DB().QueryRow("SELECT COUNT(*) FROM activity WHERE action='DOCTOR_CHECK'").Scan(&n); err != nil || n != 0 {
		t.Fatalf("GET ran Doctor n=%d err=%v", n, err)
	}
}
