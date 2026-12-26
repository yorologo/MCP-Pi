package admin

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSystemFirmwareObservationLocalizedUnknownAndValidZero(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	defer store.Close()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "vcgencmd"), []byte("#!/bin/sh\nprintf '%s' \"$FIXTURE_FIRMWARE_OBSERVATION\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte("#!/bin/sh\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	f := adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	for _, lang := range []string{"en", "es", "pt"} {
		t.Run(lang, func(t *testing.T) {
			if err := store.SetSetting(context.Background(), "admin_language", lang); err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct{ payload, want string }{
				{"wrong_label=synthetic-unverified-firmware", translateAdmin(lang, "Unknown")},
				{"throttled=0x0\n", "0x0"},
			} {
				t.Setenv("FIXTURE_FIRMWARE_OBSERVATION", tc.payload)
				rec := f.local(http.MethodGet, "/system", nil)
				body := rec.Body.String()
				want := `<dt class="text-slate-400">` + translateAdmin(lang, "Throttling") + `</dt><dd>` + tc.want + `</dd>`
				if rec.Code != 200 || !strings.Contains(body, want) || strings.Contains(body, "synthetic-unverified-firmware") {
					t.Errorf("firmware display incorrect: locale=%s status=%d want=%q", lang, rec.Code, want)
				}
				if !strings.Contains(body, "<dd>"+translateAdmin(lang, "unknown")+"</dd>") {
					t.Errorf("service unknown status not localized: %s", lang)
				}
			}
		})
	}
}
