package registry

import (
	"context"
	"testing"
)

func TestOperationalSettingsSnapshotScopeAndConcurrentCAS(t *testing.T) {
	s := newSecurityTestStore(t)
	ctx := context.Background()
	base, err := s.OperationalSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.SetSetting(ctx, "admin_language", "pt"); err != nil {
		t.Fatal(err)
	}
	if err = s.SetSetting(ctx, "writes_enabled", "true"); err != nil {
		t.Fatal(err)
	}
	ignored, err := s.OperationalSettings(ctx)
	if err != nil || ignored.Revision != base.Revision {
		t.Fatal("independent settings changed parameters revision")
	}
	if _, err = s.DB().Exec("DELETE FROM settings WHERE key='default_timeout'"); err != nil {
		t.Fatal(err)
	}
	missing, err := s.OperationalSettings(ctx)
	if err != nil || missing.Revision == base.Revision || missing.Value("default_timeout", "30") != "30" {
		t.Fatal("missing and explicit value not distinguished")
	}
	if err = s.SetSetting(ctx, "default_timeout", "30"); err != nil {
		t.Fatal(err)
	}
	initial, err := s.OperationalSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	results := make(chan error, 2)
	for _, limit := range []string{"1024", "2048"} {
		go func(limit string) {
			values := map[string]string{"default_timeout": "30", "max_output_bytes": "262144", "max_file_read_bytes": "1048576", "max_write_bytes": limit, "max_diff_bytes": "65536", "activity_retention": "5000", "admin_timezone": "UTC"}
			results <- s.SetSettingsAudited(ctx, values, initial.Revision, Activity{Actor: "admin", Action: "settings_cas", Success: true})
		}(limit)
	}
	successes, conflicts := 0, 0
	for i := 0; i < 2; i++ {
		err := <-results
		if err == nil {
			successes++
		} else if ErrorCode(err) == "STALE_SETTING" {
			conflicts++
		} else {
			t.Fatal(err)
		}
	}
	var count int
	if err := s.DB().QueryRow("SELECT count(*) FROM activity WHERE action='settings_cas' AND success=1").Scan(&count); err != nil || count != 1 || successes != 1 || conflicts != 1 {
		t.Fatalf("one winner required: %d %d audit=%d err=%v", successes, conflicts, count, err)
	}
}
