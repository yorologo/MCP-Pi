package policy

import (
	"context"
	"fmt"
	"testing"
)

func TestAuthorizationRegistryFailuresAreNotMissingEntities(t *testing.T) {
	for _, tc := range []struct {
		name, sql, tool    string
		privilege, catalog bool
	}{
		{"client-unreadable", "ALTER TABLE ai_clients RENAME TO unavailable_clients", "read_file", false, false},
		{"client-catalog-unreadable", "ALTER TABLE ai_clients RENAME TO unavailable_clients", "read_file", false, true},
		{"target-unreadable", "ALTER TABLE targets RENAME TO unavailable_targets", "read_file", false, false},
		{"project-unreadable", "ALTER TABLE projects RENAME TO unavailable_projects", "read_file", false, false},
		{"task-json-corrupt", "INSERT INTO project_tasks(target_id,project_id,task_name,argv_json,timeout,enabled) VALUES ('t','p','bad','{',30,1)", "run_task", false, false},
		{"privilege-client-unreadable", "ALTER TABLE ai_clients RENAME TO unavailable_clients", "run_command", true, false},
		{"privilege-grants-unreadable", "ALTER TABLE grants RENAME TO unavailable_grants", "run_command", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, db := policyStore(t)
			addGrant(t, db, "read", "t", "p")
			addGrant(t, db, "tasks", "t", "p")
			addGrant(t, db, "target_admin", "t", "p")
			if _, err := db.Exec(tc.sql); err != nil {
				t.Fatal(err)
			}
			var d Decision
			var err error
			if tc.privilege {
				d, err = AuthorizePrivilegeRequest(context.Background(), store, "client", "t", "p")
			} else {
				d, err = AuthorizeClient(context.Background(), store, "client", "t", "p", tc.tool, tc.catalog)
			}
			if err == nil || d.Allowed || d.Code != "" {
				t.Fatalf("registry failure masqueraded as policy decision: %+v err=%v", d, err)
			}
		})
	}
}

func TestAuthorizationRealAbsenceAndWriteDenialsRemain(t *testing.T) {
	store, db := policyStore(t)
	addGrant(t, db, "read", "*", "*")
	addGrant(t, db, "write", "*", "*")
	if _, err := db.Exec("UPDATE settings SET value='true' WHERE key='writes_enabled'"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ client, target, project, tool, code string }{
		{"missing", "t", "p", "read_file", "CLIENT_NOT_FOUND"},
		{"disabled", "t", "p", "read_file", "CLIENT_DISABLED"},
		{"client", "missing", "p", "read_file", "TARGET_NOT_FOUND"},
		{"client", "t", "missing", "read_file", "PROJECT_NOT_FOUND"},
		{"client", "t", "p", "write_file", "WRITE_NOT_ALLOWED"},
	} {
		d, err := AuthorizeClient(context.Background(), store, tc.client, tc.target, tc.project, tc.tool, false)
		if err != nil || d.Allowed || d.Code != tc.code {
			t.Errorf("%+v decision=%+v err=%v", tc, d, err)
		}
	}
	d, err := AuthorizePrivilegeRequest(context.Background(), store, "missing", "t", "p")
	if err != nil || d.Allowed || d.Code != "PRIVILEGE_GRANT_REQUIRED" {
		t.Errorf("missing privilege client: %+v %v", d, err)
	}
	if _, err := db.Exec("UPDATE projects SET write_enabled=1 WHERE target_id='t' AND id='p'"); err != nil {
		t.Fatal(err)
	}
	if d, err := AuthorizeClient(context.Background(), store, "client", "t", "p", "write_file", false); err != nil || !d.Allowed {
		t.Fatalf("authorized write: %+v %v", d, err)
	}
}

func BenchmarkAuthorizeScopedWrite(b *testing.B) {
	store, db := policyStore(b)
	addGrant(b, db, "write", "t", "p")
	if _, err := db.Exec("UPDATE settings SET value='true' WHERE key='writes_enabled'; UPDATE projects SET write_enabled=1 WHERE target_id='t' AND id='p'"); err != nil {
		b.Fatal(err)
	}
	tx, err := db.Begin()
	if err != nil {
		b.Fatal(err)
	}
	defer tx.Rollback()
	for i := 0; i < 100; i++ {
		if _, err := tx.Exec("INSERT INTO project_tasks(target_id,project_id,task_name,argv_json,timeout,enabled) VALUES ('t','p',?,'[\"git\",\"status\"]',30,1)", fmt.Sprintf("fixture-%03d", i)); err != nil {
			b.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		d, err := AuthorizeClient(ctx, store, "client", "t", "p", "write_file", false)
		if err != nil || !d.Allowed {
			b.Fatalf("write auth=%+v %v", d, err)
		}
	}
}
