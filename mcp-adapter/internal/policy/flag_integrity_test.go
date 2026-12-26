package policy

import (
	"context"
	"testing"
)

func TestAuthorizationRejectsNonnumericStorageClassFlags(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name, sql, tool    string
		privilege, catalog bool
	}{
		{"client", "UPDATE ai_clients SET enabled=CAST('1' AS BLOB) WHERE id='client'", "read_file", false, false},
		{"client-catalog", "UPDATE ai_clients SET enabled=CAST('1' AS BLOB) WHERE id='client'", "read_file", false, true},
		{"target", "UPDATE targets SET enabled=CAST('1' AS BLOB) WHERE id='t'", "read_file", false, false},
		{"project", "UPDATE projects SET enabled=CAST('1' AS BLOB) WHERE id='p'", "read_file", false, false},
		{"project-read", "UPDATE projects SET read_enabled=CAST('1' AS BLOB) WHERE id='p'", "read_file", false, false},
		{"project-write", "UPDATE projects SET write_enabled=CAST('1' AS BLOB) WHERE id='p'", "write_file", false, false},
		{"grant", "UPDATE grants SET enabled=CAST('1' AS BLOB) WHERE capability='read'", "read_file", false, false},
		{"grant-catalog", "UPDATE grants SET enabled=CAST('1' AS BLOB) WHERE capability='read'", "read_file", false, true},
		{"privilege-client", "UPDATE ai_clients SET enabled=CAST('1' AS BLOB) WHERE id='client'", "run_command", true, false},
		{"privilege-grant", "UPDATE grants SET enabled=CAST('1' AS BLOB) WHERE capability='target_admin'", "run_command", true, false},
		{"task", "INSERT INTO project_tasks(target_id,project_id,task_name,argv_json,timeout,enabled) VALUES ('t','p','verify','[\"echo\",\"fixture\"]',30,CAST('1' AS BLOB))", "run_task", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, db := policyStore(t)
			for _, cap := range []string{"read", "write", "target_admin", "tasks"} {
				addGrant(t, db, cap, "t", "p")
			}
			if _, err := db.Exec("UPDATE settings SET value='true' WHERE key='writes_enabled'; UPDATE projects SET write_enabled=1 WHERE id='p'"); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(tc.sql); err != nil {
				t.Fatal(err)
			}
			var d Decision
			var err error
			if tc.privilege {
				d, err = AuthorizePrivilegeRequest(ctx, store, "client", "t", "p")
			} else {
				d, err = AuthorizeClient(ctx, store, "client", "t", "p", tc.tool, tc.catalog)
			}
			if err == nil || d.Allowed {
				t.Errorf("invalid storage class accepted: %+v err=%v", d, err)
			}
		})
	}
}

func TestLegacyIntegerFlagSemanticsRemainConsistent(t *testing.T) {
	ctx := context.Background()
	store, db := policyStore(t)
	addGrant(t, db, "read", "t", "p")
	if _, err := db.Exec("UPDATE ai_clients SET enabled=2 WHERE id='client'; UPDATE targets SET enabled=-1; UPDATE projects SET enabled=2,read_enabled=-1; UPDATE grants SET enabled=2"); err != nil {
		t.Fatal(err)
	}
	d, err := AuthorizeClient(ctx, store, "client", "t", "p", "read_file", false)
	if err != nil || !d.Allowed {
		t.Fatalf("documented nonzero integer compatibility: %+v %v", d, err)
	}
	grants, err := store.ListGrants(ctx, "client")
	if err != nil || len(grants) != 1 || !grants[0].Enabled {
		t.Fatalf("grant inventory: %+v %v", grants, err)
	}
	grant, err := store.GetGrantForClient(ctx, "client", grants[0].ID)
	if err != nil || grant.Enabled != grants[0].Enabled {
		t.Errorf("Admin grant detail differs from authorization: %+v vs %+v, %v", grant, grants[0], err)
	}
}

func TestCorruptADBBooleanCannotAuthorizeDiagnostic(t *testing.T) {
	store, db := policyStore(t)
	addGrant(t, db, "android_status", "t", "*")
	if _, err := db.Exec("UPDATE targets SET platform='android-termux', adb_serial='adb-fixture._adb-tls-connect._tcp', adb_enabled=1 WHERE id='t'; PRAGMA ignore_check_constraints=ON; UPDATE targets SET adb_enabled=CAST('1' AS BLOB) WHERE id='t'; PRAGMA ignore_check_constraints=OFF"); err != nil {
		t.Fatal(err)
	}
	d, err := AuthorizeClient(context.Background(), store, "client", "t", "", "android_status", false)
	if err == nil || d.Allowed {
		t.Errorf("corrupt ADB flag accepted: %+v %v", d, err)
	}
}
