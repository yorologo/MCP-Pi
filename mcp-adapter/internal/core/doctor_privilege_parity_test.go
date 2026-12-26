package core

import (
	"strings"
	"testing"
)

// Actual Registry values, including legacy whitespace that satisfies the
// SQLite schema, must be described using the same scope semantics as execution.
func TestDoctorPrivilegeHygieneMatchesEffectiveAccess(t *testing.T) {
	cases := []struct {
		name, targetPolicy, capability string
		targetScope, projectScope      any
		enabled                        int
		allowed, targetWarn, grantWarn bool
		wantScope                      string
	}{
		{"exact scoped", "always_allow", "target_admin", "target-elevated", "MCP_Local", 1, true, true, false, ""},
		{"normalized persistent policy", " \tAlWaYs_AlLoW\u00a0", "target_admin", "target-elevated", "MCP_Local", 1, true, true, false, ""},
		{"padded capability", "always_allow", "\u00a0target_admin\t", nil, nil, 1, true, true, true, "test-client:*/*"},
		{"blank project scope", "always_allow", "target_admin", "target-elevated", "\t", 1, true, true, true, "test-client:target-elevated/*"},
		{"padded target wildcard", "always_allow", "target_admin", " * ", "MCP_Local", 1, true, true, true, "test-client:*/MCP_Local"},
		{"padded exact scope", "always_allow", "target_admin", "target-elevated", " MCP_Local ", 1, true, true, false, ""},
		{"canonical wildcard", "always_allow", "target_admin", nil, nil, 1, true, true, true, "test-client:*/*"},
		{"disabled wildcard", "always_allow", " \ttarget_admin", nil, nil, 0, false, true, false, ""},
		{"case sensitive capability", "always_allow", "TARGET_ADMIN", nil, nil, 1, false, true, false, ""},
		{"invalid stored policy", "not-a-policy", "target_admin", "target-elevated", "MCP_Local", 1, false, true, false, ""},
		{"blank policy defaults never", " \t", "target_admin", "target-elevated", "MCP_Local", 1, false, false, false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, fake, ctx := seededExecutionCore(t)
			db := c.store.DB()
			if _, err := db.ExecContext(ctx, "UPDATE targets SET privilege_policy=? WHERE id='target-elevated'", tc.targetPolicy); err != nil {
				t.Fatal(err)
			}
			// Supply any referenced legacy scope identities, so FK and integrity
			// checks genuinely succeed. No raw mutation of a real Registry.
			if tc.targetScope == " * " {
				if _, err := db.ExecContext(ctx, "INSERT INTO targets(id,display_name,platform,host,port,user,privilege_policy,enabled) VALUES (' * ','legacy alias','linux','127.0.0.1',22,'fixture','never',0); INSERT INTO projects(id,target_id,display_name,root) VALUES ('MCP_Local',' * ','legacy project','/srv/test')"); err != nil {
					t.Fatal(err)
				}
			} else if tc.projectScope == "\t" || tc.projectScope == " MCP_Local " {
				if _, err := db.ExecContext(ctx, "INSERT INTO projects(id,target_id,display_name,root) VALUES (?,'target-elevated','legacy project','/srv/test')", tc.projectScope); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := db.ExecContext(ctx, "INSERT INTO grants(client_id,target_id,project_id,capability,enabled) VALUES ('test-client',?,?,?,?)", tc.targetScope, tc.projectScope, tc.capability, tc.enabled); err != nil {
				t.Fatal(err)
			}
			var integrity string
			if err := db.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&integrity); err != nil || integrity != "ok" {
				t.Fatalf("fixture integrity=%q %v", integrity, err)
			}
			access, err := c.CheckRunCommandAccess(ctx, "test-client", "target-elevated", "MCP_Local", "required")
			if err != nil || access.Allowed != tc.allowed || fake.runCalls != 0 {
				t.Fatalf("access=%+v err=%v dispatches=%d", access, err, fake.runCalls)
			}
			resp := c.gatewayDoctor(ctx, "hygiene", DoctorOptions{}, func() bool { return false }, nil)
			if !resp.OK {
				t.Fatalf("unexpected required failure %+v", resp)
			}
			checks := resp.Result.(map[string]any)["checks"].([]DoctorCheck)
			var target, grant *DoctorCheck
			for i := range checks {
				switch checks[i].Name {
				case "Privilege Hygiene: Target Policies":
					target = &checks[i]
				case "Privilege Hygiene: target_admin Scope":
					grant = &checks[i]
				}
			}
			if target == nil || grant == nil || target.Passed == tc.targetWarn || grant.Passed == tc.grantWarn || target.Required || grant.Required || !strings.Contains(grant.Message, tc.wantScope) {
				t.Fatalf("Doctor disagrees with effective access: allowed=%t policy=%v target=%+v grant=%+v", access.Allowed, access.Privilege["policy"], target, grant)
			}
		})
	}
}
