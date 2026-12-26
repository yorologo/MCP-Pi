package core

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"mcp-gateway-adapter/internal/registry"
)

// Compare the actual hygiene stage on identical synthetic Registry contents.
// The medium target/project counts match the physical checkpoint aggregate;
// grant counts and the large fixture are synthetic, not appliance measurements.
func BenchmarkDoctorPrivilegeInventory(b *testing.B) {
	for _, tc := range []struct {
		name                       string
		targets, projects, clients int
	}{
		{"medium_8t_28p_4c", 8, 28, 4},
		{"large_9t_201p_20c", 9, 201, 20},
	} {
		b.Run(tc.name, func(b *testing.B) {
			ctx := context.Background()
			path := filepath.Join(b.TempDir(), "registry.db")
			if err := registry.MigratePath(ctx, path); err != nil {
				b.Fatal(err)
			}
			store, err := registry.OpenStore(ctx, path)
			if err != nil {
				b.Fatal(err)
			}
			defer store.Close()
			tx, err := store.DB().BeginTx(ctx, nil)
			if err != nil {
				b.Fatal(err)
			}
			defer tx.Rollback()
			exec := func(q string, args ...any) {
				if _, err := tx.ExecContext(ctx, q, args...); err != nil {
					b.Fatal(err)
				}
			}
			for i := 0; i < tc.targets; i++ {
				id := fmt.Sprintf("target-%d", i)
				exec("INSERT INTO targets(id,display_name,platform,host,port,user,privilege_policy,enabled) VALUES (?,?,'linux','127.0.0.1',22,'fixture','never',1)", id, id)
			}
			for i := 0; i < tc.projects; i++ {
				id, tid := fmt.Sprintf("project-%04d", i), fmt.Sprintf("target-%d", i%tc.targets)
				exec("INSERT INTO projects(id,target_id,display_name,root) VALUES (?,?,?,'/srv/fixture')", id, tid, id)
			}
			for i := 0; i < tc.clients; i++ {
				cid := fmt.Sprintf("client-%02d", i)
				exec("INSERT INTO ai_clients(id,display_name,enabled) VALUES (?,?,1)", cid, cid)
				for j := 0; j < tc.projects; j++ {
					pid, tid := fmt.Sprintf("project-%04d", j), fmt.Sprintf("target-%d", j%tc.targets)
					exec("INSERT INTO grants(client_id,target_id,project_id,capability,enabled) VALUES (?,?,?,'read',1)", cid, tid, pid)
				}
			}
			// One explicit broad grant plus one persistent policy must survive.
			exec("INSERT INTO grants(client_id,target_id,project_id,capability,enabled) VALUES ('client-00',NULL,NULL,' target_admin ',1)")
			exec("UPDATE targets SET privilege_policy='always_allow' WHERE id='target-0'")
			if err := tx.Commit(); err != nil {
				b.Fatal(err)
			}
			c := New(store, Config{DBPath: path})
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				checks := c.privilegeHygieneChecks(ctx)
				if len(checks) != 2 || checks[0].Passed || checks[1].Passed || checks[0].Message != "enabled Targets using persistent always_allow: target-0" || checks[1].Message != "enabled target_admin grants with wildcard scope: client-00:*/*" {
					b.Fatalf("hygiene changed: %+v", checks)
				}
			}
		})
	}
}

// Doctor is a target reachability and configured privilege observation, not
// a project inventory request. Unrelated project JSON hydration must not
// suppress the independent grant warning or target probe.
func TestDoctorInventoryIsolation(t *testing.T) {
	for _, tc := range []string{"unrelated_project_blob", "malformed_target_flag", "malformed_endpoint", "malformed_grant_flag"} {
		t.Run(tc, func(t *testing.T) {
			c, fake, db := seededRemoteCore(t)
			ctx := context.Background()
			if _, err := db.Exec("UPDATE targets SET privilege_policy='always_allow' WHERE id='t'; INSERT INTO ai_clients(id,display_name,enabled) VALUES ('hygiene-fixture','Fixture',1); INSERT INTO grants(client_id,target_id,project_id,capability,enabled) VALUES ('hygiene-fixture',NULL,NULL,' target_admin ',1)"); err != nil {
				t.Fatal(err)
			}
			switch tc {
			case "unrelated_project_blob":
				if _, err := db.Exec("INSERT INTO projects(id,target_id,display_name,root) VALUES (x'ff','t','unrelated blob','/srv/fixture')"); err != nil {
					t.Fatal(err)
				}
				if _, err := c.store.ListTargets(ctx); err == nil {
					t.Fatal("fixture must prove project inventory cannot decode BLOB")
				}
			case "malformed_target_flag":
				if _, err := db.Exec("UPDATE targets SET enabled='broken' WHERE id='t'"); err != nil {
					t.Fatal(err)
				}
			case "malformed_endpoint":
				if _, err := db.Exec("UPDATE targets SET port='broken' WHERE id='t'"); err != nil {
					t.Fatal(err)
				}
			case "malformed_grant_flag":
				if _, err := db.Exec("INSERT INTO grants(client_id,target_id,project_id,capability,enabled) VALUES ('hygiene-fixture',NULL,NULL,'read','broken')"); err != nil {
					t.Fatal(err)
				}
			}
			resp := c.gatewayDoctor(ctx, "inventory-isolation", DoctorOptions{CheckTargets: true}, func() bool { return false }, nil)
			result := resp.Result.(map[string]any)
			var policyCheck, grantCheck *DoctorCheck
			var targetReachable bool
			checks := result["checks"].([]DoctorCheck)
			for i := range checks {
				switch checks[i].Name {
				case "Privilege Hygiene: Target Policies":
					policyCheck = &checks[i]
				case "Privilege Hygiene: target_admin Scope":
					grantCheck = &checks[i]
				case "Target t":
					targetReachable = checks[i].Passed
				}
			}
			if policyCheck == nil || grantCheck == nil || policyCheck.Passed || grantCheck.Passed {
				t.Fatalf("incomplete or false hygiene result: target=%+v grant=%+v", policyCheck, grantCheck)
			}
			if tc == "malformed_target_flag" {
				if resp.OK || targetReachable || fake.lastCommandTimeout != 0 || !strings.Contains(policyCheck.Message, "unable to inspect") || !strings.Contains(grantCheck.Message, "hygiene-fixture:*/*") {
					t.Fatalf("target failure not isolated: %+v %+v %+v", resp, policyCheck, grantCheck)
				}
			} else if tc == "malformed_endpoint" {
				if resp.OK || targetReachable || fake.lastCommandTimeout != 0 ||
					!strings.Contains(policyCheck.Message, "persistent always_allow: t") ||
					!strings.Contains(grantCheck.Message, "hygiene-fixture:*/*") {
					t.Fatalf("malformed selected endpoint falsely reachable or suppressed warnings: %+v", resp)
				}
			} else {
				if !resp.OK || !targetReachable || fake.lastCommandTimeout != targetReachabilityTimeout || !strings.Contains(policyCheck.Message, "persistent always_allow: t") {
					t.Fatalf("probe or policy suppressed: %+v %+v", resp, policyCheck)
				}
				if tc == "unrelated_project_blob" && !strings.Contains(grantCheck.Message, "hygiene-fixture:*/*") {
					t.Fatalf("grant warning lost: %+v", grantCheck)
				}
				if tc == "malformed_grant_flag" && (!strings.Contains(grantCheck.Message, "unable to inspect") || strings.Contains(grantCheck.Message, "hygiene-fixture:*/*")) {
					t.Fatalf("partial grant observation: %+v", grantCheck)
				}
			}
		})
	}
}
