package policy

import (
	"context"
	"fmt"
	"reflect"
	"sort"
	"testing"
)

func sortedFixtureTools() []string {
	tools := make([]string, 0, len(ToolCapabilities))
	for tool := range ToolCapabilities {
		tools = append(tools, tool)
	}
	sort.Strings(tools)
	return tools
}

func BenchmarkGrantScanPaths(b *testing.B) {
	for _, n := range []int{2, 28, 500} {
		b.Run(fmt.Sprintf("grants_%d", n), func(b *testing.B) {
			store, db := policyStore(b)
			addGrant(b, db, "read", "t", "p")
			addGrant(b, db, "target_admin", "t", "p")
			tx, err := db.Begin()
			if err != nil {
				b.Fatal(err)
			}
			for i := 2; i < n; i++ {
				id := fmt.Sprintf("fixture-%04d", i)
				if _, err := tx.Exec("INSERT INTO projects(id,target_id,display_name,root,read_enabled,enabled) VALUES (?,'t',?,'/fixture',1,1)", id, id); err != nil {
					b.Fatal(err)
				}
				if _, err := tx.Exec("INSERT INTO grants(client_id,target_id,project_id,capability,enabled) VALUES ('client','t',?,'read',?)", id, i%2); err != nil {
					b.Fatal(err)
				}
			}
			if err := tx.Commit(); err != nil {
				b.Fatal(err)
			}
			tools := sortedFixtureTools()
			ctx := context.Background()
			for _, name := range []string{"catalog", "read", "privilege"} {
				b.Run(name, func(b *testing.B) {
					b.ReportAllocs()
					for i := 0; i < b.N; i++ {
						switch name {
						case "catalog":
							got, err := CatalogForClient(ctx, store, "client", tools)
							if err != nil || len(got) == 0 {
								b.Fatalf("catalog %v %v", got, err)
							}
						case "read":
							d, err := AuthorizeClient(ctx, store, "client", "t", "p", "read_file", false)
							if err != nil || !d.Allowed {
								b.Fatalf("read %+v %v", d, err)
							}
						case "privilege":
							d, err := AuthorizePrivilegeRequest(ctx, store, "client", "t", "p")
							if err != nil || !d.Allowed {
								b.Fatalf("privilege %+v %v", d, err)
							}
						}
					}
				})
			}
		})
	}
}

func TestCatalogScanMatchesPerToolDecisions(t *testing.T) {
	for _, fixture := range []string{"none", "ordinary", "wildcard", "privilege", "adb-project", "adb-device", "disabled", "mixed", "corrupt"} {
		t.Run(fixture, func(t *testing.T) {
			store, db := policyStore(t)
			switch fixture {
			case "ordinary":
				addGrant(t, db, " read ", "t", "p")
			case "wildcard":
				addGrant(t, db, "*", "t", "p")
			case "privilege":
				addGrant(t, db, "target_admin", "t", "p")
			case "adb-project":
				addGrant(t, db, "android_status", "t", "p")
			case "adb-device":
				addGrant(t, db, "android_status", "t", "*")
			case "disabled":
				addGrant(t, db, "*", "t", "p")
				if _, err := db.Exec("UPDATE grants SET enabled=0"); err != nil {
					t.Fatal(err)
				}
			case "mixed":
				addGrant(t, db, "*", "*", "*")
				addGrant(t, db, "android_status", "t", "*")
				addGrant(t, db, "target_admin", "t", "p")
			case "corrupt":
				addGrant(t, db, "*", "*", "*")
				if _, err := db.Exec("INSERT INTO grants(client_id,target_id,project_id,capability,enabled) VALUES ('client','t','p','read','malformed')"); err != nil {
					t.Fatal(err)
				}
			}
			for _, client := range []string{"client", " client ", "disabled", "missing", "NONE", "anonymous", "local", "admin"} {
				tools := append(sortedFixtureTools(), "not_a_tool", "health")
				ctx := context.Background()
				var want []string
				var wantErr bool
				for _, tool := range tools {
					d, err := AuthorizeClient(ctx, store, client, "", "", tool, true)
					if err != nil {
						wantErr = true
						break
					}
					if d.Allowed {
						want = append(want, tool)
					}
				}
				got, err := CatalogForClient(ctx, store, client, tools)
				if (err != nil) != wantErr || (!wantErr && !reflect.DeepEqual(append([]string{}, got...), append([]string{}, want...))) || wantErr && got != nil {
					t.Errorf("%s: got %v err=%v want=%v error=%v", client, got, err, want, wantErr)
				}
			}
		})
	}
}

func TestGrantScanKeepsErrorsAndFreshRevocation(t *testing.T) {
	ctx := context.Background()
	store, db := policyStore(t)
	addGrant(t, db, "read", "t", "p")
	addGrant(t, db, "target_admin", "t", "p")
	if _, err := db.Exec("INSERT INTO grants(client_id,target_id,project_id,capability,enabled) VALUES ('client','t','p','write','malformed')"); err != nil {
		t.Fatal(err)
	}
	if got, err := CatalogForClient(ctx, store, "client", []string{"read_file"}); err == nil || got != nil {
		t.Fatalf("partial catalog: %v %v", got, err)
	}
	if d, err := AuthorizeClient(ctx, store, "client", "t", "p", "read_file", false); err == nil || d.Allowed {
		t.Fatalf("partial read allowed: %+v %v", d, err)
	}
	if d, err := AuthorizePrivilegeRequest(ctx, store, "client", "t", "p"); err == nil || d.Allowed {
		t.Fatalf("partial privilege allowed: %+v %v", d, err)
	}
	if _, err := db.Exec("DELETE FROM grants WHERE capability='write'; UPDATE settings SET value='false' WHERE key='gateway_enabled'"); err != nil {
		t.Fatal(err)
	}
	if got, err := CatalogForClient(ctx, store, "client", []string{"read_file"}); err != nil || !reflect.DeepEqual(got, []string{"read_file"}) {
		t.Fatalf("catalog gate changed: %v %v", got, err)
	}
	if _, err := db.Exec("UPDATE grants SET enabled=0"); err != nil {
		t.Fatal(err)
	}
	if got, err := CatalogForClient(ctx, store, "client", []string{"read_file"}); err != nil || len(got) != 0 {
		t.Fatalf("revoked grant retained: %v %v", got, err)
	}
	if d, err := AuthorizePrivilegeRequest(ctx, store, "client", "t", "p"); err != nil || d.Allowed {
		t.Fatalf("revoked privilege retained: %+v %v", d, err)
	}
	if _, err := db.Exec("ALTER TABLE ai_clients RENAME TO unavailable_clients"); err != nil {
		t.Fatal(err)
	}
	if got, err := CatalogForClient(ctx, store, "client", []string{"not_a_tool"}); err != nil || len(got) != 0 {
		t.Fatalf("unknown tool changed precedence: %v %v", got, err)
	}
	if got, err := CatalogForClient(ctx, store, "client", []string{"not_a_tool", "read_file"}); err == nil || got != nil {
		t.Fatalf("missing registry not failed closed: %v %v", got, err)
	}
}
