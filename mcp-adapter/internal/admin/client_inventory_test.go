package admin

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"mcp-gateway-adapter/internal/policy"
)

func TestClientInventoryReportsConfiguredNotEffectiveCapabilities(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	defer store.Close()
	ctx := context.Background()
	for _, stmt := range []string{
		"INSERT INTO ai_clients(id,display_name,provider,protocol,enabled) VALUES ('explicit','Explicit','fixture','mcp',1),('wild','Wildcard','fixture','mcp',0),('inactive','Inactive','fixture','mcp',1),('empty','Empty','fixture','mcp',1)",
		"INSERT INTO grants(client_id,target_id,project_id,capability,enabled) VALUES ('explicit','test-target',NULL,'android_status',1),('explicit','test-target','test-proj',' write_file ',1),('explicit','test-target','test-proj','read_file',1),('explicit',NULL,NULL,'status',1),('explicit',NULL,NULL,'unrecognized_fixture',1),('explicit',NULL,NULL,'admin',0),('wild',NULL,NULL,'*',1),('inactive',NULL,NULL,'read',0)",
	} {
		if _, err := store.DB().Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.SetSetting(ctx, "gateway_enabled", "false"); err != nil {
		t.Fatal(err)
	}
	// Configured capability is not a claim that a request can execute.
	d, err := policy.AuthorizeClient(ctx, store, "explicit", "test-target", "test-proj", "write_file", false)
	if err != nil || d.Allowed {
		t.Fatalf("expected real policy deny: %+v %v", d, err)
	}
	d, err = policy.AuthorizeClient(ctx, store, "wild", "test-target", "test-proj", "read_file", false)
	if err != nil || d.Allowed {
		t.Fatalf("disabled client unexpectedly allowed: %+v %v", d, err)
	}
	f := adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	for _, lang := range []string{"en", "es", "pt"} {
		t.Run(lang, func(t *testing.T) {
			if err := store.SetSetting(ctx, "admin_language", lang); err != nil {
				t.Fatal(err)
			}
			rec := f.local(http.MethodGet, "/clients", nil)
			if rec.Code != 200 {
				t.Fatalf("status=%d", rec.Code)
			}
			body := rec.Body.String()
			for _, want := range []string{"Configured capabilities", "Only enabled grants are listed. Actual access depends on client status, scope and policy. Use Check Effective Access in Grants."} {
				if !strings.Contains(body, translateAdmin(lang, want)) {
					t.Errorf("missing %q", want)
				}
			}
			row := func(id string) string {
				t.Helper()
				_, r, found := strings.Cut(body, ">"+id+"</div>")
				if !found {
					t.Fatalf("missing client %s", id)
				}
				r, _, _ = strings.Cut(r, "</tr>")
				return r
			}
			for _, tc := range []struct {
				id            string
				wants, absent []string
			}{
				{"test-client", []string{">read<"}, []string{">write<", ">*<"}},
				{"explicit", []string{">android_status<", ">write_file<", ">read_file<", ">status<", translateAdmin(lang, "Unrecognized capability")}, []string{">admin<", ">target_admin<"}},
				{"wild", []string{">*<", translateAdmin(lang, "DISABLED")}, []string{">target_admin<", ">android_status<", ">read<"}},
				{"inactive", []string{translateAdmin(lang, "No active grants")}, []string{">read<"}},
				{"empty", []string{translateAdmin(lang, "No active grants")}, nil},
			} {
				r := row(tc.id)
				for _, w := range tc.wants {
					if !strings.Contains(r, w) {
						t.Errorf("%s missing %q", tc.id, w)
					}
				}
				for _, w := range tc.absent {
					if strings.Contains(r, w) {
						t.Errorf("%s unexpected %q", tc.id, w)
					}
				}
			}
		})
	}
	// Never present a partial configured summary after a later corrupt row.
	if _, err := store.DB().Exec("UPDATE grants SET enabled='bad' WHERE client_id='wild'"); err != nil {
		t.Fatal(err)
	}
	if rec := f.local(http.MethodGet, "/clients", nil); rec.Code != http.StatusInternalServerError {
		t.Errorf("corrupt grant response=%d", rec.Code)
	}
}

func BenchmarkClientInventoryPage(b *testing.B) {
	srv, store := setupTestAdminServer(b)
	defer store.Close()
	ctx := context.Background()
	tx, err := store.DB().BeginTx(ctx, nil)
	if err != nil {
		b.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		id := fmt.Sprintf("fixture-%03d", i)
		if _, err := tx.Exec("INSERT INTO ai_clients(id,display_name,provider,protocol,enabled) VALUES (?,?,'fixture','mcp',1)", id, id); err != nil {
			b.Fatal(err)
		}
		for j := 0; j < 50; j++ {
			target := fmt.Sprintf("fixture-t-%02d", j)
			if i == 0 {
				if _, err := tx.Exec("INSERT INTO targets(id,display_name,platform,host,port,user,privilege_policy,enabled) VALUES (?,?,'linux','127.0.0.1',22,'fixture','never',1)", target, target); err != nil {
					b.Fatal(err)
				}
			}
			if _, err := tx.Exec("INSERT INTO grants(client_id,target_id,capability,enabled) VALUES (?,?,'read',1),(?,?,'write',0)", id, target, id, target); err != nil {
				b.Fatal(err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		b.Fatal(err)
	}
	f := adminHTTPFixture{srv: srv}
	f.login(b, "testpass")
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		rec := f.local(http.MethodGet, "/clients", nil)
		if rec.Code != 200 {
			b.Fatal(rec.Code)
		}
	}
}
