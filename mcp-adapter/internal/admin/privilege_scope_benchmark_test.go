package admin

import (
	"context"
	"fmt"
	"testing"

	"mcp-gateway-adapter/internal/registry"
)

func BenchmarkTargetPrivilegeScopes(b *testing.B) {
	for _, count := range []int{1, 12} {
		b.Run(fmt.Sprintf("eligible_%d", count), func(b *testing.B) {
			srv, store := setupTestAdminServer(b)
			b.Cleanup(func() { store.Close() })
			ctx := context.Background()
			target, err := store.GetTargetRecord(ctx, "test-target", true)
			if err != nil {
				b.Fatal(err)
			}
			target.PrivilegePolicy = "ask_always"
			if err := store.UpdateTarget(ctx, target); err != nil {
				b.Fatal(err)
			}
			if err := store.SetSetting(ctx, "shell_enabled", "true"); err != nil {
				b.Fatal(err)
			}
			for i := 1; i < count; i++ {
				id := fmt.Sprintf("fixture-project-%d", i)
				if _, err := store.DB().Exec("INSERT INTO projects(id,target_id,display_name,root,enabled) VALUES(?, 'test-target', ?, ?, 1)", id, id, "/fixture/"+id); err != nil {
					b.Fatal(err)
				}
			}
			for _, capability := range []string{"target_shell", "target_admin"} {
				if _, err := store.AddGrant(ctx, registry.Grant{ClientID: "test-client", TargetID: "test-target", Capability: capability, Enabled: true}); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				out, err := srv.targetPrivilegeScopes(ctx, "test-target")
				if err != nil || len(out) != count {
					b.Fatalf("scope count %d want %d %v", len(out), count, err)
				}
			}
		})
	}
}
