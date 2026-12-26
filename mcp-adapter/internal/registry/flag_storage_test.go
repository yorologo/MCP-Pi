package registry

import (
	"context"
	"database/sql"
	"testing"
)

func TestMalformedAdminFlagCannotAuthenticateOrReopenBootstrap(t *testing.T) {
	for _, mode := range []string{"lookup", "inventory", "enrollment", "bootstrap"} {
		t.Run(mode, func(t *testing.T) {
			store := newSecurityTestStore(t)
			ctx := context.Background()
			if _, err := store.DB().Exec("INSERT INTO admin_users(username,password_hash,enabled) VALUES ('admin','fixture-original',CAST('1' AS BLOB))"); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "lookup":
				if got, err := store.GetAdminUser(ctx, "admin"); err == nil || got != nil {
					t.Errorf("malformed Admin returned: %+v %v", got, err)
				}
			case "inventory":
				if got, err := store.ListAdminUsers(ctx); err == nil || got != nil {
					t.Errorf("malformed Admin inventory: %+v %v", got, err)
				}
			case "enrollment":
				if got, err := store.HasEnabledAdmin(ctx); err == nil || got {
					t.Errorf("malformed enrollment treated as ordinary absence: %v %v", got, err)
				}
			case "bootstrap":
				if err := store.BootstrapAdminAudited(ctx, "fixture-overwrite", Activity{Actor: "system", Action: "admin_bootstrap", Success: true}); err == nil {
					t.Error("bootstrap overwrote malformed Admin")
				}
				var hash, storage string
				var count int
				if err := store.DB().QueryRow("SELECT password_hash,typeof(enabled) FROM admin_users WHERE username='admin'").Scan(&hash, &storage); err != nil || hash != "fixture-original" || storage != "blob" {
					t.Errorf("account mutation: %s %s %v", hash, storage, err)
				}
				if err := store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='admin_bootstrap' AND success=1").Scan(&count); err != nil || count != 0 {
					t.Errorf("audit mutation %d %v", count, err)
				}
			}
		})
	}
}

func TestIntegerFlagStorageClassMigrationDoesNotNormalizeBlob(t *testing.T) {
	ctx := context.Background()
	path := rawV4(t, false)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE grants SET enabled=CAST('1' AS BLOB) WHERE capability='read'"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if err := MigratePath(ctx, path); err == nil {
		t.Error("migration converted corrupt grant to enabled integer")
	}
	db, err = sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var schema int
	var storage string
	if err := db.QueryRow("PRAGMA user_version").Scan(&schema); err != nil || schema != 4 {
		t.Errorf("migration did not preserve old schema: %d %v", schema, err)
	}
	if err := db.QueryRow("SELECT typeof(enabled) FROM grants WHERE capability='read'").Scan(&storage); err != nil || storage != "blob" {
		t.Errorf("grant storage changed: %q %v", storage, err)
	}
}

func TestSQLiteFlagScannerPreservesIntegerCompatibilityOnly(t *testing.T) {
	for _, value := range []int64{0, 1, -1, 2} {
		var f sqliteIntegerFlag
		if err := f.Scan(value); err != nil || int64(f) != value {
			t.Errorf("valid INTEGER %d: %v %v", value, f, err)
		}
	}
	for _, value := range []any{nil, []byte("0"), []byte("1"), []byte("-1"), "1", float64(1), true} {
		var f sqliteIntegerFlag
		if err := f.Scan(value); err == nil {
			t.Errorf("non-INTEGER type %T accepted", value)
		}
	}
	for _, value := range []any{int64(2), int64(-1), []byte("1"), "1"} {
		var f sqliteCanonicalFlag
		if err := f.Scan(value); err == nil {
			t.Errorf("invalid canonical flag accepted: %v", value)
		}
	}
}

func TestHealthyAdminStillProvesEnrollmentDespiteUnrelatedMalformedFlag(t *testing.T) {
	store := newSecurityTestStore(t)
	ctx := context.Background()
	if err := store.SetAdminPassword(ctx, "admin", "fixture-hash"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().Exec("INSERT INTO admin_users(username,password_hash,enabled) VALUES ('other','fixture-other',CAST('1' AS BLOB))"); err != nil {
		t.Fatal(err)
	}
	if ok, err := store.HasEnabledAdmin(ctx); err != nil || !ok {
		t.Fatalf("lost verified enrollment: %v %v", ok, err)
	}
	if got, err := store.GetAdminUser(ctx, "admin"); err != nil || got == nil || !got.Enabled {
		t.Fatalf("healthy admin blocked: %v", err)
	}
	if err := store.BootstrapAdminAudited(ctx, "fixture-overwrite", Activity{Actor: "system", Action: "admin_bootstrap", Success: true}); err != ErrBootstrapComplete {
		t.Errorf("bootstrap must stay closed: %v", err)
	}
}
