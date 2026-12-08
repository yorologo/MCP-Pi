package registry

import (
	"context"
	"path/filepath"
	"testing"
)

func TestADBTargetIdentityAndScope(t *testing.T) {
	store, ctx := seededStore(t)
	target := Target{ID: "phone", Platform: AndroidADBPlatform, ADBSerial: "SERIAL1", User: "shell", PrivilegePolicy: "never", Enabled: true}
	if err := store.AddTarget(ctx, target); err != nil {
		t.Fatal(err)
	}
	got, err := store.GetTarget(ctx, "phone", false)
	if err != nil || got.ADBSerial != "SERIAL1" || got.Host != "" || got.Port != 0 {
		t.Fatalf("target=%+v err=%v", got, err)
	}
	for _, serial := range []string{"", "192.168.1.1:5555", "emulator-5554", "a b", "-s", "a;id"} {
		candidate := target
		candidate.ID = "other"
		candidate.ADBSerial = serial
		if err := store.AddTarget(ctx, candidate); err == nil {
			t.Fatalf("invalid serial accepted: %q", serial)
		}
	}
	candidate := target
	candidate.ID = "other"
	if err := store.AddTarget(ctx, candidate); err == nil {
		t.Fatal("duplicate serial accepted")
	}
	candidate = target
	candidate.ADBSerial = "SERIAL2"
	if err := store.UpdateTarget(ctx, candidate); ErrorCode(err) != "TARGET_IDENTITY_CHANGE" {
		t.Fatalf("identity change err=%v", err)
	}
	candidate = target
	candidate.Platform = "linux"
	candidate.ADBSerial = ""
	candidate.Host = "127.0.0.1"
	candidate.Port = 22
	if err := store.UpdateTarget(ctx, candidate); ErrorCode(err) != "TARGET_IDENTITY_CHANGE" {
		t.Fatalf("transport conversion err=%v", err)
	}
	target.Enabled = false
	if err := store.UpdateTarget(ctx, target); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetTarget(ctx, "phone", false); ErrorCode(err) != "TARGET_DISABLED" {
		t.Fatalf("disabled target err=%v", err)
	}
	if err := store.AddProject(ctx, Project{ID: "p", TargetID: "phone", Root: "/"}); err == nil {
		t.Fatal("ADB project accepted")
	}
	for _, g := range []Grant{
		{ClientID: "client", TargetID: "*", ProjectID: "*", Capability: "android_status", Enabled: true},
		{ClientID: "client", TargetID: "t", ProjectID: "*", Capability: "android_status", Enabled: true},
		{ClientID: "client", TargetID: "phone", ProjectID: "p", Capability: "android_status", Enabled: true},
	} {
		if _, err := store.AddGrant(ctx, g); err == nil {
			t.Fatalf("invalid grant accepted %+v", g)
		}
	}
	if _, err := store.AddGrant(ctx, Grant{ClientID: "client", TargetID: "phone", ProjectID: "*", Capability: "android_status", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().Exec("UPDATE targets SET host='127.0.0.1' WHERE id='phone'"); err == nil {
		t.Fatal("database accepted mixed SSH/ADB configuration")
	}
}

func TestMigrateV6ToV7PreservesSSHAndRequiresExplicitMigration(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "v6.db")
	db, err := openSQLite(ctx, path, "rwc", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(schemaV6); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("INSERT INTO targets(id,display_name,platform,host,port,user,privilege_policy) VALUES ('old','Old','linux','192.0.2.10',2222,'worker','never'); INSERT INTO projects(id,target_id,display_name,root) VALUES ('p','old','Project','/srv/p'); INSERT INTO ai_clients(id,display_name) VALUES ('c','Client'); INSERT INTO grants(client_id,target_id,project_id,capability) VALUES ('c','old','p','read'); INSERT INTO activity(actor,action,detail) VALUES ('test','OLD','preserve')"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if opened, err := OpenStore(ctx, path); err == nil {
		opened.Close()
		t.Fatal("v6 opened without migration")
	}
	if err := MigratePath(ctx, path); err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	target, err := store.GetTarget(ctx, "old", false)
	if err != nil || target.Host != "192.0.2.10" || target.Port != 2222 || target.User != "worker" || target.ADBSerial != "" || len(target.Projects) != 1 {
		t.Fatalf("target=%+v err=%v", target, err)
	}
	grants, err := store.GetClientGrants(ctx, "c")
	if err != nil || len(grants) != 1 || grants[0].Capability != "read" {
		t.Fatalf("grants=%v err=%v", grants, err)
	}
	var detail string
	if err := store.DB().QueryRow("SELECT detail FROM activity WHERE action='OLD'").Scan(&detail); err != nil || detail != "preserve" {
		t.Fatalf("detail=%q err=%v", detail, err)
	}
}

func TestMigrateV6ToV7RejectsInvalidLegacyADBAtomically(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "v6.db")
	db, err := openSQLite(ctx, path, "rwc", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(schemaV6); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO targets(id,display_name,platform,host,port,user,privilege_policy) VALUES ('bad','Bad','android-adb','192.0.2.10',22,'worker','never')"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if err := MigratePath(ctx, path); err == nil {
		t.Fatal("invalid legacy identity migrated")
	}
	db, err = openSQLite(ctx, path, "rw", false)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var version, columns int
	var host string
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != 6 {
		t.Fatalf("version=%d err=%v", version, err)
	}
	if err := db.QueryRow("SELECT COUNT(*) FROM pragma_table_info('targets') WHERE name='adb_serial'").Scan(&columns); err != nil || columns != 0 {
		t.Fatalf("columns=%d err=%v", columns, err)
	}
	if err := db.QueryRow("SELECT host FROM targets WHERE id='bad'").Scan(&host); err != nil || host != "192.0.2.10" {
		t.Fatalf("host=%q err=%v", host, err)
	}
}
