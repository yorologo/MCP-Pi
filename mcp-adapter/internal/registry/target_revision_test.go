package registry

import (
	"encoding/json"
	"testing"
)

func TestTargetConfigRevisionTracksAllConfigurationNotProjects(t *testing.T) {
	original := Target{ID: "fixture", DisplayName: "Fixture", Platform: "linux", Host: "192.0.2.1", Port: 22, User: "user", SSHAlias: "alias", PrivilegeUser: "root", PrivilegePolicy: "never", Enabled: true}
	rev := original.ConfigRevision()
	if len(rev) != 64 {
		t.Fatalf("revision length %d", len(rev))
	}
	for _, tc := range []struct {
		name   string
		mutate func(*Target)
	}{
		{"id", func(t *Target) { t.ID = "other" }},
		{"name", func(t *Target) { t.DisplayName = "changed" }},
		{"platform", func(t *Target) { t.Platform = "windows" }},
		{"host", func(t *Target) { t.Host = "192.0.2.2" }},
		{"port", func(t *Target) { t.Port = 2222 }},
		{"user", func(t *Target) { t.User = "different" }},
		{"alias", func(t *Target) { t.SSHAlias = "different" }},
		{"privilege-user", func(t *Target) { t.PrivilegeUser = "different" }},
		{"policy", func(t *Target) { t.PrivilegePolicy = "ask_always" }},
		{"enabled", func(t *Target) { t.Enabled = false }},
		{"adb-selector", func(t *Target) { t.ADBSerial = "fixture-selector" }},
		{"adb-enabled", func(t *Target) { t.ADBEnabled = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			after := original
			tc.mutate(&after)
			if after.ConfigRevision() == rev {
				t.Fatal("field missing from revision")
			}
		})
	}
	changed := original
	changed.Projects = map[string]Project{"p": {ID: "p", Root: "/fixture", Tasks: map[string]Task{"task": {Argv: []string{"fixture"}}}}}
	if changed.ConfigRevision() != rev {
		t.Fatal("independent inventory changed revision")
	}
	first, second := original, original
	first.DisplayName, first.Host = "a", "bc"
	second.DisplayName, second.Host = "ab", "c"
	if first.ConfigRevision() == second.ConfigRevision() {
		t.Fatal("ambiguous fields")
	}
	first.DisplayName, second.DisplayName = "\xff", "\xfe"
	first.Host, second.Host = original.Host, original.Host
	if first.ConfigRevision() == second.ConfigRevision() {
		t.Fatal("invalid stored bytes normalized")
	}
}

func TestTargetInventoryRevisionUsesSameRecordWithoutChangingMCPJSON(t *testing.T) {
	store, ctx := seededStore(t)
	if _, err := store.DB().Exec("UPDATE targets SET host='192.0.2.18', port=2222, user='fixture-user', ssh_alias='fixture-alias', privilege_user='fixture-root', privilege_policy='ask_always' WHERE id='t'"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().Exec("INSERT INTO project_tasks(target_id,project_id,task_name,argv_json,timeout,enabled) VALUES ('t','p','broken','not-json',30,1)"); err != nil {
		t.Fatal(err)
	}
	if err := store.AddTarget(ctx, Target{ID: "phone", DisplayName: "Fixture Android", Platform: AndroidADBPlatform, User: "shell", PrivilegePolicy: "never", Enabled: false}); err != nil {
		t.Fatal(err)
	}
	if err := store.ConfigureADBAudited(ctx, "phone", "adb-fixture-123._adb-tls-connect._tcp", true, adbTestRevision(t, store, ctx, "phone"), Activity{Action: "fixture", Success: true}); err != nil {
		t.Fatal(err)
	}
	verify := func() {
		t.Helper()
		ordinary, err := store.ListTargets(ctx)
		if err != nil {
			t.Fatal(err)
		}
		revised, err := store.ListTargetsWithConfigRevision(ctx)
		if err != nil || len(ordinary) != len(revised) {
			t.Fatalf("revision inventory: %v %v", revised, err)
		}
		for _, item := range revised {
			record, err := store.GetTargetRecord(ctx, item.ID, true)
			if err != nil || item.ConfigRevision != record.ConfigRevision() {
				t.Fatalf("inconsistent snapshot %s %v", item.ID, err)
			}
		}
		a, err := json.Marshal(ordinary)
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(revised)
		if err != nil || string(a) != string(b) {
			t.Fatal("public inventory JSON changed")
		}
	}
	verify()
	if _, err := store.DB().Exec("UPDATE targets SET host='192.0.2.19' WHERE id='t'"); err != nil {
		t.Fatal(err)
	}
	verify()
	if _, err := store.DB().Exec("UPDATE targets SET port='damaged' WHERE id='t'"); err != nil {
		t.Fatal(err)
	}
	revised, err := store.ListTargetsWithConfigRevision(ctx)
	if err != nil || len(revised) != 2 {
		t.Fatalf("damaged endpoint hid inventory %v %v", revised, err)
	}
	for _, item := range revised {
		if (item.ID == "t" && item.ConfigRevision != "") || (item.ID == "phone" && item.ConfigRevision == "") {
			t.Errorf("wrong row precondition: %s", item.ID)
		}
	}
	if ordinary, err := store.ListTargets(ctx); err != nil || len(ordinary) != 2 {
		t.Fatalf("MCP inventory regressed: %v %v", ordinary, err)
	}
}
