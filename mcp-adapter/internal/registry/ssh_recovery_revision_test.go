package registry

import "testing"

func TestSSHRecoveryRevisionBindsSecurityNotEndpointOrLabel(t *testing.T) {
	original := Target{ID: "t", DisplayName: "old", Platform: "linux", Host: "a", Port: 22, User: "user", SSHAlias: "alias", PrivilegeUser: "admin", PrivilegePolicy: "ask_always", Enabled: true}
	rev := original.SSHRecoveryRevision()
	changed := original
	changed.Host = "b"
	changed.Port = 2222
	changed.DisplayName = "new"
	if changed.SSHRecoveryRevision() != rev {
		t.Fatal("endpoint or display-only name changed context")
	}
	for _, mod := range []func(*Target){
		func(t *Target) { t.ID = "other" }, func(t *Target) { t.Platform = "windows" }, func(t *Target) { t.User = "new" }, func(t *Target) { t.SSHAlias = "other" }, func(t *Target) { t.PrivilegeUser = "other" }, func(t *Target) { t.PrivilegePolicy = "never" }, func(t *Target) { t.Enabled = false }, func(t *Target) { t.ADBEnabled = true },
	} {
		changed := original
		mod(&changed)
		if changed.SSHRecoveryRevision() == rev {
			t.Errorf("security change omitted: %+v", changed)
		}
	}
}
