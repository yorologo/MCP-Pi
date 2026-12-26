package registry

import "testing"

func TestPrivilegeApprovalScopeRevisionsMatchBatchedAndSingle(t *testing.T) {
	s, ctx := seededStore(t)
	batch, err := s.PrivilegeApprovalScopes(ctx, "t", "client", []string{"p", "z"})
	if err != nil || len(batch) != 2 || batch["p"].Revision == batch["z"].Revision {
		t.Fatalf("invalid batch: %+v %v", batch, err)
	}
	for _, id := range []string{"p", "z"} {
		single, err := s.PrivilegeApprovalScope(ctx, "t", "client", id)
		if err != nil || single != batch[id] {
			t.Fatalf("single %s differs: %+v %v", id, single, err)
		}
	}
	// Only the selected Project metadata affects its own fingerprint.
	if _, err := s.DB().Exec("UPDATE projects SET root='/new-z' WHERE target_id='t' AND id='z'"); err != nil {
		t.Fatal(err)
	}
	updated, err := s.PrivilegeApprovalScopes(ctx, "t", "client", []string{"p", "z"})
	if err != nil || updated["p"] != batch["p"] || updated["z"].Revision == batch["z"].Revision || updated["z"].ProjectRoot != "/new-z" {
		t.Fatalf("project isolation: %+v %v", updated, err)
	}
	// A changed broad Grant must invalidate every scope for that client.
	if _, err := s.DB().Exec("UPDATE grants SET enabled=0 WHERE capability='target_shell'"); err != nil {
		t.Fatal(err)
	}
	changed, err := s.PrivilegeApprovalScopes(ctx, "t", "client", []string{"p", "z"})
	if err != nil || changed["p"].Revision == updated["p"].Revision || changed["z"].Revision == updated["z"].Revision {
		t.Fatalf("grant change missed: %+v %v", changed, err)
	}
	// The complete typed scan must fail rather than return a partial digest.
	if _, err := s.DB().Exec("UPDATE grants SET enabled=CAST('1' AS BLOB) WHERE capability='write'"); err != nil {
		t.Fatal(err)
	}
	if got, err := s.PrivilegeApprovalScopes(ctx, "t", "client", []string{"p", "z"}); err == nil || got != nil {
		t.Fatalf("damaged grant yielded revision: %+v %v", got, err)
	}
}
