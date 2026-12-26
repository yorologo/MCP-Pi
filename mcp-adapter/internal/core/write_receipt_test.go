package core

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"testing"
	"time"

	"mcp-gateway-adapter/internal/registry"
	"mcp-gateway-adapter/internal/remote"
)

type receiptRemote struct {
	*mutationRemote
	bad         bool
	callErr     error
	cancel      context.CancelFunc
	appendCalls int
}

func (f *receiptRemote) WriteFileAtomic(ctx context.Context, t registry.Target, p string, content []byte, create bool, expected string, limit int, timeout time.Duration) (remote.AtomicWriteResult, error) {
	got, err := f.mutationRemote.WriteFileAtomic(ctx, t, p, content, create, expected, limit, timeout)
	if f.bad {
		got.BytesWritten = -1
	}
	if f.cancel != nil {
		f.cancel()
	}
	if f.callErr != nil {
		return remote.AtomicWriteResult{}, f.callErr
	}
	return got, err
}
func (f *receiptRemote) AppendFile(ctx context.Context, t registry.Target, p string, content []byte, limit int, timeout time.Duration) (string, error) {
	f.appendCalls++
	got, err := f.mutationRemote.AppendFile(ctx, t, p, content, limit, timeout)
	if f.bad {
		got = "wrong"
	}
	if f.cancel != nil {
		f.cancel()
	}
	if f.callErr != nil {
		return "", f.callErr
	}
	return got, err
}

func TestContentMutationOutcomeEvidence(t *testing.T) {
	for _, appendMode := range []bool{false, true} {
		for _, mode := range []string{"invalid-receipt", "transport-error", "cancelled", "audit-failed"} {
			t.Run(fmt.Sprintf("%v/%s", appendMode, mode), func(t *testing.T) {
				t.Setenv("HOME", t.TempDir())
				c, f, db := seededMutationCore(t)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				fake := &receiptRemote{mutationRemote: f}
				c.remote = fake
				action := "WRITE"
				if appendMode {
					action = "APPEND_FILE"
				}
				switch mode {
				case "invalid-receipt":
					fake.bad = true
				case "transport-error":
					fake.callErr = remote.NewError("SSH_FAILED", "fixture uncertain", 0)
				case "cancelled":
					fake.callErr = remote.NewError("SSH_CANCELLED", "fixture cancelled", 0)
					fake.cancel = cancel
				case "audit-failed":
					if _, err := db.Exec("CREATE TRIGGER reject_terminal BEFORE INSERT ON activity WHEN NEW.action='" + action + "' BEGIN SELECT RAISE(ABORT,'fixture error'); END"); err != nil {
						t.Fatal(err)
					}
				}
				var got Response
				if appendMode {
					got = c.AppendFile(ctx, "receipt-id", "client", "mock-target", "mock-proj", "existing.txt", "replacement")
				} else {
					expected := fmt.Sprintf("%x", sha256.Sum256([]byte("hello existing\n")))
					got = c.WriteFile(ctx, "receipt-id", "client", "mock-target", "mock-proj", writeRequest{Path: "existing.txt", Content: "replacement", ExpectedSHA256: expected})
				}
				wantCode := "SSH_FAILED"
				if mode == "cancelled" {
					wantCode = "SSH_CANCELLED"
				}
				if mode == "audit-failed" {
					wantCode = "AUDIT_UNAVAILABLE"
				}
				if got.OK || got.Error == nil || got.Error.Code != wantCode || got.Error.NotStarted {
					t.Errorf("response %+v want uncertain %s", got, wantCode)
				}
				if got.Error != nil {
					recovery := responseMap(got)["error"].(map[string]any)["recovery"].(map[string]any)
					if recovery["operation_state"] != "unknown" || recovery["action"] != "verify_state" {
						t.Errorf("unsafe recovery guidance: %v", recovery)
					}
				}
				var payloads int
				if err := db.QueryRow("SELECT count(*) FROM activity WHERE json_extract(detail,'$.request_id')='receipt-id' AND instr(detail,'replacement')>0").Scan(&payloads); err != nil || payloads != 0 {
					t.Errorf("raw mutation payload in audit: %d %v", payloads, err)
				}
				if fake.writeCalls+fake.appendCalls != 1 {
					t.Errorf("calls %d/%d", fake.writeCalls, fake.appendCalls)
				}
				if !appendMode {
					detail, ok := got.Result.(map[string]any)
					backup, valid := detail["backup_path"].(string)
					b, err := os.ReadFile(backup)
					if !ok || !valid || err != nil || string(b) != "hello existing\n" {
						t.Errorf("recovery path unavailable: %v %v", detail, err)
					}
				}
				var intents, outcomes, denies int
				for _, q := range []struct {
					sql string
					dst *int
				}{
					{"SELECT COUNT(*) FROM activity WHERE action='" + action + "_ATTEMPT' AND json_extract(detail,'$.request_id')='receipt-id'", &intents},
					{"SELECT COUNT(*) FROM activity WHERE action='" + action + "' AND success=0 AND json_extract(detail,'$.request_id')='receipt-id'", &outcomes},
					{"SELECT COUNT(*) FROM activity WHERE action='DENY' AND json_extract(detail,'$.request_id')='receipt-id'", &denies},
				} {
					if err := db.QueryRow(q.sql).Scan(q.dst); err != nil {
						t.Fatal(err)
					}
				}
				wantOutcomes := 1
				if mode == "audit-failed" {
					wantOutcomes = 0
				}
				if intents != 1 || outcomes != wantOutcomes || denies != 0 {
					t.Errorf("intent=%d outcomes=%d denies=%d", intents, outcomes, denies)
				}
			})
		}
	}
}

func TestAppendIntentFailureDoesNotDispatch(t *testing.T) {
	c, f, db := seededMutationCore(t)
	fake := &receiptRemote{mutationRemote: f}
	c.remote = fake
	if _, err := db.Exec("CREATE TRIGGER reject_intent BEFORE INSERT ON activity WHEN NEW.action='APPEND_FILE_ATTEMPT' BEGIN SELECT RAISE(ABORT,'fixture error'); END"); err != nil {
		t.Fatal(err)
	}
	got := c.AppendFile(context.Background(), "intent-fail", "client", "mock-target", "mock-proj", "existing.txt", "replacement")
	if got.OK || got.Error == nil || got.Error.Code != "AUDIT_UNAVAILABLE" || fake.appendCalls != 0 {
		t.Fatalf("unexpected response %+v calls=%d", got, fake.appendCalls)
	}
}
