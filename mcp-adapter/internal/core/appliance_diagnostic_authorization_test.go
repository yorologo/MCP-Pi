package core

import (
	"context"
	"testing"
)

func TestApplianceDiagnosticsWithholdAfterAuditRevocation(t *testing.T) {
	for _, tc := range []struct{ tool, cap, action, change string }{
		{"gateway_status", "status", "STATUS_CHECK", "UPDATE grants SET enabled=0 WHERE client_id='client'"},
		{"gateway_status", "status", "STATUS_CHECK", "UPDATE settings SET value='false' WHERE key='gateway_enabled'"},
		{"gateway_doctor", "doctor", "DOCTOR_CHECK", "UPDATE ai_clients SET enabled=0 WHERE id='client'"},
		{"gateway_doctor", "doctor", "DOCTOR_CHECK", "UPDATE grants SET enabled=0 WHERE client_id='client'"},
	} {
		t.Run(tc.tool+"/"+tc.change, func(t *testing.T) {
			c, ctx, _, _ := seededApplianceCore(t)
			for _, stmt := range []string{
				"INSERT INTO ai_clients(id,display_name,enabled) VALUES ('client','Fixture',1)",
				"INSERT INTO grants(client_id,target_id,project_id,capability,enabled) VALUES ('client',NULL,NULL,'" + tc.cap + "',1)",
				"CREATE TRIGGER revoke_diag AFTER INSERT ON activity WHEN NEW.action='" + tc.action + "' BEGIN " + tc.change + "; END",
			} {
				if _, err := c.store.DB().Exec(stmt); err != nil {
					t.Fatal(err)
				}
			}
			got := c.Invoke(ctx, Invocation{ClientID: "client", RequestID: "fixture"}, tc.tool, map[string]any{})
			if got["result"] != nil || got["ok"] == true {
				t.Fatalf("diagnostic disclosed after revocation: ok=%v result_present=%v", got["ok"], got["result"] != nil)
			}
			if got["error"].(map[string]any)["recovery"].(map[string]any)["operation_state"] != "unknown" {
				t.Fatalf("claimed completed observation never started: %+v", got)
			}
			var n int
			if err := c.store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='DIAGNOSTIC_DISCLOSURE_DENIED' AND actor='client' AND success=0 AND json_extract(detail,'$.request_id')='fixture' AND json_extract(detail,'$.tool')=?", tc.tool).Scan(&n); err != nil || n != 1 {
				t.Fatalf("missing correlated denial: %d %v", n, err)
			}
		})
	}
}

func TestApplianceDoctorStopsAdditionalRemoteProbesAfterRevocation(t *testing.T) {
	for _, stmt := range []string{
		"UPDATE grants SET enabled=0 WHERE client_id='client'",
		"UPDATE settings SET value='false' WHERE key='gateway_enabled'",
	} {
		t.Run(stmt, func(t *testing.T) {
			c, f, db := seededRemoteCore(t)
			for _, q := range []string{
				"INSERT INTO targets(id,display_name,platform,host,port,user,privilege_policy,enabled) VALUES ('t2','Second','linux','192.0.2.2',22,'user','never',1)",
				"INSERT INTO grants(client_id,target_id,project_id,capability,enabled) VALUES ('client',NULL,NULL,'doctor',1)",
			} {
				if _, err := db.Exec(q); err != nil {
					t.Fatal(err)
				}
			}
			transport := &statusChangeTransport{fakeRemote: f, afterHostname: func() {
				if _, err := db.Exec(stmt); err != nil {
					t.Fatal(err)
				}
			}}
			c.remote = transport
			got := c.Invoke(context.Background(), Invocation{ClientID: "client", RequestID: "fixture"}, "gateway_doctor", map[string]any{"check_targets": true})
			if transport.hostnameCalls != 1 || got["result"] != nil || got["ok"] == true {
				t.Fatalf("Doctor continued after revocation: calls=%d result_present=%v ok=%v", transport.hostnameCalls, got["result"] != nil, got["ok"])
			}
		})
	}
}

func TestApplianceDiagnosticsCurrentPrincipalAndTrustedRecovery(t *testing.T) {
	c, f, db := seededRemoteCore(t)
	ctx := context.Background()
	for _, stmt := range []string{
		"UPDATE grants SET capability='doctor' WHERE client_id='client'",
		"INSERT INTO grants(client_id,target_id,project_id,capability,enabled) VALUES ('client',NULL,NULL,'status',1)",
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	transport := &statusChangeTransport{fakeRemote: f}
	c.remote = transport
	inv := Invocation{ClientID: "client", RequestID: "fixture"}
	for _, tool := range []string{"gateway_status", "gateway_doctor"} {
		args := map[string]any{}
		if tool == "gateway_doctor" {
			args["check_targets"] = true
		}
		got := c.Invoke(ctx, inv, tool, args)
		if got["result"] == nil {
			t.Fatalf("valid global grant failed: %+v", got)
		}
	}
	if transport.hostnameCalls != 1 {
		t.Fatalf("global doctor did not probe: %d", transport.hostnameCalls)
	}
	if _, err := db.Exec("UPDATE settings SET value='false' WHERE key='gateway_enabled'"); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"gateway_status", "gateway_doctor"} {
		args := map[string]any{}
		if tool == "gateway_doctor" {
			args["check_targets"] = true
		}
		got := c.Invoke(ctx, Invocation{ClientID: "local", RequestID: "fixture"}, tool, args)
		if got["ok"] == true || got["result"] != nil || got["error"].(map[string]any)["recovery"].(map[string]any)["operation_state"] != "not_started" {
			t.Fatalf("reserved MCP bypassed switch: %+v", got)
		}
	}
	if transport.hostnameCalls != 1 {
		t.Fatal("disabled MCP dispatched an additional probe")
	}
	if r := c.GatewayDoctor(ctx, "trusted", DoctorOptions{CheckTargets: true}); r.Result == nil || transport.hostnameCalls != 2 {
		t.Fatalf("trusted direct recovery blocked: %+v", r)
	}
	if _, err := c.ApplianceSnapshot(ctx); err != nil {
		t.Fatalf("trusted Admin snapshot blocked: %v", err)
	}
}

func TestApplianceDoctorCancellationWithholdsObservation(t *testing.T) {
	c, f, db := seededRemoteCore(t)
	if _, err := db.Exec("UPDATE grants SET capability='doctor' WHERE client_id='client'"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	transport := &statusChangeTransport{fakeRemote: f, afterHostname: cancel}
	c.remote = transport
	got := c.Invoke(ctx, Invocation{ClientID: "client", RequestID: "fixture"}, "gateway_doctor", map[string]any{"check_targets": true})
	code, _ := invokeError(t, got)
	if code != "REQUEST_CANCELLED" || got["result"] != nil || transport.hostnameCalls != 1 || got["error"].(map[string]any)["recovery"].(map[string]any)["operation_state"] != "unknown" {
		t.Fatalf("cancelled observation mishandled: %+v", got)
	}
}
