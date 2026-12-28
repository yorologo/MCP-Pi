package core

import (
	"context"
	"time"
)

// Required runtime state is independent of optional ingress enablement.
// At boot the full UnitFileState inventory may exceed its deadline even when
// required services are active. Query the required runtime-only properties
// first, and never let a failed optional inventory erase that evidence.
// Optional enablement and runtime state still come from the same transcript.
func observeDoctorUnits(ctx context.Context) map[string]unitObservation {
	required := []string{gatewayAdminServiceUnit, gatewayMCPServiceUnit, gatewayMaintenanceTimerUnit, gatewayPostbootServiceUnit}
	optional := []string{gatewayGeminiServiceUnit, gatewayTunnelServiceUnit, gatewayCloudflaredServiceUnit, gatewayNetworkRecoveryServiceUnit, gatewayNetworkRecoveryTimerUnit}
	units := make(map[string]unitObservation, len(required)+len(optional))
	if output, ok := queryServiceStates(ctx, required); ok {
		for id, unit := range parseUnitObservations(string(output), required, false) {
			units[id] = unit
		}
	}
	args := append([]string{"show", "--all", "--no-pager", "--property=Id", "--property=ActiveState", "--property=LoadState", "--property=UnitFileState", "--"}, optional...)
	if output, ok := localObservationOutput(ctx, 5*time.Second, serviceObservationLimit, "systemctl", args...); ok {
		for id, unit := range parseUnitObservations(string(output), optional, true) {
			units[id] = unit
		}
	}
	return units
}

// Follow systemctl is-enabled's documented positive states, but never turn
// an invalid/unknown UnitFileState into proof that an optional unit is off.
func (u unitObservation) enablement() string {
	if u.load == "not-found" && u.active == "inactive" && (u.fileState == "" || u.fileState == "not-found") {
		return "disabled"
	}
	if u.load == "masked" && u.active == "inactive" && (u.fileState == "masked" || u.fileState == "masked-runtime") {
		return "disabled"
	}
	if u.load != "loaded" {
		return "unknown"
	}
	switch u.fileState {
	case "enabled", "enabled-runtime", "alias", "static", "indirect", "generated", "transient":
		return "enabled"
	case "disabled", "linked", "linked-runtime":
		return "disabled"
	default:
		return "unknown"
	}
}

func doctorUnitStateMessage(service string, unit unitObservation) string {
	state := unit.state(false)
	if state == "unknown" {
		return "unable to verify runtime state of " + service
	}
	return service + " is " + state
}

func unknownDoctorEnablement(name, service string) DoctorCheck {
	return DoctorCheck{Name: name, Passed: false, Message: "unable to verify enablement of " + service, Severity: "warning", Required: false}
}
