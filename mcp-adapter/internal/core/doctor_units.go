package core

import (
	"context"
	"time"
)

// Doctor needs enablement and runtime evidence from the same bounded
// observation. Query the full inventory once instead of invoking systemctl
// repeatedly with --quiet (where errors and known false states look alike).
func observeDoctorUnits(ctx context.Context) map[string]unitObservation {
	services := ApplianceObservedServiceUnits()
	args := append([]string{"show", "--all", "--no-pager", "--property=Id", "--property=ActiveState", "--property=LoadState", "--property=UnitFileState", "--"}, services...)
	output, ok := localObservationOutput(ctx, 5*time.Second, serviceObservationLimit, "systemctl", args...)
	if !ok {
		return nil
	}
	return parseUnitObservations(string(output), services, true)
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
