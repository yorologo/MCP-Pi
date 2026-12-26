package core

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strings"
)

// RequireRegistryQuiescence guards CLI migration and restore. A development
// host without systemd retains offline use; an installed manager must return
// complete, bounded state evidence for every Registry user and scheduler.
func RequireRegistryQuiescence(ctx context.Context) error {
	return requireRegistryQuiescence(ctx, "/run/systemd/system")
}

func requireRegistryQuiescence(ctx context.Context, systemdDir string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if runtime.GOOS != "linux" {
		return nil
	}
	info, err := os.Stat(systemdDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !info.IsDir() {
		return fmt.Errorf("cannot determine whether the systemd manager is available")
	}
	units := RegistryQuiescenceServiceUnits()
	output, ok := queryServiceStates(ctx, units)
	if !ok {
		return fmt.Errorf("could not query Registry users/schedulers; quiescence not verified")
	}
	states := parseServiceStatesWithQuiescence(string(output), units, true)
	var blocked []string
	for _, unit := range units {
		state := states[unit]
		if state != "inactive" && state != "failed" {
			blocked = append(blocked, unit+"="+state)
		}
	}
	if len(blocked) > 0 {
		return fmt.Errorf("Registry users/schedulers not proven stopped: %s", strings.Join(blocked, ", "))
	}
	return nil
}
