package registry

import (
	"context"
	"fmt"
	"regexp"
	"strings"
)

const AndroidADBPlatform = "android-adb"

var usbSerialPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func ValidADBSerial(serial string) bool {
	return usbSerialPattern.MatchString(serial) && !strings.HasPrefix(strings.ToLower(serial), "emulator-")
}

// USB identity is not an SSH network endpoint. SSH fields are inert.
func ValidateADBTarget(target Target) error {
	if target.Platform != AndroidADBPlatform {
		if target.ADBSerial != "" {
			return fmt.Errorf("SSH targets cannot carry ADB identity")
		}
		return nil
	}
	if !ValidADBSerial(target.ADBSerial) || target.Host != "" || target.Port != 0 || target.User != "shell" ||
		target.SSHAlias != "" || target.PrivilegeUser != "" || target.PrivilegePolicy != "never" {
		return fmt.Errorf("invalid Android ADB target: explicit USB serial and no SSH or elevation settings required")
	}
	return nil
}

func validateADBGrant(ctx context.Context, exec sqlExecer, grant Grant, capability string) error {
	if capability != "android_status" {
		return nil
	}
	if grant.TargetID == "" || grant.TargetID == "*" || (grant.ProjectID != "" && grant.ProjectID != "*") {
		return fmt.Errorf("android_status requires an exact ADB Target and no Project scope")
	}
	var platform string
	if err := exec.QueryRowContext(ctx, "SELECT platform FROM targets WHERE id=?", grant.TargetID).Scan(&platform); err != nil {
		return fmt.Errorf("resolve ADB grant target: %w", err)
	}
	if platform != AndroidADBPlatform {
		return fmt.Errorf("android_status requires an Android ADB Target")
	}
	return nil
}
