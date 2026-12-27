package registry

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
)

const AndroidADBPlatform = "android-adb"

var wifiSelectorPattern = regexp.MustCompile(`^adb-[A-Za-z0-9][A-Za-z0-9-]{0,58}\._adb-tls-connect\._tcp$`)

func ValidADBSerial(serial string) bool {
	return wifiSelectorPattern.MatchString(serial)
}

// Android Targets can have an independent ADB channel. Standalone
// android-adb Targets have no SSH endpoint.
func IsAndroidPlatform(platform string) bool {
	return platform == "android-termux" || platform == AndroidADBPlatform
}

func ValidateADBTarget(target Target) error {
	if !IsAndroidPlatform(target.Platform) {
		if target.ADBSerial != "" || target.ADBEnabled {
			return fmt.Errorf("ADB is supported only for Android Targets")
		}
		return nil
	}
	if (target.ADBSerial != "" && !ValidADBSerial(target.ADBSerial)) || (target.ADBEnabled && target.ADBSerial == "") {
		return fmt.Errorf("ADB requires an exact Wi-Fi TLS service selector")
	}
	if target.Platform == AndroidADBPlatform && (target.Host != "" || target.Port != 0 || target.User != "shell" || target.SSHAlias != "" || target.PrivilegeUser != "" || target.PrivilegePolicy != "never") {
		return fmt.Errorf("ADB-only Targets do not accept SSH or elevation settings")
	}
	return nil
}

// ConfigureADBAudited changes only the independent channel. A previously
// approved selector is immutable; existing grants never follow a new device.
func (s *Store) ConfigureADBAudited(ctx context.Context, id, selector string, enabled bool, expectedRevision string, activity Activity) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		current, err := scanTargetRecord(tx.QueryRowContext(ctx, targetRecordQuery, id))
		if errors.Is(err, sql.ErrNoRows) || (err == nil && current.ConfigRevision() != expectedRevision) {
			return &LookupError{Code: "TARGET_CONFIG_CONFLICT", Message: "Target configuration changed; reload before retrying"}
		}
		if err != nil {
			return fmt.Errorf("load current target configuration: %w", err)
		}
		if !IsAndroidPlatform(current.Platform) {
			return &LookupError{Code: "TRANSPORT_UNSUPPORTED", Message: "ADB is available only for Android Targets"}
		}
		if current.ADBSerial != "" && current.ADBSerial != selector {
			return &LookupError{Code: "TARGET_IDENTITY_CHANGE", Message: "ADB selector is immutable; register a separate Target for a different device"}
		}
		if (selector != "" && !ValidADBSerial(selector)) || (enabled && selector == "") {
			return fmt.Errorf("ADB requires an exact Wi-Fi TLS service selector")
		}
		if _, err := tx.ExecContext(ctx, "UPDATE targets SET adb_serial=?,adb_enabled=? WHERE id=?", selector, boolInt(enabled), id); err != nil {
			return err
		}
		return recordActivityExec(ctx, tx, activity)
	})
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
	if !IsAndroidPlatform(platform) {
		return fmt.Errorf("android_status requires an Android ADB Target")
	}
	return nil
}

// RegisteredADBSelectors returns the reserved selectors including disabled
// Targets. The Admin picker must not suggest enrolling an existing binding.
func (s *Store) RegisteredADBSelectors(ctx context.Context) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT adb_serial FROM targets WHERE adb_serial<>''")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var selector string
		if err := rows.Scan(&selector); err != nil {
			return nil, err
		}
		out[selector] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
