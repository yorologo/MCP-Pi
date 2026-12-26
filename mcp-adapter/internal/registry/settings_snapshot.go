package registry

import (
	"context"
	"fmt"
)

// Only the seven values submitted together by the operational settings form.
// Security switches and language selection have their independent mutations.
var operationalSettingKeys = [...]string{
	"default_timeout", "max_output_bytes", "max_file_read_bytes", "max_write_bytes",
	"max_diff_bytes", "activity_retention", "admin_timezone",
}

type OperationalSettingsSnapshot struct {
	values   map[string]string
	Revision string
}

func (s OperationalSettingsSnapshot) Value(key, fallback string) string {
	if value, ok := s.values[key]; ok {
		return value
	}
	return fallback
}

func operationalSettingsSnapshot(ctx context.Context, q sqlQueryer) (OperationalSettingsSnapshot, error) {
	rows, err := q.QueryContext(ctx, `SELECT key,value FROM settings WHERE key IN ('default_timeout','max_output_bytes','max_file_read_bytes','max_write_bytes','max_diff_bytes','activity_retention','admin_timezone')`)
	if err != nil {
		return OperationalSettingsSnapshot{}, fmt.Errorf("read operational settings: %w", err)
	}
	defer rows.Close()
	values := make(map[string]string, len(operationalSettingKeys))
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return OperationalSettingsSnapshot{}, err
		}
		values[key] = value
	}
	if err := rows.Err(); err != nil {
		return OperationalSettingsSnapshot{}, err
	}
	fields := []string{"operational-settings-v1"}
	flags := make([]byte, 0, len(operationalSettingKeys))
	for _, key := range operationalSettingKeys {
		value, present := values[key]
		fields = append(fields, key, value)
		flags = append(flags, byte(boolInt(present)))
	}
	return OperationalSettingsSnapshot{values: values, Revision: configurationRevision(fields, flags)}, nil
}

func (s *Store) OperationalSettings(ctx context.Context) (OperationalSettingsSnapshot, error) {
	return operationalSettingsSnapshot(ctx, s.db)
}
