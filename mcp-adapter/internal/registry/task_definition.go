package registry

import (
	"encoding/json/v2"
	"fmt"
	"strings"
	"unicode/utf8"
)

// DecodeTaskArgv uses the strict standard JSON decoder so invalid UTF-8 and
// unpaired surrogate escapes cannot silently change an approved argument.
// Keep decodable but unusable definitions inspectable for repair.
func DecodeTaskArgv(raw string) ([]string, error) {
	var argv []string
	if err := json.Unmarshal([]byte(raw), &argv); err != nil {
		return nil, fmt.Errorf("Task arguments must be a valid Unicode JSON string array")
	}
	return argv, nil
}

// ValidateDefinition is shared by Task persistence, Admin and the execution
// boundary. The stored timeout must be explicit; only persistence normalizes zero.
func (t Task) ValidateDefinition() error {
	if len(t.Argv) == 0 {
		return fmt.Errorf("Task arguments must be a non-empty JSON string array")
	}
	for _, arg := range t.Argv {
		if arg == "" {
			return fmt.Errorf("Task arguments cannot contain empty strings")
		}
		if !utf8.ValidString(arg) || strings.IndexByte(arg, 0) >= 0 {
			return fmt.Errorf("Task arguments must be valid UTF-8 and contain no NUL bytes")
		}
	}
	if t.Timeout < 1 || t.Timeout > 3600 {
		return fmt.Errorf("Task timeout must be between 1 and 3600 seconds")
	}
	return nil
}
