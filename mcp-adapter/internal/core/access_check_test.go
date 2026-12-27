package core

import (
	"testing"
)

func TestToolAccessScopeCoversCatalog(t *testing.T) {
	scopeGroups := map[string][]string{
		"gateway": {"health", "list_targets", "gateway_status", "gateway_doctor", "gateway_backup", "gateway_maintenance", "gateway_reboot"},
		"target":  {"target_status", "android_status"},
		"project": {"list_directory", "file_stat", "read_file", "git_status", "run_task", "write_file", "append_file", "delete_file", "copy_file", "move_file", "mkdir", "search", "run_command"},
	}
	want := map[string]string{}
	for scope, tools := range scopeGroups {
		for _, tool := range tools {
			if _, exists := want[tool]; exists {
				t.Fatalf("duplicate %s", tool)
			}
			want[tool] = scope
		}
	}
	catalog := CatalogTools()
	if len(want) != len(catalog) {
		t.Fatalf("scope coverage %d, catalog %d", len(want), len(catalog))
	}
	for _, tool := range catalog {
		scope := ToolAccessScope(tool)
		if scope == "" || scope != want[tool] {
			t.Errorf("%s scope=%q want=%q", tool, scope, want[tool])
		}
		target, project := AccessCheckScope(tool, "target", "project")
		switch scope {
		case "gateway":
			if target != "" || project != "" {
				t.Errorf("gateway scope leaked %s %s", target, project)
			}
		case "target":
			if target != "target" || project != "" {
				t.Errorf("target scope leaked %s %s", target, project)
			}
		case "project":
			if target != "target" || project != "project" {
				t.Errorf("project scope lost %s %s", target, project)
			}
		}
		target, project = AccessCheckScope(tool, "*", "*")
		if target != "" || project != "" {
			t.Errorf("wildcard is not an actual resource: %s %s", target, project)
		}
	}
	if ToolAccessScope("unknown") != "" {
		t.Fatal("unknown tool must fail closed")
	}
}
