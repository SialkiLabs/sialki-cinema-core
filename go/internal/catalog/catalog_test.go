package catalog

import (
	"strings"
	"testing"
)

func TestExactlyTwelveUniqueTools(t *testing.T) {
	names := []string{
		"cinema_project_init", "cinema_mode_list", "cinema_canon_query",
		"cinema_packet_mint", "cinema_packet_read", "cinema_draft_submit",
		"cinema_gate_validate", "cinema_ledger_check", "cinema_blind_review_submit",
		"cinema_export_interchange", "cinema_provenance_export", "cinema_session_close",
	}
	if len(Tools) != len(names) {
		t.Fatalf("expected %d tools, got %d", len(names), len(Tools))
	}
	seen := make(map[string]bool, len(Tools))
	for _, tool := range Tools {
		if tool.Name == "" || tool.Description == "" {
			t.Fatalf("tool %+v has empty name or description", tool)
		}
		if seen[tool.Name] {
			t.Fatalf("duplicate tool name %q", tool.Name)
		}
		if tool.Name == "cinema_export_interchange" && !strings.Contains(tool.Description, "EXPORT_FORMAT_OTIO") {
			t.Error("catalog does not advertise OTIO")
		}
		seen[tool.Name] = true
	}
	for _, name := range names {
		if !seen[name] {
			t.Errorf("required MCP tool %q is missing", name)
		}
	}
}
