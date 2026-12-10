package catalog

import "testing"

func TestExactlyTwelveUniqueTools(t *testing.T) {
	if len(Tools) != 12 {
		t.Fatalf("expected 12 tools, got %d", len(Tools))
	}
	seen := make(map[string]bool, len(Tools))
	for _, tool := range Tools {
		if tool.Name == "" || tool.Description == "" {
			t.Fatalf("tool %+v has empty name or description", tool)
		}
		if seen[tool.Name] {
			t.Fatalf("duplicate tool name %q", tool.Name)
		}
		seen[tool.Name] = true
	}
}