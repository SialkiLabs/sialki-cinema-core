package hostconfig

import "testing"

func TestEightUniqueHosts(t *testing.T) {
	if len(SupportedHosts) != 8 {
		t.Fatalf("expected 8 hosts, got %d", len(SupportedHosts))
	}
	seen := make(map[string]bool, len(SupportedHosts))
	for _, h := range SupportedHosts {
		if seen[h] {
			t.Fatalf("duplicate host %q", h)
		}
		seen[h] = true
	}
}