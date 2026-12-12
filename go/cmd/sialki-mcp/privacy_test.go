package main

import (
	"strings"
	"testing"
)

func TestSovereignRefusesRelayBeforeReadingFile(t *testing.T) {
	for _, args := range [][]string{{"--cloud-config", "missing"}, {"--privacy-mode", "SOVEREIGN", "--cloud-config", "missing"}} {
		status, err := serve(t.Context(), args)
		if status != 2 || err == nil || !strings.Contains(err.Error(), "SOVEREIGN refuses") {
			t.Fatalf("%d %v", status, err)
		}
	}
}
