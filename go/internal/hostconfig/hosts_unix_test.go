//go:build linux || darwin

package hostconfig_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sialki-labs/sialki-cinema-core/go/internal/hostconfig"
)

func TestRefuseUnsafeUnixLocationAncestors(t *testing.T) {
	options := testOptions(t, "claude-code")
	parent := filepath.Join(filepath.Dir(options.Root), "writable")
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(parent, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0o777); err != nil {
		t.Fatal(err)
	}
	workspace := options
	workspace.Root = filepath.Join(parent, "future")
	if _, err := hostconfig.Configure(workspace); err == nil || !strings.Contains(err.Error(), "verify workspace") {
		t.Fatalf("workspace ancestor refusal = %v", err)
	}
	candidate := options
	candidate.StateDir = state
	if _, err := hostconfig.Configure(candidate); err == nil || !strings.Contains(err.Error(), "verify state directory") {
		t.Fatalf("state ancestor refusal = %v", err)
	}
	if err := os.Chmod(options.StateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := hostconfig.Configure(options); err == nil || !strings.Contains(err.Error(), "permissions must be private") {
		t.Fatalf("public state directory refusal = %v", err)
	}
}
