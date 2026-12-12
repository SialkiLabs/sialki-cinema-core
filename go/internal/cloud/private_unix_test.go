//go:build linux || darwin

package cloud

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sialki-labs/sialki-cinema-core/go/internal/hostconfig"
)

func requirePrivateRefusal(t *testing.T, path string) {
	t.Helper()
	var cfg Gateway
	if ReadConfig(path, "", &cfg) == nil || cfg.Token != "" {
		t.Fatal("unsafe configuration read")
	}
	if f, err := hostconfig.OpenPrivate(path, "", true); err == nil {
		f.Close()
		t.Fatal("unsafe ledger opened")
	}
}

func TestExactPrivateModes(t *testing.T) {
	dir := privateDir(t)
	path := filepath.Join(dir, "config")
	if err := os.WriteFile(path, []byte(`{"Token":"fixture"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	check := func(target string, mode os.FileMode) {
		t.Helper()
		if err := os.Chmod(target, mode); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(target)
		if err != nil || info.Mode()&^os.ModeDir != mode {
			t.Fatalf("fixture mode %v not set: %v", mode, err)
		}
		requirePrivateRefusal(t, path)
	}
	check(dir, 0o700|os.ModeSticky)
	check(dir, 0o700|os.ModeSetgid)
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	check(path, 0o600|os.ModeSetuid)
	check(path, 0o600|os.ModeSetgid)
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ReadConfig(path, "", new(Gateway)); err != nil {
		t.Fatal(err)
	}
}
