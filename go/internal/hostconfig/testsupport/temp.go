// Package testsupport creates isolated fixtures for host configuration tests.
package testsupport

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/sialki-labs/sialki-cinema-core/go/internal/hostconfig"
)

func PrivateTempDir(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "windows" {
		dir, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		return dir
	}

	home, homeErr := os.UserHomeDir()
	var failures []error
	if homeErr != nil {
		failures = append(failures, homeErr)
	}
	for _, base := range []string{os.TempDir(), home} {
		if base == "" {
			continue
		}
		dir, err := createWindowsFixture(t, base)
		if err == nil {
			return dir
		}
		failures = append(failures, fmt.Errorf("%q: %w", base, err))
	}
	t.Fatalf("no private base for host configuration fixtures: %v", errors.Join(failures...))
	return ""
}

func createWindowsFixture(t *testing.T, base string) (string, error) {
	t.Helper()
	base, err := filepath.EvalSymlinks(base)
	if err != nil {
		return "", err
	}
	if err := checkPrivateDirectory(base); err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(base, "sialki-hostconfig-")
	if err != nil {
		return "", err
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	return dir, checkPrivateDirectory(dir)
}

// Dry run checks the directory and all ancestors with the production policy.
func checkPrivateDirectory(dir string) error {
	probe := "sialki-fixture-" + rand.Text()
	_, err := hostconfig.Configure(hostconfig.Options{
		Host:       "claude-code",
		Root:       dir,
		StateDir:   filepath.Join(filepath.Dir(dir), probe),
		Gateway:    filepath.Join(dir, "sialki-mcp.exe"),
		Kernel:     filepath.Join(dir, "sialki-kerneld.exe"),
		ConfigPath: filepath.Join(dir, probe+".json"),
		Transport:  "stdio",
		DryRun:     true,
	})
	return err
}
