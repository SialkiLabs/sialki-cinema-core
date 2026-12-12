package hostconfig_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sialki-labs/sialki-cinema-core/go/internal/hostconfig"
)

func TestDarwinRefusesWritableACLs(t *testing.T) {
	for _, target := range []string{"ancestor", "directory", "settings"} {
		t.Run(target, func(t *testing.T) {
			options := testOptions(t, "claude-code")
			options.ConfigPath = filepath.Join(filepath.Dir(options.ConfigPath), "nested", "config")
			requireConfig(t, options, true)
			before := readBytes(t, options.ConfigPath)
			dir := filepath.Dir(options.ConfigPath)
			path, right, refusal := options.ConfigPath, "write,delete", "permits modification"
			if target == "directory" {
				path, right, refusal = dir, "delete_child", "permits other users to replace"
			}
			if target == "ancestor" {
				path, right, refusal = filepath.Dir(dir), "delete_child", "permits other users to replace"
			}
			addDarwinACL(t, path, right)
			if _, err := hostconfig.Configure(options); err == nil || !strings.Contains(err.Error(), refusal) {
				t.Fatalf("writable ACL refusal = %v", err)
			}
			if !bytes.Equal(before, readBytes(t, options.ConfigPath)) {
				t.Fatal("configuration changed after ACL refusal")
			}
		})
	}
}

func TestDarwinRefusesBackupWithInheritedACL(t *testing.T) {
	for _, ace := range []string{"allow read", "deny execute"} {
		t.Run(ace, func(t *testing.T) {
			refuseInheritedACL(t, ace)
		})
	}
}

func refuseInheritedACL(t *testing.T, ace string) {
	t.Helper()
	options := testOptions(t, "claude-code")
	requireConfig(t, options, true)
	before := readBytes(t, options.ConfigPath)
	dir := filepath.Dir(options.ConfigPath)
	add := exec.CommandContext(t.Context(), "/bin/chmod", "+a", "everyone "+ace+",file_inherit,only_inherit", dir)
	if output, err := add.CombinedOutput(); err != nil {
		t.Fatalf("add fixture ACL: %v\n%s", err, output)
	}

	options.Backup = true
	options.Transport, options.HTTP = "http", "127.0.0.1:4137"
	options.DryRun = true
	requireConfig(t, options, true)
	options.DryRun = false
	if _, err := hostconfig.Configure(options); err == nil || !strings.Contains(err.Error(), "unsafe private configuration") {
		t.Fatalf("inherited ACL refusal = %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(options.ConfigPath) {
		t.Fatalf("unexpected files after private write refusal: %v, %v", entries, err)
	}
	if !bytes.Equal(before, readBytes(t, options.ConfigPath)) {
		t.Fatal("configuration changed after backup refusal")
	}
}

func addDarwinACL(t *testing.T, path, rights string) {
	t.Helper()
	add := exec.CommandContext(t.Context(), "/bin/chmod", "+a", "everyone allow "+rights, path)
	if output, err := add.CombinedOutput(); err != nil {
		t.Fatalf("add fixture ACL: %v\n%s", err, output)
	}
}
