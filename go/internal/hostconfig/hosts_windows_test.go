package hostconfig_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sialki-labs/sialki-cinema-core/go/internal/hostconfig"
	"golang.org/x/sys/windows"
)

func TestRefuseWritableWindowsConfigAncestor(t *testing.T) {
	options := testOptions(t, "claude-code")
	ancestor := filepath.Dir(options.ConfigPath)
	parent := filepath.Join(ancestor, "private")
	if err := os.MkdirAll(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	options.ConfigPath = filepath.Join(parent, "config.json")
	options.DryRun = true
	requireConfig(t, options, true)
	options.DryRun = false

	// Grant Everyone FILE_DELETE_CHILD on the ancestor only.
	grantEveryone(t, ancestor, "0x40")
	if _, err := hostconfig.Configure(options); err == nil || !strings.Contains(err.Error(), "permits other users to replace its contents") {
		t.Fatalf("writable ancestor refusal = %v", err)
	}
	if _, err := os.Lstat(options.ConfigPath); !os.IsNotExist(err) {
		t.Fatalf("configuration appeared after refusal: %v", err)
	}
}

func TestRefuseWritableWindowsSettings(t *testing.T) {
	options := testOptions(t, "claude-code")
	requireConfig(t, options, true)
	before := readBytes(t, options.ConfigPath)
	grantEveryone(t, options.ConfigPath, "FW")
	options.Backup = true
	for _, update := range []bool{false, true} {
		if update {
			options.Transport, options.HTTP = "http", "127.0.0.1:4137"
		}
		if _, err := hostconfig.Configure(options); err == nil || !strings.Contains(err.Error(), "permits modification") {
			t.Fatalf("update %t: writable settings refusal = %v", update, err)
		}
		if !bytes.Equal(before, readBytes(t, options.ConfigPath)) {
			t.Fatalf("update %t: writable settings changed", update)
		}
	}
	paths, err := os.ReadDir(filepath.Dir(options.ConfigPath))
	if err != nil || len(paths) != 1 {
		t.Fatalf("unexpected files after refusal: %v, %v", paths, err)
	}
}

func TestRefuseUnsafeWindowsLocationAncestors(t *testing.T) {
	options := testOptions(t, "claude-code")
	parent := filepath.Join(filepath.Dir(options.Root), "writable")
	state := filepath.Join(parent, "state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	grantEveryone(t, parent, "0x40")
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
	grantEveryone(t, options.StateDir, "FR")
	if _, err := hostconfig.Configure(options); err == nil || !strings.Contains(err.Error(), "permissions must be private") {
		t.Fatalf("public state directory refusal = %v", err)
	}
}

func grantEveryone(t *testing.T, path, rights string) {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;" + user.User.Sid.String() + ")(A;;" + rights + ";;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}
