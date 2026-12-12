package hostconfig_test

import (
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

	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	// Grant Everyone FILE_DELETE_CHILD on the ancestor only.
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;" + user.User.Sid.String() + ")(A;;0x40;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(ancestor, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := hostconfig.Configure(options); err == nil || !strings.Contains(err.Error(), "permits other users to replace its contents") {
		t.Fatalf("writable ancestor refusal = %v", err)
	}
	if _, err := os.Lstat(options.ConfigPath); !os.IsNotExist(err) {
		t.Fatalf("configuration appeared after refusal: %v", err)
	}
}
