package cloud

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sialki-labs/sialki-cinema-core/go/internal/hostconfig"
)

func TestInheritedDenyACL(t *testing.T) {
	dir := privateDir(t)
	command(t, "/bin/chmod", "+a", "everyone deny execute,file_inherit,only_inherit", dir)
	path := filepath.Join(dir, "config")
	if err := os.WriteFile(path, []byte(`{"Token":"fixture"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.CommandContext(t.Context(), "/bin/ls", "-le", path).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "inherited") || !strings.Contains(string(out), "deny") {
		t.Fatalf("missing inherited deny fixture: %v %s", err, out)
	}
	db := filepath.Join(dir, "ledger")
	if f, err := hostconfig.OpenPrivate(db, "", true); err == nil {
		f.Close()
		t.Fatal("created ledger with inherited ACL")
	}
	if _, err := os.Lstat(db); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("ledger file left behind", err)
	}
	// Isolate the file check from the directory check.
	command(t, "/bin/chmod", "-N", dir)
	requirePrivateRefusal(t, path)
	command(t, "/bin/chmod", "-N", path)
	if err := ReadConfig(path, "", new(Gateway)); err != nil {
		t.Fatal(err)
	}
}
