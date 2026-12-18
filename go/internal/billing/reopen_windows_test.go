package billing

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/sialki-labs/sialki-cinema-core/go/internal/hostconfig"
)

func TestLifecycleWindowsReopen(t *testing.T) {
	path := filepath.Join(privateDir(t), "db")
	for i := 0; i < 32; i++ {
		s, err := Open(path, Config{Business: "bus", Secret: encoded(key)})
		if err != nil {
			t.Fatalf("reopen %d %s %v", i, hostconfig.PrivateFailureReason(err), err)
		}
		if i > 0 && !s.Active("sub") {
			_ = s.Close()
			t.Fatalf("missing grant at reopen %d", i)
		}
		deliver(t, s, request(strconv.Itoa(i), payload("subscription.active", time.Now(), "sub"), key, 0), 200)
		if err := s.Close(); err != nil {
			t.Fatalf("close %d %v", i, err)
		}
	}
	if err := os.Link(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	file, _, err := hostconfig.OpenPrivateLedger(path)
	if err == nil {
		_ = file.Close()
		t.Fatal("accepted a linked ledger")
	}
	if hostconfig.PrivateFailureReason(err) != "LINK_COUNT" || err.Error() != "private file or directory verification failed" {
		t.Fatalf("incorrect privacy diagnostic %q %v", hostconfig.PrivateFailureReason(err), err)
	}
}
