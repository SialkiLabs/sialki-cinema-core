//go:build linux || darwin

package ipc

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func trackProcessExit(t *testing.T, pid int) (func() bool, func()) {
	t.Helper()
	if err := unix.Kill(pid, 0); err != nil {
		t.Fatal(err)
	}
	return func() bool {
		if errors.Is(unix.Kill(pid, 0), unix.ESRCH) {
			return true
		}
		if runtime.GOOS == "linux" {
			raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
			if err == nil {
				i := strings.LastIndexByte(string(raw), ')')
				return i >= 0 && len(raw) > i+2 && raw[i+2] == 'Z'
			}
		}
		return false
	}, func() {}
}

func holdLedgerWrite(t *testing.T, path string) func() {
	t.Helper()
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	// SQLite's WAL writer owns the first lock byte in the shared memory file.
	lock := unix.Flock_t{Type: unix.F_WRLCK, Whence: 0, Start: 120, Len: 1}
	if err := unix.FcntlFlock(file.Fd(), unix.F_SETLK, &lock); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	return func() { _ = file.Close() }
}
