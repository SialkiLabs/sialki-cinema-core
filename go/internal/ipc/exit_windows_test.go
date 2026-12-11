package ipc

import (
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

func trackProcessExit(t *testing.T, pid int) (func() bool, func()) {
	t.Helper()
	handle, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		t.Fatal(err)
	}
	return func() bool {
		result, err := windows.WaitForSingleObject(handle, 0)
		return err == nil && result == windows.WAIT_OBJECT_0
	}, func() { _ = windows.CloseHandle(handle) }
}

func holdLedgerWrite(t *testing.T, path string) func() {
	t.Helper()
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	// SQLite's WAL writer owns the first lock byte in the shared memory file.
	lock := windows.Overlapped{Offset: 120}
	if err := windows.LockFileEx(windows.Handle(file.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &lock); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	return func() { _ = file.Close() }
}
