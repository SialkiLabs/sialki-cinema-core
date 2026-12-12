package hostconfig

import (
	"os"

	"golang.org/x/sys/unix"
)

// On Linux the ACL mask is covered by the POSIX group mode bits.
func checkDirectoryACL(*os.Root, bool) bool { return true }
func checkFileACL(*os.File, bool) bool      { return true }

func publishNew(dir *os.Root, from, to string) error {
	file, err := dir.Open(".")
	if err != nil {
		return err
	}
	defer file.Close()
	fd := int(file.Fd())
	return unix.Renameat2(fd, from, fd, to, unix.RENAME_NOREPLACE)
}
