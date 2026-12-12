package hostconfig

import (
	"os"

	"golang.org/x/sys/unix"
)

func publishNew(dir *os.Root, from, to string) error {
	file, err := dir.Open(".")
	if err != nil {
		return err
	}
	defer file.Close()
	fd := int(file.Fd())
	return unix.Renameat2(fd, from, fd, to, unix.RENAME_NOREPLACE)
}
