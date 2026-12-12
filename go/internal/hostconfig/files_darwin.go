package hostconfig

import (
	"encoding/binary"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

func checkDirectoryACL(dir *os.Root, private bool) bool {
	file, err := dir.Open(".")
	if err != nil {
		return false
	}
	defer file.Close()
	return checkFileACL(file, private)
}

func checkFileACL(file *os.File, private bool) bool {
	// The Darwin filesec record contains a fixed header and up to 128 ACEs.
	const headerSize, aceSize = 44, 24
	attr := unix.Attrlist{Bitmapcount: 5, Commonattr: unix.ATTR_CMN_EXTENDED_SECURITY}
	var raw [12 + headerSize + 128*aceSize]byte
	_, _, errno := unix.Syscall6(unix.SYS_FGETATTRLIST, file.Fd(), uintptr(unsafe.Pointer(&attr)),
		uintptr(unsafe.Pointer(&raw[0])), uintptr(len(raw)), 0, 0)
	if errno != 0 {
		return false
	}
	total := int(binary.NativeEndian.Uint32(raw[:4]))
	if total < 12 || total > len(raw) {
		return false
	}
	size := int(binary.NativeEndian.Uint32(raw[8:12]))
	if size == 0 {
		return true
	}
	start := 4 + int(binary.NativeEndian.Uint32(raw[4:8]))
	if start < 12 || start > total || size < headerSize || size > total-start {
		return false
	}
	data := raw[start : start+size]
	count := binary.NativeEndian.Uint32(data[36:40])
	if binary.NativeEndian.Uint32(data[:4]) != 0x012cc16d {
		return false
	}
	if count == ^uint32(0) {
		return size == headerSize
	}
	if count > 128 || size != headerSize+int(count)*aceSize {
		return false
	}
	if private {
		return count == 0
	}
	// These XNU vnode rights can mutate data, delete entries, or change security.
	const mutation = (1 << 2) | (1 << 4) | (1 << 5) | (1 << 6) |
		(1 << 8) | (1 << 10) | (1 << 12) | (1 << 13) | (0xf << 21)
	for offset := headerSize; offset < size; offset += aceSize {
		flags := binary.NativeEndian.Uint32(data[offset+16 : offset+20])
		rights := binary.NativeEndian.Uint32(data[offset+20 : offset+24])
		switch flags & 0xf {
		case 1:
			if rights&mutation != 0 {
				return false
			}
		case 2:
		default:
			return false
		}
	}
	return true
}

func publishNew(dir *os.Root, from, to string) error {
	file, err := dir.Open(".")
	if err != nil {
		return err
	}
	defer file.Close()
	fd := int(file.Fd())
	return unix.RenameatxNp(fd, from, fd, to, unix.RENAME_EXCL)
}
