package ipc

import (
	"encoding/binary"
	"unsafe"

	"golang.org/x/sys/unix"
)

func peerIdentity(fd int) (int, uint32, error) {
	cred, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return 0, 0, err
	}
	pid, err := unix.GetsockoptInt(fd, unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	return pid, cred.Uid, err
}

func localDirectory(fd int) bool {
	var stat unix.Statfs_t
	return unix.Fstatfs(fd, &stat) == nil && stat.Flags&unix.MNT_LOCAL != 0
}

func privateACL(fd int) bool {
	const headerSize, aceSize = 44, 24
	attr := unix.Attrlist{Bitmapcount: 5, Commonattr: unix.ATTR_CMN_EXTENDED_SECURITY}
	var raw [12 + headerSize + 128*aceSize]byte
	_, _, err := unix.Syscall6(unix.SYS_FGETATTRLIST, uintptr(fd), uintptr(unsafe.Pointer(&attr)),
		uintptr(unsafe.Pointer(&raw[0])), uintptr(len(raw)), 0, 0)
	if err != 0 {
		return false
	}
	size := int(binary.NativeEndian.Uint32(raw[8:12]))
	if size == 0 {
		return true
	}
	start := 4 + int(binary.NativeEndian.Uint32(raw[4:8]))
	if size < headerSize || start < 12 || start+size > len(raw) ||
		start+size > int(binary.NativeEndian.Uint32(raw[:4])) {
		return false
	}
	data := raw[start : start+size]
	count := binary.NativeEndian.Uint32(data[36:40])
	if binary.NativeEndian.Uint32(data[:4]) != 0x012cc16d {
		return false
	}
	if count == ^uint32(0) {
		return true
	}
	if count > 128 || len(data) != headerSize+int(count)*aceSize {
		return false
	}
	for offset := headerSize; offset < len(data); offset += aceSize {
		flags := binary.NativeEndian.Uint32(data[offset+16 : offset+20])
		if flags&0x100 == 0 && flags&0xf != 2 {
			return false
		}
	}
	return true
}
