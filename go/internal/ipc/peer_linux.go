package ipc

import (
	"unsafe"

	"golang.org/x/sys/unix"
)

func peerIdentity(fd int) (int, uint32, error) {
	cred, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return 0, 0, err
	}
	return int(cred.Pid), cred.Uid, nil
}

func localDirectory(fd int) bool {
	var stat unix.Statfs_t
	if unix.Fstatfs(fd, &stat) != nil {
		return false
	}
	if unsafe.Sizeof(stat.Type) == 4 {
		return localLinuxFilesystem(uint64(uint32(stat.Type)))
	}
	return localLinuxFilesystem(uint64(stat.Type))
}

func localLinuxFilesystem(magic uint64) bool {
	switch magic {
	case 0xef53, // ext2, ext3, ext4
		0x58465342, // XFS
		0x9123683e, // Btrfs
		0xf2f52010, // F2FS
		0x01021994, // tmpfs
		0x2fc12fc1, // ZFS
		0xca451a4e: // bcachefs
		return true
	default:
		return false
	}
}

func privateACL(_ int) bool { return true }
