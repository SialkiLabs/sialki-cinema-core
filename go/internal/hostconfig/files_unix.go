//go:build linux || darwin

package hostconfig

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func localVolume(root string) bool { return root == "/" }
func validName(string) bool        { return true }
func samePath(a, b string) bool    { return a == b }
func redirected(info os.FileInfo) bool {
	return info.Mode()&os.ModeSymlink != 0
}

func trustedDirectory(dir *os.Root, info os.FileInfo, final bool) bool {
	stat := info.Sys().(*syscall.Stat_t)
	if final {
		return stat.Uid == uint32(os.Geteuid()) && info.Mode().Perm()&0o022 == 0 &&
			checkDirectoryACL(dir, false)
	}
	return (stat.Uid == 0 || stat.Uid == uint32(os.Geteuid())) &&
		(info.Mode().Perm()&0o022 == 0 || info.Mode()&os.ModeSticky != 0) &&
		checkDirectoryACL(dir, false)
}

func privateDirectory(dir *os.Root, info os.FileInfo) bool {
	return info.Mode() == os.ModeDir|0o700 && checkDirectoryACL(dir, true)
}

func regularConfig(_ *os.File, info os.FileInfo) bool {
	stat := info.Sys().(*syscall.Stat_t)
	return info.Mode().IsRegular() && stat.Nlink == 1
}

func trustedConfig(file *os.File, info os.FileInfo) bool {
	stat := info.Sys().(*syscall.Stat_t)
	return stat.Uid == uint32(os.Geteuid()) && info.Mode().Perm()&0o022 == 0 &&
		checkFileACL(file, true)
}

func openConfig(dir *os.Root, name string) (*os.File, error) {
	return dir.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
}

func createPrivate(dir *os.Root, name string) (*os.File, error) {
	file, err := dir.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil || !regularConfig(file, info) || !privateFile(file, info) {
		return nil, errors.Join(errors.New("unsafe private configuration mode, owner or ACL"), err,
			file.Close(), dir.Remove(name))
	}
	return file, nil
}

func lockDirectory(dir *os.Root) (func(), error) {
	file, err := dir.Open(".")
	if err != nil {
		return nil, err
	}
	for {
		err = unix.Flock(int(file.Fd()), unix.LOCK_EX)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	return func() { _ = file.Close() }, nil
}

func syncDirectory(dir *os.Root) error {
	file, err := dir.Open(".")
	if err != nil {
		return err
	}
	defer file.Close()
	return file.Sync()
}

func privateFile(f *os.File, info os.FileInfo) bool {
	return info.Mode() == 0o600 && info.Sys().(*syscall.Stat_t).Uid == uint32(os.Geteuid()) && checkFileACL(f, true)
}

func privateHandleReason(f *os.File, info os.FileInfo) string {
	if !regularConfig(f, info) {
		return "HANDLE_TYPE_OR_LINK"
	}
	if !privateFile(f, info) {
		return "FILE_PRIVACY"
	}
	return ""
}
func openLedger(dir *os.Root, name string, create bool) (*os.File, error) {
	flags := os.O_RDWR | unix.O_NOFOLLOW | unix.O_NONBLOCK
	if create {
		flags |= os.O_CREATE | os.O_EXCL
	}
	return dir.OpenFile(name, flags, 0600)
}
func secureParent(_ *os.Root, info os.FileInfo) bool   { return info.Mode().Perm()&0022 == 0 }
func secureVolume(dir *os.Root, info os.FileInfo) bool { return secureParent(dir, info) }
