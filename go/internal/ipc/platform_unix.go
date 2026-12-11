//go:build linux || darwin

package ipc

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const socketName = "kernel.sock"

func newEndpoint() (string, func(), error) {
	parent, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		return "", nil, err
	}
	if len(filepath.Join(parent, "sialki-ipc-0000000000", socketName)) >= 104 {
		parent, err = filepath.EvalSymlinks("/tmp")
		if err != nil {
			return "", nil, err
		}
	}
	dir, err := os.MkdirTemp(parent, "sialki-ipc-")
	if err != nil {
		return "", nil, err
	}
	chain, err := openUnixDirectoryChain(dir, 1)
	if err != nil {
		_ = os.Remove(dir)
		return "", nil, err
	}
	endpoint := filepath.Join(dir, socketName)
	return endpoint, func() {
		defer closeChain(chain)
		current, err := openUnixDirectoryChain(dir, 1)
		if err != nil {
			return
		}
		defer closeChain(current)
		held := chain[len(chain)-1]
		before, beforeErr := held.Stat()
		after, afterErr := current[len(current)-1].Stat()
		if beforeErr != nil || afterErr != nil || !os.SameFile(before, after) {
			return
		}
		var socket unix.Stat_t
		fd := int(held.Fd())
		if unix.Fstatat(fd, socketName, &socket, unix.AT_SYMLINK_NOFOLLOW) == nil &&
			socket.Mode&unix.S_IFMT == unix.S_IFSOCK && socket.Uid == uint32(os.Geteuid()) {
			_ = unix.Unlinkat(fd, socketName, 0)
		}
		_ = unix.Unlinkat(int(chain[len(chain)-2].Fd()), filepath.Base(dir), unix.AT_REMOVEDIR)
	}, nil
}

func validEndpoint(endpoint string) bool {
	return filepath.IsAbs(endpoint) && len(endpoint) < 104 &&
		filepath.Clean(endpoint) == endpoint && filepath.Base(endpoint) == socketName &&
		strings.HasPrefix(filepath.Base(filepath.Dir(endpoint)), "sialki-ipc-")
}

func dial(ctx context.Context, endpoint string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "unix", endpoint)
}

func verifyServerPeer(conn net.Conn, pid int) error {
	unixConn, ok := conn.(syscall.Conn)
	if !ok {
		return errors.New("kernel connection has no Unix socket descriptor")
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return err
	}
	var peerErr error
	if err := raw.Control(func(fd uintptr) {
		peerPID, uid, err := peerIdentity(int(fd))
		peerErr = err
		if err == nil && (pid <= 1 || peerPID != pid || uid != uint32(os.Geteuid())) {
			peerErr = errors.New("kernel socket peer does not match the daemon")
		}
	}); err != nil {
		return err
	}
	return peerErr
}

func bindChild(_ *exec.Cmd) (func() error, error) {
	return nil, nil
}

func verifiedDirectoryChain(path string) ([]*os.File, error) {
	return openUnixDirectoryChain(path, 2)
}

func openUnixDirectoryChain(path string, privateDepth int) (chain []*os.File, err error) {
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("control directory must be an absolute, canonical path")
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(parts) < privateDepth {
		return nil, errors.New("control directory requires a private parent")
	}
	root, err := unix.Open("/", flags, 0)
	if err != nil {
		return nil, err
	}
	opened := []*os.File{os.NewFile(uintptr(root), "/")}
	defer func() {
		if err != nil {
			closeChain(opened)
		}
	}()
	for _, name := range parts {
		fd, err := unix.Openat(int(opened[len(opened)-1].Fd()), name, flags, 0)
		if err != nil {
			return nil, err
		}
		opened = append(opened, os.NewFile(uintptr(fd), name))
	}
	uid := uint32(os.Geteuid())
	for i, entry := range opened {
		fd := int(entry.Fd())
		var stat unix.Stat_t
		if err := unix.Fstat(fd, &stat); err != nil {
			return nil, err
		}
		if !privateACL(fd) {
			return nil, errors.New("control directory has an extended access grant")
		}
		if i >= len(opened)-privateDepth {
			if stat.Uid != uid || stat.Mode&0777 != 0700 || !localDirectory(fd) {
				return nil, errors.New("control directory and its parent must be local, owned by the operator and have mode 0700")
			}
		} else if (stat.Uid != 0 && stat.Uid != uid) || (stat.Mode&0022 != 0 && stat.Mode&unix.S_ISVTX == 0) {
			return nil, errors.New("control directory has a replaceable ancestor")
		}
	}
	return opened, nil
}

func createPrivateFile(dir *os.File, name string) (*os.File, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func openPrivateFile(dir *os.File, name string) (*os.File, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var stat unix.Stat_t
	err = unix.Fstat(fd, &stat)
	if err == nil && (stat.Mode&unix.S_IFMT != unix.S_IFREG ||
		stat.Mode&0077 != 0 || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 || !privateACL(fd)) {
		err = errors.New("private IPC file must be a regular file accessible only to its owner")
	}
	if err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func removePrivateFile(dir *os.File, name string, original os.FileInfo) {
	file, err := openPrivateFile(dir, name)
	if err != nil {
		return
	}
	defer file.Close()
	if current, err := file.Stat(); err == nil && os.SameFile(original, current) {
		_ = unix.Unlinkat(int(dir.Fd()), name, 0)
	}
}
