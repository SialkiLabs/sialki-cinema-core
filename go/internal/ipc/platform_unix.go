//go:build unix

package ipc

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const socketName = "kernel.sock"

func newEndpoint() (string, func(), error) {
	dir, err := os.MkdirTemp("", "sialki-ipc-")
	if err != nil {
		return "", nil, err
	}
	if len(filepath.Join(dir, socketName)) >= 104 {
		_ = os.Remove(dir)
		dir, err = os.MkdirTemp("/tmp", "sialki-ipc-")
		if err != nil {
			return "", nil, err
		}
	}
	endpoint := filepath.Join(dir, socketName)
	return endpoint, func() {
		_ = os.Remove(endpoint)
		_ = os.Remove(dir)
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

func bindChild(_ *exec.Cmd) (func() error, error) {
	return nil, nil
}

func createPrivateFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
}

func openPrivateFile(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var stat unix.Stat_t
	err = unix.Fstat(fd, &stat)
	if err == nil && (stat.Mode&unix.S_IFMT != unix.S_IFREG ||
		stat.Mode&0077 != 0 || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1) {
		err = errors.New("private IPC file must be a regular file accessible only to its owner")
	}
	if err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}
