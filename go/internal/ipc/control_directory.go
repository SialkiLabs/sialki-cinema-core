package ipc

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

type controlDirectory struct {
	path  string
	chain []*os.File
}

func openControlDirectory(path string) (*controlDirectory, error) {
	if filepath.Base(path) != "control" {
		return nil, errors.New("credential files must be in the operator control directory")
	}
	chain, err := verifiedDirectoryChain(path)
	if err != nil {
		return nil, err
	}
	return &controlDirectory{path: path, chain: chain}, nil
}

func closeChain(chain []*os.File) {
	for i := len(chain) - 1; i >= 0; i-- {
		_ = chain[i].Close()
	}
}

func (d *controlDirectory) close() {
	closeChain(d.chain)
}

func (d *controlDirectory) directory() *os.File {
	return d.chain[len(d.chain)-1]
}

func (d *controlDirectory) fileName(path string) (string, error) {
	name := filepath.Base(path)
	if filepath.Dir(path) != d.path || name == "." || name == ".." ||
		strings.ContainsAny(name, ":/\\") || strings.TrimRight(name, " .") != name {
		return "", errors.New("credential file must have a simple name inside the operator control directory")
	}
	return name, nil
}

func (d *controlDirectory) verify() error {
	current, err := openControlDirectory(d.path)
	if err != nil {
		return err
	}
	defer current.close()
	before, err := d.directory().Stat()
	if err != nil {
		return err
	}
	after, err := current.directory().Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(before, after) {
		return errors.New("operator control directory was replaced")
	}
	return nil
}

func (d *controlDirectory) create(path string) (*os.File, error) {
	name, err := d.fileName(path)
	if err != nil {
		return nil, err
	}
	if err := d.verify(); err != nil {
		return nil, err
	}
	return createPrivateFile(d.directory(), name)
}

func (d *controlDirectory) open(path string) (*os.File, error) {
	name, err := d.fileName(path)
	if err != nil {
		return nil, err
	}
	return openPrivateFile(d.directory(), name)
}

func (d *controlDirectory) removeSameFile(path string, original os.FileInfo) {
	if original == nil || d.verify() != nil {
		return
	}
	name, err := d.fileName(path)
	if err == nil {
		removePrivateFile(d.directory(), name, original)
	}
}
