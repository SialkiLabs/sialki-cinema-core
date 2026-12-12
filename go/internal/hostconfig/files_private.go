package hostconfig

import (
	"errors"
	"os"
	"path/filepath"
)

var unsafePrivate = errors.New("private file or directory verification failed")

// OpenPrivate pins the parent and checks the actual handle before any IO.
// Only the ledger may create a missing file.
func OpenPrivate(path, workspace string, ledger bool) (*os.File, error) {
	if _, _, err := pathParts(path); err != nil || filepath.Clean(path) != path {
		return nil, unsafePrivate
	}
	dir, ids, _, err := walkChecked(filepath.Dir(path), false, false, true)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	if ledger && !privateDirectory(dir, ids[len(ids)-1]) {
		return nil, unsafePrivate
	}
	if workspace != "" {
		root, err := os.Stat(workspace)
		if err != nil || !root.IsDir() {
			return nil, unsafePrivate
		}
		for _, id := range ids {
			if os.SameFile(id, root) {
				return nil, unsafePrivate
			}
		}
	}
	name := filepath.Base(path)
	prior, err := dir.Lstat(name)
	create := ledger && errors.Is(err, os.ErrNotExist)
	if !create && (err != nil || redirected(prior) || !prior.Mode().IsRegular()) {
		return nil, unsafePrivate
	}
	var f *os.File
	if ledger {
		f, err = openLedger(dir, name, create)
	} else {
		f, err = openConfig(dir, name)
	}
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || (!create && !os.SameFile(prior, info)) || !regularConfig(f, info) || !privateFile(f, info) {
		_ = f.Close()
		return nil, unsafePrivate
	}
	return f, nil
}
