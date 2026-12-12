package hostconfig

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
)

var unsafePrivate = errors.New("private file or directory verification failed")

// OpenPrivate pins the parent and checks the actual handle before any IO.
// Only the ledger may create a missing file.
func OpenPrivate(path, workspace string, ledger bool) (*os.File, error) {
	f, _, err := openPrivate(path, workspace, ledger)
	return f, err
}

// OpenPrivateLedger reports creation only after an exclusive create succeeds.
func OpenPrivateLedger(path string) (*os.File, bool, error) {
	return openPrivate(path, "", true)
}

func openPrivate(path, workspace string, ledger bool) (*os.File, bool, error) {
	if _, _, err := pathParts(path); err != nil || filepath.Clean(path) != path {
		return nil, false, unsafePrivate
	}
	dir, ids, _, err := walkChecked(filepath.Dir(path), false, false, true)
	if err != nil {
		return nil, false, err
	}
	defer dir.Close()
	if (ledger || runtime.GOOS != "windows") && !privateDirectory(dir, ids[len(ids)-1]) {
		return nil, false, unsafePrivate
	}
	if workspace != "" {
		root, err := os.Stat(workspace)
		if err != nil || !root.IsDir() {
			return nil, false, unsafePrivate
		}
		for _, id := range ids {
			if os.SameFile(id, root) {
				return nil, false, unsafePrivate
			}
		}
	}
	name := filepath.Base(path)
	prior, err := dir.Lstat(name)
	create := ledger && errors.Is(err, os.ErrNotExist)
	if !create && (err != nil || redirected(prior) || !prior.Mode().IsRegular()) {
		return nil, false, unsafePrivate
	}
	var f *os.File
	if ledger {
		f, err = openLedger(dir, name, create)
	} else {
		f, err = openConfig(dir, name)
	}
	if err != nil {
		return nil, false, err
	}
	info, err := f.Stat()
	if err != nil || (!create && !os.SameFile(prior, info)) || !regularConfig(f, info) || !privateFile(f, info) {
		_ = f.Close()
		return nil, false, unsafePrivate
	}
	return f, create, nil
}
