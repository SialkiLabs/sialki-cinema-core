package hostconfig

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
)

type privateFailure struct{ reason string }

func (privateFailure) Error() string { return "private file or directory verification failed" }

// PrivateFailureReason is for internal diagnostics only. No paths, ACLs or system errors escape.
func PrivateFailureReason(err error) string {
	var failure privateFailure
	if errors.As(err, &failure) {
		return failure.reason
	}
	return ""
}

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
		return nil, false, privateFailure{"PATH"}
	}
	dir, ids, _, err := walkChecked(filepath.Dir(path), false, false, true)
	if err != nil {
		return nil, false, privateFailure{"ANCESTOR"}
	}
	defer dir.Close()
	if (ledger || runtime.GOOS != "windows") && !privateDirectory(dir, ids[len(ids)-1]) {
		return nil, false, privateFailure{"DIRECTORY_PRIVACY"}
	}
	if workspace != "" {
		root, err := os.Stat(workspace)
		if err != nil || !root.IsDir() {
			return nil, false, privateFailure{"WORKSPACE_STAT"}
		}
		for _, id := range ids {
			if os.SameFile(id, root) {
				return nil, false, privateFailure{"WORKSPACE_OVERLAP"}
			}
		}
	}
	name := filepath.Base(path)
	prior, err := dir.Lstat(name)
	create := ledger && errors.Is(err, os.ErrNotExist)
	if !create {
		if err != nil {
			return nil, false, privateFailure{"LOOKUP"}
		}
		if redirected(prior) || !prior.Mode().IsRegular() {
			return nil, false, privateFailure{"ENTRY_TYPE"}
		}
	}
	var f *os.File
	if ledger {
		f, err = openLedger(dir, name, create)
	} else {
		f, err = openConfig(dir, name)
	}
	if err != nil {
		return nil, false, privateFailure{"OPEN"}
	}
	info, err := f.Stat()
	var reason string
	switch {
	case err != nil:
		reason = "HANDLE_STAT"
	case !create && !os.SameFile(prior, info):
		reason = "IDENTITY"
	default:
		reason = privateHandleReason(f, info)
	}
	if reason != "" {
		_ = f.Close()
		return nil, false, privateFailure{reason}
	}
	return f, create, nil
}
