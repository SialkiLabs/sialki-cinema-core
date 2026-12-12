package hostconfig

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"unicode/utf8"
)

const maxConfigSize = 4 << 20

func pathParts(path string) (string, []string, error) {
	volume := filepath.VolumeName(path)
	root := volume + string(filepath.Separator)
	path, ok := strings.CutPrefix(path, root)
	if !ok || !localVolume(root) {
		return "", nil, errors.New("settings require an absolute local path")
	}
	if path == "" {
		return root, nil, nil
	}
	parts := strings.Split(path, string(filepath.Separator))
	for _, name := range parts {
		if !filepath.IsLocal(name) || name == "." || !validName(name) {
			return "", nil, errors.New("invalid path component")
		}
	}
	return root, parts, nil
}

// walkDirectory pins each component before moving to the next one.
// A missing suffix is returned only after every existing directory was checked.
func walkDirectory(path string, create, allowMissing bool) (*os.Root, []os.FileInfo, []string, error) {
	return walkChecked(path, create, allowMissing, false)
}
func walkChecked(path string, create, allowMissing, strict bool) (*os.Root, []os.FileInfo, []string, error) {
	base, parts, err := pathParts(path)
	if err != nil {
		return nil, nil, nil, err
	}
	dir, err := os.OpenRoot(base)
	if err != nil {
		return nil, nil, nil, err
	}
	root, err := dir.Stat(".")
	if err != nil || redirected(root) || !trustedDirectory(dir, root, len(parts) == 0) || strict && !secureVolume(dir, root) {
		_ = dir.Close()
		return nil, nil, nil, errors.New("volume root permissions could not be verified")
	}
	identities := []os.FileInfo{root}
	for index, part := range parts {
		child, info, err := stepDirectory(dir, part, create, index == len(parts)-1, strict)
		if allowMissing && errors.Is(err, os.ErrNotExist) {
			return dir, identities, parts[index:], nil
		}
		_ = dir.Close()
		if err != nil {
			return nil, nil, nil, err
		}
		dir = child
		identities = append(identities, info)
	}
	return dir, identities, nil, nil
}

func stepDirectory(dir *os.Root, part string, create, final, strict bool) (*os.Root, os.FileInfo, error) {
	info, err := dir.Lstat(part)
	if create && errors.Is(err, os.ErrNotExist) {
		if err := dir.Mkdir(part, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, nil, err
		}
		info, err = dir.Lstat(part)
	}
	if err != nil {
		return nil, nil, err
	}
	if redirected(info) || !info.IsDir() {
		return nil, nil, errors.New("path contains a link or a non directory component")
	}
	child, err := dir.OpenRoot(part)
	if err != nil {
		return nil, nil, fmt.Errorf("open existing directory %q: %v", part, err)
	}
	opened, err := child.Stat(".")
	if err == nil && os.SameFile(info, opened) && !redirected(opened) {
		if !trustedDirectory(child, opened, final) || strict && !secureParent(child, opened) {
			_ = child.Close()
			return nil, nil, errors.New("configuration directory permits other users to replace its contents")
		}
		return child, opened, nil
	}
	_ = child.Close()
	return nil, nil, errors.New("configuration directory changed while opening it")
}

type directoryLocation struct {
	prefixes []os.FileInfo
	parts    []string
}

func verifyLocation(path string, private bool) (directoryLocation, error) {
	dir, prefixes, _, err := walkDirectory(path, false, !private)
	if err != nil {
		return directoryLocation{}, err
	}
	defer dir.Close()
	if private && !privateDirectory(dir, prefixes[len(prefixes)-1]) {
		return directoryLocation{}, errors.New("state directory permissions must be private")
	}
	_, parts, _ := pathParts(path)
	return directoryLocation{prefixes, parts}, nil
}

// SuffixesOverlap compares components below the same verified directory.
// Either suffix may end first when the workspace does not yet exist.
func SuffixesOverlap(a, b []string, foldCase bool) bool {
	n := min(len(a), len(b))
	if foldCase {
		return slices.EqualFunc(a[:n], b[:n], strings.EqualFold)
	}
	return slices.Equal(a[:n], b[:n])
}

func locationsOverlap(root, path directoryLocation) bool {
	index := len(root.prefixes) - 1
	tail := root.parts[index:]
	for n, prefix := range path.prefixes {
		if os.SameFile(root.prefixes[index], prefix) &&
			SuffixesOverlap(tail, path.parts[n:], runtime.GOOS == "darwin" || runtime.GOOS == "windows") {
			return true
		}
	}
	return false
}

func updateFile(host, path string, conn connection, options Options, write bool) (Result, error) {
	result := Result{Host: host, Path: path}
	if _, _, err := pathParts(path); err != nil {
		return result, err
	}
	create := write && !options.Remove
	dir, _, missing, err := walkDirectory(filepath.Dir(path), create, !create)
	if err != nil {
		return result, err
	}
	defer dir.Close()
	if len(missing) != 0 && options.Remove {
		return result, nil
	}
	if write {
		unlock, err := lockDirectory(dir)
		if err != nil {
			return result, err
		}
		defer unlock()
	}
	name := filepath.Base(path)
	var before []byte
	var original os.FileInfo
	if len(missing) == 0 {
		before, original, err = readConfig(dir, name)
		if err != nil {
			return result, err
		}
	}
	if original == nil && options.Remove {
		return result, nil
	}
	after, err := editConfig(host, before, original != nil, conn, options.Remove)
	if err != nil {
		return result, err
	}
	if len(after) > maxConfigSize {
		return result, errors.New("updated configuration would exceed 4 MiB")
	}
	result.Changed = !bytes.Equal(before, after)
	if !write || !result.Changed {
		return result, nil
	}
	backup, err := replaceConfig(dir, name, before, after, original, options.Backup)
	if backup != "" {
		result.Backup = filepath.Join(filepath.Dir(path), backup)
	}
	return result, err
}

func readConfig(dir *os.Root, name string) ([]byte, os.FileInfo, error) {
	info, err := dir.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if redirected(info) || !info.Mode().IsRegular() {
		return nil, nil, errors.New("existing configuration must be a regular file without links")
	}
	file, err := openConfig(dir, name)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, nil, err
	}
	if redirected(opened) || !os.SameFile(info, opened) || !regularConfig(file, opened) {
		return nil, nil, errors.New("configuration changed while opening it or has multiple links")
	}
	if !trustedConfig(file, opened) {
		return nil, nil, errors.New("existing configuration permits modification by other users")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxConfigSize+1))
	if err != nil {
		return nil, nil, err
	}
	if len(data) > maxConfigSize || !utf8.Valid(data) {
		return nil, nil, errors.New("existing configuration must be UTF-8 and at most 4 MiB")
	}
	return data, opened, nil
}

func replaceConfig(dir *os.Root, name string, before, after []byte, original os.FileInfo, saveBackup bool) (string, error) {
	temp, err := writePrivate(dir, ".sialki-"+rand.Text()+".tmp", after)
	if err != nil {
		return "", err
	}
	defer dir.Remove(temp)
	check, current, err := readConfig(dir, name)
	if err != nil {
		return "", err
	}
	if original == nil && current == nil {
		if err := publishNew(dir, temp, name); err != nil {
			return "", fmt.Errorf("publish new configuration: %w", err)
		}
		return "", syncDirectory(dir)
	}
	if original == nil || current == nil || !os.SameFile(original, current) || !bytes.Equal(before, check) {
		return "", errors.New("configuration changed during update")
	}
	var backup string
	if saveBackup {
		backup, err = writePrivate(dir, name+".sialki-"+rand.Text()+".bak", before)
		if err != nil {
			return "", fmt.Errorf("write configuration backup: %w", err)
		}
	}
	if err := dir.Rename(temp, name); err != nil {
		return backup, fmt.Errorf("replace configuration: %w", err)
	}
	return backup, syncDirectory(dir)
}

func writePrivate(dir *os.Root, name string, data []byte) (string, error) {
	file, err := createPrivate(dir, name)
	if err != nil {
		return "", err
	}
	_, writeErr := file.Write(data)
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return "", errors.Join(err, dir.Remove(name))
	}
	return name, nil
}
