package hostconfig

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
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
func walkDirectory(path string, create, forConfig bool) (*os.Root, error) {
	base, parts, err := pathParts(path)
	if err != nil {
		return nil, err
	}
	dir, err := os.OpenRoot(base)
	if err != nil {
		return nil, err
	}
	for index, part := range parts {
		child, err := stepDirectory(dir, part, create, forConfig, index == len(parts)-1)
		_ = dir.Close()
		if err != nil {
			return nil, err
		}
		dir = child
	}
	return dir, nil
}

func stepDirectory(dir *os.Root, part string, create, forConfig, final bool) (*os.Root, error) {
	info, err := dir.Lstat(part)
	if create && errors.Is(err, os.ErrNotExist) {
		if err := dir.Mkdir(part, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		info, err = dir.Lstat(part)
	}
	if err != nil {
		return nil, err
	}
	if redirected(info) || !info.IsDir() {
		return nil, errors.New("path contains a link or a non directory component")
	}
	child, err := dir.OpenRoot(part)
	if err != nil {
		return nil, err
	}
	opened, err := child.Stat(".")
	if err == nil && os.SameFile(info, opened) && !redirected(opened) {
		if forConfig && !trustedDirectory(child, opened, final) {
			_ = child.Close()
			return nil, errors.New("configuration directory permits other users to replace its contents")
		}
		return child, nil
	}
	_ = child.Close()
	return nil, errors.New("configuration directory changed while opening it")
}

func verifyLocation(path string) error {
	dir, err := walkDirectory(path, false, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return dir.Close()
}

func locationWithin(root, path string) (bool, error) {
	origin, err := os.Stat(root)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for {
		info, err := os.Stat(path)
		if err == nil && os.SameFile(origin, info) {
			return true, nil
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
		parent := filepath.Dir(path)
		if parent == path {
			return false, nil
		}
		path = parent
	}
}

func updateFile(host, path string, conn connection, options Options, write bool) (Result, error) {
	result := Result{Host: host, Path: path}
	if _, _, err := pathParts(path); err != nil {
		return result, err
	}
	dir, err := walkDirectory(filepath.Dir(path), write && !options.Remove, true)
	if errors.Is(err, os.ErrNotExist) {
		result.Changed = !options.Remove
		return result, nil
	}
	if err != nil {
		return result, err
	}
	defer dir.Close()
	if write {
		unlock, err := lockDirectory(dir)
		if err != nil {
			return result, err
		}
		defer unlock()
	}
	name := filepath.Base(path)
	before, original, err := readConfig(dir, name)
	if err != nil {
		return result, err
	}
	if original == nil && options.Remove {
		return result, nil
	}
	after, err := editConfig(host, before, original != nil, conn, options.Remove)
	if err != nil {
		return result, err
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
	if len(after) > maxConfigSize {
		return "", errors.New("updated configuration would exceed 4 MiB")
	}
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
