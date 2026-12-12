// Package hostconfig installs the cinema entry in local MCP host settings.
package hostconfig

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const (
	ServerName      = "sialki-cinema"
	ProtocolVersion = "2026-07-28"
)

var SupportedHosts = []string{
	"claude-code",
	"claude-desktop",
	"codex-cli",
	"deepseek-harness",
	"opencode",
	"cursor",
	"windsurf",
	"qoder",
}

type Options struct {
	Host, Root, StateDir, Kernel, Gateway string
	Transport, HTTP, ConfigPath           string
	DryRun, Remove, Backup                bool
}

type Result struct {
	Host, Path, Backup string
	Changed            bool
}

type connection struct {
	command string
	args    []string
	url     string
}

// LoopbackAddress accepts only a literal IPv4 loopback address and a usable port.
func LoopbackAddress(address string) (string, error) {
	host, port, err := net.SplitHostPort(address)
	number, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || host != "127.0.0.1" || portErr != nil || number == 0 ||
		strings.IndexFunc(port, func(c rune) bool { return c < '0' || c > '9' }) >= 0 {
		return "", errors.New("HTTP requires 127.0.0.1 and a port from 1 to 65535")
	}
	return net.JoinHostPort(host, strconv.FormatUint(number, 10)), nil
}

func absolutePath(option, path string) (string, error) {
	if !filepath.IsAbs(path) || strings.ContainsAny(path, "\x00\r\n") {
		return "", fmt.Errorf("%s requires an absolute path", option)
	}
	return filepath.Clean(path), nil
}

func settings(options Options) (connection, error) {
	conn := connection{command: options.Gateway, args: LaunchArgs(options)}
	if options.Transport == "http" {
		if options.Remove && options.HTTP == "" {
			return connection{}, nil
		}
		address, err := LoopbackAddress(options.HTTP)
		if err != nil {
			return connection{}, err
		}
		conn.url = "http://" + address + "/mcp"
		return conn, nil
	}
	if options.Transport != "stdio" {
		return connection{}, errors.New("--transport must be stdio or http")
	}
	if options.HTTP != "" {
		return connection{}, errors.New("--http requires --transport http")
	}
	return conn, nil
}

// LaunchArgs is shared by the host entry and the printed HTTP launch command.
func LaunchArgs(options Options) []string {
	return []string{"--kernel", options.Kernel, "--root", options.Root, "--state-dir", options.StateDir}
}

func validatePaths(options *Options) error {
	var err error
	if options.Root != "" || !options.Remove {
		options.Root, err = absolutePath("--root", options.Root)
		if err != nil {
			return err
		}
		if err := verifyLocation(options.Root); err != nil {
			return fmt.Errorf("verify workspace: %w", err)
		}
	}
	if options.StateDir != "" || !options.Remove {
		options.StateDir, err = absolutePath("--state-dir", options.StateDir)
		if err != nil {
			return err
		}
		if options.Root != "" {
			if relative, err := filepath.Rel(options.Root, options.StateDir); err == nil && filepath.IsLocal(relative) {
				return errors.New("--state-dir must be outside --root")
			}
		}
		if err := verifyLocation(options.StateDir); err != nil {
			return fmt.Errorf("verify state directory: %w", err)
		}
		if options.Root != "" {
			inside, err := locationWithin(options.Root, options.StateDir)
			if err != nil {
				return fmt.Errorf("verify state directory separation: %w", err)
			}
			if inside {
				return errors.New("--state-dir must be outside --root")
			}
		}
	}
	if options.Remove {
		return nil
	}
	options.Gateway, err = absolutePath("--gateway", options.Gateway)
	if err != nil {
		return err
	}
	options.Kernel, err = absolutePath("--kernel", options.Kernel)
	return err
}

// Configure validates every selected settings file before it changes any of them.
// Each individual update is atomic and safe to retry.
func Configure(options Options) ([]Result, error) {
	if err := validatePaths(&options); err != nil {
		return nil, err
	}
	conn, err := settings(options)
	if err != nil {
		return nil, err
	}
	hosts := SupportedHosts
	if options.Host != "all" {
		if !slices.Contains(SupportedHosts, options.Host) {
			return nil, fmt.Errorf("unknown host %q", options.Host)
		}
		hosts = []string{options.Host}
	} else if options.ConfigPath != "" {
		return nil, errors.New("--config-path requires one host")
	}

	results := make([]Result, 0, len(hosts))
	for _, host := range hosts {
		path, err := configPath(host, options)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", host, err)
		}
		if slices.ContainsFunc(results, func(result Result) bool { return samePath(result.Path, path) }) {
			return nil, errors.New("selected hosts resolve to the same settings file")
		}
		result, err := updateFile(host, path, conn, options, false)
		if err != nil {
			return nil, fmt.Errorf("%s (%s): %w", host, path, err)
		}
		results = append(results, result)
	}
	if options.DryRun {
		return results, nil
	}
	for i, result := range results {
		updated, err := updateFile(result.Host, result.Path, conn, options, true)
		if err != nil {
			return results[:i], fmt.Errorf("%s (%s): %w", result.Host, result.Path, err)
		}
		results[i] = updated
	}
	return results, nil
}

func configPath(host string, options Options) (string, error) {
	if options.ConfigPath != "" {
		return absolutePath("--config-path", options.ConfigPath)
	}
	if options.Root == "" && (host == "claude-code" || host == "cursor" || host == "opencode") {
		return "", errors.New("--root is required for project settings")
	}
	switch host {
	case "claude-code":
		return filepath.Join(options.Root, ".mcp.json"), nil
	case "cursor":
		return filepath.Join(options.Root, ".cursor", "mcp.json"), nil
	case "opencode":
		for _, name := range []string{"opencode.jsonc", "opencode.json"} {
			path := filepath.Join(options.Root, name)
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				return path, err
			}
		}
		return filepath.Join(options.Root, "opencode.jsonc"), nil
	case "claude-desktop":
		base, err := os.UserConfigDir()
		return filepath.Join(base, "Claude", "claude_desktop_config.json"), err
	}

	var dir, relative string
	switch host {
	case "codex-cli":
		dir, relative = os.Getenv("CODEX_HOME"), filepath.Join(".codex", "config.toml")
	case "deepseek-harness":
		dir, relative = os.Getenv("DSH_HOME"), filepath.Join(".dsh", "cordis.patch.yml")
	case "windsurf":
		relative = filepath.Join(".codeium", "windsurf", "mcp_config.json")
	case "qoder":
		relative = filepath.Join(".qoder", "settings.json")
	}
	if dir != "" {
		return absolutePath("host settings directory", filepath.Join(dir, filepath.Base(relative)))
	}
	home, err := os.UserHomeDir()
	return filepath.Join(home, relative), err
}
