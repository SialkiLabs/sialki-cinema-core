// sialki configures the cinema gateway for supported MCP hosts.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/sialki-labs/sialki-cinema-core/go/internal/hostconfig"
)

func usage(out io.Writer) {
	fmt.Fprintln(out, "Usage: sialki connect --host <name|all> --root <workspace> --state-dir <path> [options]")
	fmt.Fprintln(out, "Use sialki connect --help for host settings and transport options.")
}

func run(args []string, out, diagnostics io.Writer) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		usage(out)
		return nil
	}
	if args[0] != "connect" {
		usage(diagnostics)
		return errors.New("expected the connect command")
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	var options hostconfig.Options
	flags := flag.NewFlagSet("sialki connect", flag.ContinueOnError)
	flags.SetOutput(diagnostics)
	flags.StringVar(&options.Host, "host", "", "host name or all")
	flags.StringVar(&options.Root, "root", "", "absolute workspace path")
	flags.StringVar(&options.StateDir, "state-dir", "", "absolute operator state path outside the workspace")
	flags.StringVar(&options.Gateway, "gateway", filepath.Join(filepath.Dir(executable), "sialki-mcp"+suffix), "path to sialki-mcp")
	flags.StringVar(&options.Kernel, "kernel", "", "path to sialki-kerneld (defaults to sibling of gateway)")
	flags.StringVar(&options.Transport, "transport", "stdio", "stdio or http")
	flags.StringVar(&options.HTTP, "http", "", "127.0.0.1:port for Streamable HTTP")
	flags.StringVar(&options.ConfigPath, "config-path", "", "absolute settings path for one host")
	flags.BoolVar(&options.DryRun, "dry-run", false, "report the operation without writing")
	flags.BoolVar(&options.Remove, "remove", false, "remove the cinema entry")
	flags.BoolVar(&options.Remove, "uninstall", false, "alias for --remove")
	flags.BoolVar(&options.Backup, "backup", false, "save a private copy of settings before modification")
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if !options.Remove {
		options.Gateway, err = filepath.Abs(options.Gateway)
		if err != nil {
			return err
		}
		if options.Kernel == "" {
			options.Kernel = filepath.Join(filepath.Dir(options.Gateway), "sialki-kerneld"+suffix)
		}
		options.Kernel, err = filepath.Abs(options.Kernel)
		if err != nil {
			return err
		}
	}
	results, configErr := hostconfig.Configure(options)
	for _, result := range results {
		status := "unchanged"
		if result.Changed {
			switch {
			case options.DryRun && options.Remove:
				status = "would remove"
			case options.DryRun:
				status = "would configure"
			case options.Remove:
				status = "removed"
			default:
				status = "configured"
			}
		}
		fmt.Fprintf(out, "%s %s %s\n", status, result.Host, result.Path)
		if result.Backup != "" {
			fmt.Fprintf(out, "backup %s\n", result.Backup)
		}
	}
	if configErr == nil && !options.Remove && options.Transport == "http" {
		address, err := hostconfig.LoopbackAddress(options.HTTP)
		if err != nil {
			return err
		}
		argv := append([]string{options.Gateway, "--http", address}, hostconfig.LaunchArgs(options)...)
		fmt.Fprintln(out, "Start the gateway separately using this executable and argument list.")
		return json.NewEncoder(out).Encode(argv)
	}
	return configErr
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "sialki:", err)
		os.Exit(1)
	}
}
