package main

import (
	"debug/buildinfo"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
)

func TestReleaseBinaryDependencies(t *testing.T) {
	gateway, kernel, repo := buildTestProcesses(t)
	connect := connectTestBinary(t, repo)
	if runtime.GOOS == "windows" && os.Getenv("SIALKI_TEST_KERNEL") == "" {
		command := exec.CommandContext(t.Context(), "cargo", "build-kernel-release-windows")
		command.Dir = repo
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("build Windows release kernel: %v\n%s", err, output)
		}
		kernel = filepath.Join(repo, "target", "x86_64-pc-windows-msvc", "release", "sialki-kerneld.exe")
	}
	// The race suite still inspects the pure Go release gateway.
	if release := os.Getenv("SIALKI_TEST_RELEASE_GATEWAY"); release != "" {
		gateway = release
	}
	for _, binary := range []struct {
		name string
		path string
		pure bool
	}{{"sialki-kerneld", kernel, false}, {"sialki-mcp", gateway, true}, {"sialki", connect, true}} {
		t.Run(binary.name, func(t *testing.T) {
			if binary.pure {
				info, err := buildinfo.ReadFile(binary.path)
				if err != nil {
					t.Fatal(err)
				}
				if !slices.Contains(info.Settings, debug.BuildSetting{Key: "CGO_ENABLED", Value: "0"}) {
					t.Fatal("missing CGO_ENABLED=0 in Go build information")
				}
			}
			libs, err := binaryLibraries(binary.path)
			if err != nil {
				t.Fatal(err)
			}
			if runtime.GOOS == "windows" && len(libs) == 0 {
				t.Fatal("no Windows import information")
			}
			for _, lib := range libs {
				if !systemLibrary(lib) {
					t.Errorf("unexpected dynamic library %q", lib)
				}
			}
			t.Logf("dynamic libraries = %v", libs)
		})
	}
}

func binaryLibraries(path string) ([]string, error) {
	switch runtime.GOOS {
	case "windows":
		file, err := pe.Open(path)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		symbols, err := file.ImportedSymbols()
		if err != nil {
			return nil, err
		}
		var libs []string
		for _, symbol := range symbols {
			_, lib, ok := strings.Cut(symbol, ":")
			if !ok || lib == "" {
				return nil, fmt.Errorf("invalid Windows import %q", symbol)
			}
			libs = append(libs, strings.ToLower(lib))
		}
		slices.Sort(libs)
		return slices.Compact(libs), nil
	case "darwin":
		file, err := macho.Open(path)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		return file.ImportedLibraries()
	default:
		file, err := elf.Open(path)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		return file.ImportedLibraries()
	}
}

func systemLibrary(lib string) bool {
	switch runtime.GOOS {
	case "windows":
		return slices.Contains([]string{"advapi32.dll", "api-ms-win-core-synch-l1-2-0.dll", "bcrypt.dll", "bcryptprimitives.dll", "cfgmgr32.dll",
			"crypt32.dll", "dbghelp.dll", "iphlpapi.dll", "kernel32.dll", "ntdll.dll", "ole32.dll",
			"oleaut32.dll", "psapi.dll", "secur32.dll", "shell32.dll", "user32.dll", "userenv.dll", "ws2_32.dll"}, lib)
	case "darwin":
		return strings.HasPrefix(lib, "/usr/lib/") || strings.HasPrefix(lib, "/System/Library/")
	default:
		return slices.Contains([]string{"libc.so.6", "libdl.so.2", "libgcc_s.so.1", "libm.so.6",
			"libpthread.so.0", "librt.so.1", "ld-linux-x86-64.so.2", "ld-linux-aarch64.so.1"}, lib)
	}
}
