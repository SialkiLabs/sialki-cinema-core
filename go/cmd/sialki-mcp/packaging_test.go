package main

import (
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"errors"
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
	cloud := os.Getenv("SIALKI_TEST_CLOUD")
	if cloud == "" {
		cloud = filepath.Join(t.TempDir(), "sialki-cloud")
		if runtime.GOOS == "windows" {
			cloud += ".exe"
		}
		cmd := exec.CommandContext(t.Context(), "go", "build", "-trimpath", "-o", cloud, "./cmd/sialki-cloud")
		cmd.Dir = filepath.Join(repo, "go")
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build cloud: %v %s", err, out)
		}
	}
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
	}{{"sialki-kerneld", kernel, false}, {"sialki-mcp", gateway, true}, {"sialki", connect, true}, {"sialki-cloud", cloud, true}} {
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
			if err := checkLibraries(runtime.GOOS, libs); err != nil {
				t.Fatal(err)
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
		return windowsImports(file)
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

// Read the DLL names from both descriptor tables. The thunk contents do
// not affect the dependency, including when every import uses an ordinal.
func windowsImports(file *pe.File) ([]string, error) {
	var directories [16]pe.DataDirectory
	var count uint32
	var imageBase uint64
	switch header := file.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		directories, count, imageBase = header.DataDirectory, header.NumberOfRvaAndSizes, uint64(header.ImageBase)
	case *pe.OptionalHeader64:
		directories, count, imageBase = header.DataDirectory, header.NumberOfRvaAndSizes, header.ImageBase
	default:
		return nil, errors.New("Windows image has no PE optional header")
	}
	var libs []string
	for _, table := range []struct {
		index      uint32
		width      uint32
		nameOffset int
		delay      bool
	}{{1, 20, 12, false}, {13, 32, 4, true}} {
		if count <= table.index {
			continue
		}
		dir := directories[table.index]
		if dir == (pe.DataDirectory{}) {
			continue
		}
		section, offset := imageSection(file, dir.VirtualAddress)
		if dir.VirtualAddress == 0 || dir.Size < table.width || uint64(dir.VirtualAddress)+uint64(dir.Size) > 1<<32 ||
			section == nil || dir.Size > mappedSize(section)-offset {
			return nil, fmt.Errorf("invalid PE import directory %d range", table.index)
		}
		// Check the backing data even when the first descriptor is a terminator.
		var last [1]byte
		if _, err := section.ReadAt(last[:], int64(offset)+int64(dir.Size)-1); err != nil {
			return nil, fmt.Errorf("truncated PE import directory %d: %w", table.index, err)
		}
		var descriptor, terminator [32]byte
		terminated := false
		for n := uint32(0); n < min(dir.Size/table.width, 4096); n++ {
			record := descriptor[:table.width]
			if err := readImageRVA(file, dir.VirtualAddress+n*table.width, record); err != nil {
				return nil, err
			}
			if bytes.Equal(record, terminator[:table.width]) {
				terminated = true
				break
			}
			name := binary.LittleEndian.Uint32(record[table.nameOffset:])
			if table.delay {
				switch binary.LittleEndian.Uint32(record) {
				case 0:
					if uint64(name) <= imageBase {
						return nil, errors.New("invalid PE delay import name address")
					}
					name = uint32(uint64(name) - imageBase)
				case 1:
				default:
					return nil, errors.New("invalid PE delay import attributes")
				}
			}
			lib, err := readImportName(file, name)
			if err != nil {
				return nil, err
			}
			libs = append(libs, strings.ToLower(lib))
		}
		if !terminated {
			return nil, fmt.Errorf("unterminated PE import directory %d", table.index)
		}
	}
	slices.Sort(libs)
	return slices.Compact(libs), nil
}

func mappedSize(section *pe.Section) uint32 {
	if section.VirtualSize == 0 {
		return section.Size
	}
	return min(section.Size, section.VirtualSize)
}

func imageSection(file *pe.File, rva uint32) (*pe.Section, uint32) {
	for _, section := range file.Sections {
		if rva >= section.VirtualAddress && rva-section.VirtualAddress < mappedSize(section) {
			return section, rva - section.VirtualAddress
		}
	}
	return nil, 0
}

func readImageRVA(file *pe.File, rva uint32, data []byte) error {
	section, offset := imageSection(file, rva)
	if section == nil || uint64(len(data)) > uint64(mappedSize(section)-offset) {
		return fmt.Errorf("unmapped PE import descriptor at RVA %#x", rva)
	}
	_, err := section.ReadAt(data, int64(offset))
	return err
}

func readImportName(file *pe.File, rva uint32) (string, error) {
	section, offset := imageSection(file, rva)
	if rva == 0 || section == nil {
		return "", fmt.Errorf("unmapped PE import name at RVA %#x", rva)
	}
	var raw [256]byte
	data := raw[:min(uint32(len(raw)), mappedSize(section)-offset)]
	if _, err := section.ReadAt(data, int64(offset)); err != nil {
		return "", err
	}
	end := bytes.IndexByte(data, 0)
	if end <= 0 {
		return "", fmt.Errorf("invalid PE import name at RVA %#x", rva)
	}
	return string(data[:end]), nil
}

func syntheticWindowsImports() (*pe.File, *pe.OptionalHeader64) {
	const rva = 0x1000
	data := make([]byte, 512)
	// A regular descriptor references a thunk that imports only ordinal 17.
	binary.LittleEndian.PutUint32(data[0:], rva+128)
	binary.LittleEndian.PutUint32(data[12:], rva+192)
	binary.LittleEndian.PutUint32(data[16:], rva+128)
	binary.LittleEndian.PutUint64(data[128:], 1<<63|17)
	copy(data[192:], "OrdinalOnly.dll")
	// A delay descriptor references a separate DLL and uses RVA addressing.
	binary.LittleEndian.PutUint32(data[48:], 1)
	binary.LittleEndian.PutUint32(data[52:], rva+224)
	binary.LittleEndian.PutUint32(data[64:], rva+144)
	binary.LittleEndian.PutUint64(data[144:], 1<<63|21)
	copy(data[224:], "DelayedCRT.dll")
	header := &pe.OptionalHeader64{NumberOfRvaAndSizes: 16}
	header.DataDirectory[1] = pe.DataDirectory{VirtualAddress: rva, Size: 40}
	header.DataDirectory[13] = pe.DataDirectory{VirtualAddress: rva + 48, Size: 64}
	file := &pe.File{OptionalHeader: header, Sections: []*pe.Section{{
		SectionHeader: pe.SectionHeader{VirtualAddress: rva, Size: uint32(len(data))},
		ReaderAt:      bytes.NewReader(data),
	}}}
	return file, header
}

func TestWindowsImportsIncludeOrdinalAndDelayDescriptors(t *testing.T) {
	file, header := syntheticWindowsImports()
	libs, err := windowsImports(file)
	if err != nil || !slices.Equal(libs, []string{"delayedcrt.dll", "ordinalonly.dll"}) {
		t.Fatalf("Windows DLL imports = %v, %v", libs, err)
	}
	for _, tc := range []struct {
		omit int
		want string
	}{{13, "ordinalonly.dll"}, {1, "delayedcrt.dll"}} {
		single, h := syntheticWindowsImports()
		h.DataDirectory[tc.omit] = pe.DataDirectory{}
		imports, err := windowsImports(single)
		if err != nil || !slices.Equal(imports, []string{tc.want}) {
			t.Fatalf("isolated import = %v, %v", imports, err)
		}
		if err := checkLibraries("windows", imports); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("expected rejection of %s, got %v", tc.want, err)
		}
	}
	header.DataDirectory[13].Size = 32
	if _, err := windowsImports(file); err == nil {
		t.Fatal("accepted a delay import table without a terminator")
	}
}

func TestWindowsImportDirectoryBounds(t *testing.T) {
	for _, index := range []int{1, 13} {
		file, header := syntheticWindowsImports()
		section := file.Sections[0]
		dir := &header.DataDirectory[index]
		dir.Size = section.Size - (dir.VirtualAddress - section.VirtualAddress)
		if _, err := windowsImports(file); err != nil {
			t.Fatalf("directory %d ending at section boundary: %v", index, err)
		}
		dir.Size++
		if _, err := windowsImports(file); err == nil {
			t.Fatalf("accepted oversized directory %d with an early terminator", index)
		}
		dir.Size--
		section.VirtualSize = section.Size - 1
		if _, err := windowsImports(file); err == nil {
			t.Fatalf("accepted directory %d beyond virtual data", index)
		}
		section.VirtualSize = 0
		section.Size++
		dir.Size++
		if _, err := windowsImports(file); err == nil {
			t.Fatalf("accepted directory %d beyond file data", index)
		}
	}
}

func checkLibraries(goos string, libs []string) error {
	if goos == "windows" && len(libs) == 0 {
		return errors.New("no Windows import information")
	}
	for _, lib := range libs {
		if !systemLibrary(goos, lib) {
			return fmt.Errorf("unexpected dynamic library %q", lib)
		}
	}
	return nil
}

func systemLibrary(goos, lib string) bool {
	switch goos {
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
