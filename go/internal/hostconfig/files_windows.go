package hostconfig

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

func localVolume(root string) bool {
	if len(root) != 3 || root[1] != ':' {
		return false
	}
	name, err := windows.UTF16PtrFromString(root)
	return err == nil && windows.GetDriveType(name) == windows.DRIVE_FIXED
}

func validName(name string) bool { return strings.TrimRight(name, " .") == name }
func samePath(a, b string) bool  { return strings.EqualFold(a, b) }
func redirected(info os.FileInfo) bool {
	attrs := info.Sys().(*syscall.Win32FileAttributeData)
	return attrs.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

func syncDirectory(*os.Root) error { return nil }

func trustedDirectory(dir *os.Root, _ os.FileInfo, final bool) bool {
	mask := windows.ACCESS_MASK(changePermissions | deleteChild)
	if final {
		mask |= modifyContents
	}
	return checkDirectoryDACL(dir, mask, !final)
}

func privateDirectory(dir *os.Root, _ os.FileInfo) bool {
	return checkDirectoryDACL(dir, changePermissions|deleteChild|
		windows.FILE_GENERIC_READ|windows.FILE_GENERIC_WRITE|windows.FILE_GENERIC_EXECUTE|
		windows.GENERIC_READ|windows.GENERIC_WRITE|windows.GENERIC_EXECUTE, false)
}

const (
	deleteChild       = 0x40
	changePermissions = windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_ALL
	modifyContents    = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA |
		windows.FILE_WRITE_ATTRIBUTES | windows.GENERIC_WRITE
)

func checkDirectoryDACL(dir *os.Root, mask windows.ACCESS_MASK, ancestor bool) bool {
	file, err := dir.Open(".")
	if err != nil {
		return false
	}
	defer file.Close()
	return trustedDACL(file, mask, ancestor)
}

func trustedDACL(file *os.File, mask windows.ACCESS_MASK, ancestor bool) bool {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false
	}
	trusted := func(sid *windows.SID) bool {
		if sid == nil {
			return false
		}
		if sid.Equals(user.User.Sid) {
			return true
		}
		switch sid.String() {
		case "S-1-5-18", "S-1-5-32-544":
			return true
		case "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464":
			return ancestor
		}
		return false
	}
	sd, err := windows.GetSecurityInfo(windows.Handle(file.Fd()), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil || !trusted(owner) {
		return false
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return false
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &ace) != nil {
			return false
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE ||
			(ace.Mask&mask != 0 && !trusted((*windows.SID)(unsafe.Pointer(&ace.SidStart)))) {
			return false
		}
	}
	return true
}

func trustedConfig(file *os.File, _ os.FileInfo) bool {
	return trustedDACL(file, changePermissions|modifyContents, false)
}

func regularConfig(file *os.File, info os.FileInfo) bool {
	var handleInfo windows.ByHandleFileInformation
	return info.Mode().IsRegular() &&
		windows.GetFileInformationByHandle(windows.Handle(file.Fd()), &handleInfo) == nil &&
		handleInfo.NumberOfLinks == 1 && handleInfo.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0
}

func openConfig(dir *os.Root, name string) (*os.File, error) {
	parent, err := dir.Open(".")
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	return openRelative(parent, name, windows.FILE_GENERIC_READ, windows.FILE_OPEN, nil)
}

func createPrivate(dir *os.Root, name string) (*os.File, error) {
	return createProtected(dir, name, windows.FILE_GENERIC_WRITE)
}
func privateHandleReason(f *os.File, info os.FileInfo) string {
	var attrs windows.ByHandleFileInformation
	if !info.Mode().IsRegular() {
		return "HANDLE_TYPE"
	}
	if windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &attrs) != nil {
		return "HANDLE_INFO"
	}
	if attrs.NumberOfLinks != 1 {
		return "LINK_COUNT"
	}
	if attrs.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return "REPARSE"
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "TOKEN_USER"
	}
	sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return "OWNER_QUERY"
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.Equals(user.User.Sid) {
		return "FILE_OWNER"
	}
	if !trustedDACL(f, ^windows.ACCESS_MASK(0), false) {
		return "FILE_DACL"
	}
	return ""
}
func openLedger(dir *os.Root, name string, create bool) (*os.File, error) {
	const access = windows.FILE_GENERIC_READ | windows.FILE_GENERIC_WRITE
	if create {
		return createProtected(dir, name, access)
	}
	parent, err := dir.Open(".")
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	return openRelative(parent, name, access, windows.FILE_OPEN, nil)
}
func createProtected(dir *os.Root, name string, access uint32) (*os.File, error) {
	parent, err := dir.Open(".")
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	sid := user.User.Sid.String()
	sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;GA;;;" + sid + ")")
	if err != nil {
		return nil, err
	}
	return openRelative(parent, name, access, windows.FILE_CREATE, sd)
}

func openRelative(parent *os.File, name string, access, disposition uint32, sd *windows.SECURITY_DESCRIPTOR) (*os.File, error) {
	object, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return nil, err
	}
	attributes := windows.OBJECT_ATTRIBUTES{
		RootDirectory: windows.Handle(parent.Fd()), ObjectName: object,
		Attributes: windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE, SecurityDescriptor: sd,
	}
	attributes.Length = uint32(unsafe.Sizeof(attributes))
	var handle windows.Handle
	var status windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&handle, access|windows.SYNCHRONIZE, &attributes, &status, nil,
		windows.FILE_ATTRIBUTE_NORMAL, windows.FILE_SHARE_READ, disposition,
		windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(handle), name), nil
}

func lockDirectory(dir *os.Root) (func(), error) {
	parent, err := dir.Open(".")
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(parent.Fd()), &info); err != nil {
		return nil, err
	}
	name := fmt.Sprintf("Local\\SialkiCinemaConfig-%x-%x-%x", info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow)
	mutexName, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	mutex, err := windows.CreateMutex(nil, false, mutexName)
	if err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return nil, err
	}
	runtime.LockOSThread()
	status, err := windows.WaitForSingleObject(mutex, 10000)
	if err != nil || (status != windows.WAIT_OBJECT_0 && status != windows.WAIT_ABANDONED) {
		runtime.UnlockOSThread()
		_ = windows.CloseHandle(mutex)
		return nil, fmt.Errorf("could not lock the configuration directory (status %d): %v", status, err)
	}
	return func() {
		_ = windows.ReleaseMutex(mutex)
		_ = windows.CloseHandle(mutex)
		runtime.UnlockOSThread()
	}, nil
}

func publishNew(dir *os.Root, from, to string) error {
	parent, err := dir.Open(".")
	if err != nil {
		return err
	}
	defer parent.Close()
	file, err := openRelative(parent, from, windows.DELETE, windows.FILE_OPEN, nil)
	if err != nil {
		return err
	}
	defer file.Close()
	name, err := windows.UTF16FromString(to)
	if err != nil {
		return err
	}
	type renameInformation struct {
		replace   uint32
		directory windows.Handle
		length    uint32
		name      uint16
	}
	var header renameInformation
	size := int(unsafe.Offsetof(header.name)) + (len(name)-1)*2
	buffer := make([]byte, size)
	rename := (*renameInformation)(unsafe.Pointer(&buffer[0]))
	rename.directory = windows.Handle(parent.Fd())
	rename.length = uint32((len(name) - 1) * 2)
	copy(unsafe.Slice(&rename.name, len(name)-1), name)
	var status windows.IO_STATUS_BLOCK
	return windows.NtSetInformationFile(windows.Handle(file.Fd()), &status, &buffer[0], uint32(size), windows.FileRenameInformation)
}
func secureParent(dir *os.Root, _ os.FileInfo) bool {
	return checkDirectoryDACL(dir, changePermissions|modifyContents|deleteChild, false)
}

// Windows normally allows creating sibling directories on the drive.
// This does not grant replacement of any pinned directory.
func secureVolume(dir *os.Root, _ os.FileInfo) bool {
	return checkDirectoryDACL(dir, changePermissions|deleteChild|(modifyContents&^windows.FILE_APPEND_DATA), true)
}
