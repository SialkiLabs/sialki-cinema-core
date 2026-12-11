package ipc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

const pipePrefix = "\\\\.\\pipe\\sialki-cinema-"

func currentSID() (*windows.SID, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	return user.User.Sid, nil
}

func newEndpoint() (string, func(), error) {
	sid, err := currentSID()
	if err != nil {
		return "", nil, err
	}
	var session [16]byte
	if _, err := rand.Read(session[:]); err != nil {
		return "", nil, err
	}
	return pipePrefix + sid.String() + "-" + hex.EncodeToString(session[:]), func() {}, nil
}

func validEndpoint(endpoint string) bool {
	sid, err := currentSID()
	if err != nil {
		return false
	}
	session, ok := strings.CutPrefix(endpoint, pipePrefix+sid.String()+"-")
	if !ok || len(session) != 32 {
		return false
	}
	_, err = hex.DecodeString(session)
	return err == nil
}

func dial(ctx context.Context, endpoint string) (net.Conn, error) {
	return winio.DialPipeContext(ctx, endpoint)
}

func verifyServerPeer(conn net.Conn, expected int) error {
	pipe, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return errors.New("kernel connection is not a named pipe")
	}
	var pid uint32
	if err := windows.GetNamedPipeServerProcessId(windows.Handle(pipe.Fd()), &pid); err != nil {
		return err
	}
	if expected <= 1 || int(pid) != expected {
		return errors.New("kernel named pipe server does not match the daemon")
	}
	return nil
}

func bindChild(cmd *exec.Cmd) (func() error, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	limits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	_, err = windows.SetInformationJobObject(
		job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)),
		uint32(unsafe.Sizeof(limits)),
	)
	if err == nil {
		var process windows.Handle
		process, err = windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
		if err == nil {
			err = windows.AssignProcessToJobObject(job, process)
			_ = windows.CloseHandle(process)
		}
	}
	if err != nil {
		_ = windows.CloseHandle(job)
		return nil, err
	}
	return func() error { return windows.CloseHandle(job) }, nil
}

func openRelative(dir *os.File, name string, access, disposition, options uint32, sd *windows.SECURITY_DESCRIPTOR) (*os.File, error) {
	objectName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return nil, err
	}
	attributes := windows.OBJECT_ATTRIBUTES{
		RootDirectory:      windows.Handle(dir.Fd()),
		ObjectName:         objectName,
		Attributes:         windows.OBJ_DONT_REPARSE | windows.OBJ_CASE_INSENSITIVE,
		SecurityDescriptor: sd,
	}
	attributes.Length = uint32(unsafe.Sizeof(attributes))
	var ioStatus windows.IO_STATUS_BLOCK
	var handle windows.Handle
	err = windows.NtCreateFile(&handle, access|windows.SYNCHRONIZE, &attributes, &ioStatus, nil,
		windows.FILE_ATTRIBUTE_NORMAL, windows.FILE_SHARE_READ, disposition,
		options|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(handle), name), nil
}

func verifiedDirectoryChain(path string) (chain []*os.File, err error) {
	volume := filepath.VolumeName(path)
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(volume) != 2 || volume[1] != ':' {
		return nil, errors.New("control directory requires a canonical local drive path")
	}
	rootName := volume + "\\"
	root, err := windows.UTF16PtrFromString(rootName)
	if err != nil || windows.GetDriveType(root) != windows.DRIVE_FIXED {
		return nil, errors.New("control directory requires a fixed local drive")
	}
	parts := strings.Split(strings.TrimPrefix(path, rootName), "\\")
	if len(parts) < 2 {
		return nil, errors.New("control directory requires a private parent")
	}
	handle, err := windows.CreateFile(root, windows.FILE_GENERIC_READ, windows.FILE_SHARE_READ, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil, err
	}
	opened := []*os.File{os.NewFile(uintptr(handle), rootName)}
	defer func() {
		if err != nil {
			closeChain(opened)
		}
	}()
	for _, name := range parts {
		if name == "" || strings.TrimRight(name, " .") != name || strings.Contains(name, ":") {
			return nil, errors.New("invalid control directory component")
		}
		file, err := openRelative(opened[len(opened)-1], name, windows.FILE_GENERIC_READ,
			windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE, nil)
		if err != nil {
			return nil, err
		}
		opened = append(opened, file)
	}
	sid, err := currentSID()
	if err != nil {
		return nil, err
	}
	for i, file := range opened {
		handle := windows.Handle(file.Fd())
		var info windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
			return nil, err
		}
		if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
			info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
			return nil, errors.New("control directory chain contains a redirected entry")
		}
		if err := verifyDirectoryAccess(handle, sid, i >= len(opened)-2); err != nil {
			return nil, err
		}
	}
	return opened, nil
}

func verifyDirectoryAccess(handle windows.Handle, sid *windows.SID, private bool) error {
	rejected := errors.New("control directory access list permits another principal to replace or access it")
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	trusted := func(candidate *windows.SID) bool {
		if candidate.Equals(sid) {
			return true
		}
		if private {
			return false
		}
		switch candidate.String() {
		case "S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464":
			return true
		}
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !trusted(owner) {
		return rejected
	}
	control, _, err := sd.Control()
	if err != nil || (private && control&windows.SE_DACL_PROTECTED == 0) {
		return rejected
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return rejected
	}
	const replaceRights = 0x40 | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_ALL
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var entry *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &entry); err != nil {
			return err
		}
		if !private && (entry.Header.AceFlags&0x8 != 0 || entry.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE) {
			continue
		}
		if entry.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ((private || entry.Mask&replaceRights != 0) &&
			!trusted((*windows.SID)(unsafe.Pointer(&entry.SidStart)))) {
			return rejected
		}
	}
	return nil
}

func createPrivateFile(dir *os.File, name string) (*os.File, error) {
	sid, err := currentSID()
	if err != nil {
		return nil, err
	}
	owner := sid.String()
	sd, err := windows.SecurityDescriptorFromString("O:" + owner + "D:P(A;;GA;;;" + owner + ")")
	if err != nil {
		return nil, err
	}
	return openRelative(dir, name, windows.FILE_GENERIC_READ|windows.FILE_GENERIC_WRITE, windows.FILE_CREATE, windows.FILE_NON_DIRECTORY_FILE, sd)
}

func openPrivateFile(dir *os.File, name string) (*os.File, error) {
	file, err := openRelative(dir, name, windows.FILE_GENERIC_READ, windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE, nil)
	if err != nil {
		return nil, err
	}
	if err := verifyPrivateHandle(windows.Handle(file.Fd())); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

func removePrivateFile(dir *os.File, name string, original os.FileInfo) {
	file, err := openRelative(dir, name, windows.FILE_GENERIC_READ|windows.DELETE, windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE, nil)
	if err != nil {
		return
	}
	defer file.Close()
	handle := windows.Handle(file.Fd())
	if verifyPrivateHandle(handle) != nil {
		return
	}
	if current, err := file.Stat(); err == nil && os.SameFile(original, current) {
		disposition := byte(1)
		_ = windows.SetFileInformationByHandle(handle, windows.FileDispositionInfo, &disposition, 1)
	}
}

func verifyPrivateHandle(handle windows.Handle) error {
	rejected := errors.New("private IPC file must be a regular file accessible only to its owner")
	kind, err := windows.GetFileType(handle)
	if err != nil {
		return err
	}
	if kind != windows.FILE_TYPE_DISK {
		return rejected
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 || info.NumberOfLinks != 1 {
		return rejected
	}
	sid, err := currentSID()
	if err != nil {
		return err
	}
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.Equals(sid) {
		return rejected
	}
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return rejected
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil || acl.AceCount != 1 {
		return rejected
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(acl, 0, &ace); err != nil {
		return err
	}
	if ace == nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags != 0 ||
		!(*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(sid) {
		return rejected
	}
	return nil
}
