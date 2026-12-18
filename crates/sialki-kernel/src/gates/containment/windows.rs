use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io;
use std::mem::{offset_of, size_of, size_of_val};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr::{null, null_mut};
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FileDirectoryInformation, NtCreateFile, NtQueryDirectoryFile, FILE_CREATE, FILE_DIRECTORY_FILE,
    FILE_DIRECTORY_INFORMATION, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_IF,
    FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT, NTCREATEFILE_CREATE_DISPOSITION,
    NTCREATEFILE_CREATE_OPTIONS,
};
use windows_sys::Win32::Foundation::{
    RtlNtStatusToDosError, INVALID_HANDLE_VALUE, NTSTATUS, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE,
    STATUS_FILE_IS_A_DIRECTORY, STATUS_NOT_A_DIRECTORY, STATUS_NO_MORE_FILES, STATUS_NO_SUCH_FILE,
    STATUS_REPARSE_POINT_ENCOUNTERED, UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    FileDispositionInfo, FileIdInfo, GetFileInformationByHandle, GetFileInformationByHandleEx,
    GetFileType, SetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, DELETE,
    FILE_ACCESS_RIGHTS, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
    FILE_GENERIC_WRITE, FILE_ID_INFO, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FILE_TYPE_DISK, SYNCHRONIZE,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

const NOFOLLOW: u32 = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

#[derive(Debug)]
pub(super) struct Directory {
    chain: Vec<File>,
    drive_root: PathBuf,
    leaf_name: OsString,
}

fn properties(file: &File) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // The file owns its live handle for the duration of the query.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(info)
}

fn identity(file: &File) -> io::Result<FILE_ID_INFO> {
    let mut info = FILE_ID_INFO::default();
    // The output points to a FILE_ID_INFO of the size passed to the system.
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileIdInfo,
            (&mut info as *mut FILE_ID_INFO).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(info)
}

fn status_error(status: NTSTATUS) -> io::Error {
    match status {
        STATUS_FILE_IS_A_DIRECTORY => io::ErrorKind::IsADirectory.into(),
        STATUS_NOT_A_DIRECTORY => io::ErrorKind::NotADirectory.into(),
        STATUS_REPARSE_POINT_ENCOUNTERED => io::ErrorKind::InvalidData.into(),
        // The conversion takes a status by value and has no pointer arguments.
        _ => io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32),
    }
}

fn open_relative(
    parent: &File,
    name: &OsStr,
    access: FILE_ACCESS_RIGHTS,
    disposition: NTCREATEFILE_CREATE_DISPOSITION,
    options: NTCREATEFILE_CREATE_OPTIONS,
    share: u32,
) -> io::Result<(File, BY_HANDLE_FILE_INFORMATION)> {
    let mut utf16: Vec<_> = name.encode_wide().collect();
    let length =
        u16::try_from(size_of_val(utf16.as_slice())).map_err(|_| io::ErrorKind::InvalidInput)?;
    let name = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: utf16.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent.as_raw_handle(),
        ObjectName: &name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: null(),
        SecurityQualityOfService: null(),
    };
    let mut handle = null_mut();
    let mut io_status = IO_STATUS_BLOCK::default();
    // The parent, name storage and output buffers remain live for the call.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            access | SYNCHRONIZE,
            &attributes,
            &mut io_status,
            null(),
            FILE_ATTRIBUTE_NORMAL,
            share,
            disposition,
            options | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            null(),
            0,
        )
    };
    if status < 0 {
        return Err(status_error(status));
    }
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // A successful call returns a new, owned handle.
    let file = unsafe { File::from_raw_handle(handle) };
    let info = properties(&file)?;
    Ok((file, info))
}

impl Directory {
    pub(super) fn publish(&self, temp: &OsStr, name: &OsStr, bytes: &[u8]) -> io::Result<()> {
        use std::io::Write;
        use windows_sys::Wdk::Storage::FileSystem::{
            FileRenameInformation, NtSetInformationFile, FILE_RENAME_INFORMATION,
        };
        let units: Vec<u16> = name.encode_wide().collect();
        let length = size_of_val(units.as_slice());
        let size = offset_of!(FILE_RENAME_INFORMATION, FileName) + length;
        // Allocate aligned, zeroed storage. ReplaceIfExists remains false.
        let mut storage = vec![
            0usize;
            size.max(size_of::<FILE_RENAME_INFORMATION>())
                .div_ceil(size_of::<usize>())
        ];
        let info = storage.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
        let (mut file, _) = open_relative(
            self.current(),
            temp,
            FILE_GENERIC_WRITE | FILE_READ_ATTRIBUTES | DELETE,
            FILE_CREATE,
            FILE_NON_DIRECTORY_FILE,
            0,
        )?;
        let result = (|| -> io::Result<()> {
            file.write_all(bytes)?;
            file.sync_all()?;
            let mut status = IO_STATUS_BLOCK::default();
            // Storage holds the header and UTF16 leaf. A null root renames within
            // the same directory without a conflicting second directory open.
            let code = unsafe {
                (*info).FileNameLength = length as u32;
                std::ptr::copy_nonoverlapping(
                    units.as_ptr(),
                    (&raw mut (*info).FileName).cast::<u16>(),
                    units.len(),
                );
                NtSetInformationFile(
                    file.as_raw_handle(),
                    &mut status,
                    info.cast(),
                    size as u32,
                    FileRenameInformation,
                )
            };
            if code < 0 {
                return Err(status_error(code));
            }
            Ok(())
        })();
        if result.is_err() {
            let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
            // Only the still exclusive staging handle can be marked for deletion.
            unsafe {
                SetFileInformationByHandle(
                    file.as_raw_handle(),
                    FileDispositionInfo,
                    (&raw const disposition).cast(),
                    size_of::<FILE_DISPOSITION_INFO>() as u32,
                );
            }
        }
        result
    }

    pub(super) fn open_absolute(path: &Path) -> io::Result<Self> {
        let mut components = path.components();
        let (Some(Component::Prefix(prefix)), Some(Component::RootDir)) =
            (components.next(), components.next())
        else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        if !matches!(prefix.kind(), Prefix::Disk(_)) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let root: &Path = path
            .ancestors()
            .take_while(|path| path.has_root())
            .last()
            .expect("path has a drive root");
        let volume = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(NOFOLLOW)
            .open(root)?;
        properties(&volume)?;
        let mut directory = Self {
            chain: vec![volume],
            drive_root: root.to_path_buf(),
            leaf_name: OsString::new(),
        };
        for component in components {
            let Component::Normal(name) = component else {
                return Err(io::ErrorKind::InvalidInput.into());
            };
            directory.enter(name, false)?;
        }
        Ok(directory)
    }

    fn current(&self) -> &File {
        self.chain
            .last()
            .expect("directory chain includes its volume")
    }

    pub(super) fn anchor(&self) -> io::Result<File> {
        // Keep the object identity without restricting deletion between operations.
        let file = if let [.., parent, _] = self.chain.as_slice() {
            open_relative(
                parent,
                &self.leaf_name,
                FILE_READ_ATTRIBUTES,
                FILE_OPEN,
                FILE_DIRECTORY_FILE,
                SHARE_ALL,
            )?
            .0
        } else {
            OpenOptions::new()
                .access_mode(FILE_READ_ATTRIBUTES)
                .share_mode(SHARE_ALL)
                .custom_flags(NOFOLLOW)
                .open(&self.drive_root)?
        };
        if !self.matches(&file)? {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(file)
    }

    pub(super) fn matches(&self, anchor: &File) -> io::Result<bool> {
        let current = identity(self.current())?;
        let expected = identity(anchor)?;
        Ok(current.VolumeSerialNumber == expected.VolumeSerialNumber
            && current.FileId.Identifier == expected.FileId.Identifier)
    }

    pub(super) fn enter(&mut self, name: &OsStr, create: bool) -> io::Result<()> {
        let disposition = if create { FILE_OPEN_IF } else { FILE_OPEN };
        let (handle, _) = open_relative(
            self.current(),
            name,
            FILE_GENERIC_READ,
            disposition,
            FILE_DIRECTORY_FILE,
            FILE_SHARE_READ,
        )?;
        self.chain.push(handle);
        self.leaf_name.clear();
        self.leaf_name.push(name);
        Ok(())
    }

    pub(super) fn names(&self) -> io::Result<impl Iterator<Item = io::Result<OsString>> + '_> {
        let mut iterator = Names {
            directory: self.current(),
            buffer: [0; 1024],
            cursor: 0,
            end: 0,
            restart: true,
        };
        iterator.refill()?;
        Ok(iterator)
    }

    pub(super) fn entry_exists(&self, name: &OsStr) -> io::Result<bool> {
        match open_relative(
            self.current(),
            name,
            FILE_READ_ATTRIBUTES,
            FILE_OPEN,
            0,
            FILE_SHARE_READ,
        ) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    pub(super) fn open_file(&self, name: &OsStr) -> io::Result<File> {
        let (file, info) = open_relative(
            self.current(),
            name,
            FILE_GENERIC_READ,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE,
            FILE_SHARE_READ,
        )?;
        // The file owns a live handle through this query.
        let file_type = unsafe { GetFileType(file.as_raw_handle()) };
        if file_type != FILE_TYPE_DISK || info.nNumberOfLinks != 1 {
            return Err(io::ErrorKind::IsADirectory.into());
        }
        Ok(file)
    }

    pub(super) fn create_file(&self, name: &OsStr) -> io::Result<File> {
        let (file, _) = open_relative(
            self.current(),
            name,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            FILE_CREATE,
            FILE_NON_DIRECTORY_FILE,
            FILE_SHARE_READ,
        )?;
        Ok(file)
    }

    pub(super) fn handles(&self) -> &[File] {
        &self.chain
    }

    pub(super) fn remove_file(&self, name: &OsStr) -> io::Result<()> {
        let (file, info) = open_relative(
            self.current(),
            name,
            DELETE | FILE_READ_ATTRIBUTES,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE,
            SHARE_ALL,
        )?;
        if info.nNumberOfLinks != 1 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
        // The checked handle and the disposition buffer remain live for this call.
        if unsafe {
            SetFileInformationByHandle(file.as_raw_handle(), FileDispositionInfo, (&raw const disposition).cast(), size_of::<FILE_DISPOSITION_INFO>() as u32)
        } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

struct Names<'a> {
    directory: &'a File,
    buffer: [u64; 1024],
    cursor: usize,
    end: usize,
    restart: bool,
}

impl Names<'_> {
    fn refill(&mut self) -> io::Result<()> {
        let mut result = IO_STATUS_BLOCK::default();
        // The directory is synchronous. The aligned buffer is writable for the
        // byte count passed, and the status block lives through the whole call.
        let status = unsafe {
            NtQueryDirectoryFile(
                self.directory.as_raw_handle(),
                null_mut(),
                None,
                null(),
                &mut result,
                self.buffer.as_mut_ptr().cast(),
                size_of_val(&self.buffer) as u32,
                FileDirectoryInformation,
                false,
                null(),
                self.restart,
            )
        };
        self.restart = false;
        self.cursor = 0;
        self.end = 0;
        match status {
            STATUS_NO_MORE_FILES | STATUS_NO_SUCH_FILE => Ok(()),
            status if status < 0 => Err(status_error(status)),
            _ if result.Information <= size_of_val(&self.buffer) => {
                self.end = result.Information;
                Ok(())
            }
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }

    fn entry(&mut self) -> io::Result<OsString> {
        const NAME_SIZE: usize = offset_of!(FILE_DIRECTORY_INFORMATION, FileNameLength);
        const NAME_START: usize = offset_of!(FILE_DIRECTORY_INFORMATION, FileName);
        // The slice stays within the initialized backing storage. Entry
        // offsets and lengths are checked before using any returned bytes.
        let bytes =
            unsafe { std::slice::from_raw_parts(self.buffer.as_ptr().cast::<u8>(), self.end) };
        let remaining = &bytes[self.cursor..];
        let invalid = || io::Error::from(io::ErrorKind::InvalidData);
        let offset = remaining.get(..4).ok_or_else(invalid)?;
        let offset = u32::from_ne_bytes(offset.try_into().unwrap()) as usize;
        let name_size = remaining
            .get(NAME_SIZE..NAME_SIZE + 4)
            .ok_or_else(invalid)?;
        let name_size = u32::from_ne_bytes(name_size.try_into().unwrap()) as usize;
        let record_size = if offset == 0 { remaining.len() } else { offset };
        if name_size == 0
            || !name_size.is_multiple_of(2)
            || record_size < NAME_START
            || name_size > record_size - NAME_START
            || record_size > remaining.len()
        {
            return Err(invalid());
        }
        let (units, _) = remaining[NAME_START..NAME_START + name_size].as_chunks::<2>();
        let name = units
            .iter()
            .copied()
            .map(u16::from_ne_bytes)
            .collect::<Vec<_>>();
        self.cursor += record_size;
        Ok(OsString::from_wide(&name))
    }
}

impl Iterator for Names<'_> {
    type Item = io::Result<OsString>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.cursor == self.end {
                if self.end == 0 {
                    return None;
                }
                if let Err(error) = self.refill() {
                    return Some(Err(error));
                }
                continue;
            }
            match self.entry() {
                Ok(name) if name == "." || name == ".." => {}
                Err(error) => {
                    self.end = 0;
                    self.cursor = 0;
                    return Some(Err(error));
                }
                entry => return Some(entry),
            }
        }
    }
}
