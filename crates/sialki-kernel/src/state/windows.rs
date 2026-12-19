use std::ffi::{c_void, OsStr};
use std::fs::File;
use std::io;
use std::mem::{size_of, size_of_val};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS, HANDLE};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    GetAce, GetSecurityDescriptorControl, GetTokenInformation, TokenOwner, TokenUser,
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SE_DACL_PROTECTED, TOKEN_INFORMATION_CLASS,
    TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, GetDriveTypeW, LockFileEx, UnlockFileEx, LOCKFILE_EXCLUSIVE_LOCK,
    LOCKFILE_FAIL_IMMEDIATELY,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::System::IO::OVERLAPPED;

const DRIVE_FIXED: u32 = 3;
const ALLOW: u8 = 0;
const ALLOW_CALLBACK: u8 = 9;
const INHERIT_ONLY: u8 = 0x8;
// FILE_DELETE_CHILD, DELETE, WRITE_DAC, WRITE_OWNER and GENERIC_ALL.
const REPLACE_RIGHTS: u32 = 0x40 | 0x1_0000 | 0x4_0000 | 0x8_0000 | 0x1000_0000;
// Local System, the Administrators group and the Windows module installer.
const SYSTEM_PRINCIPALS: [&str; 3] = [
    "S-1-5-18",
    "S-1-5-32-544",
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
];

struct Ace {
    kind: u8,
    flags: u8,
    mask: u32,
    sid: String,
}

struct Security {
    owner: String,
    protected: bool,
    aces: Option<Vec<Ace>>,
}

struct Identity {
    user: String,
    owner: String,
}

fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain(Some(0)).collect()
}

fn sid_string(sid: PSID) -> io::Result<String> {
    if sid.is_null() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut text = null_mut();
    // The SID pointer comes from a live descriptor or token buffer.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut length = 0;
    // The system returned a NUL terminated wide string.
    while unsafe { *text.add(length) } != 0 {
        length += 1;
    }
    // The first `length` units were just read and are initialized.
    let value = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, length) });
    // The string was allocated by the system for this caller to free.
    unsafe { LocalFree(text.cast()) };
    Ok(value)
}

fn token_sid(class: TOKEN_INFORMATION_CLASS) -> io::Result<String> {
    let mut token: HANDLE = null_mut();
    // The pseudo handle of the current process needs no cleanup.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buffer = [0u64; 32];
    let mut returned = 0u32;
    // The aligned buffer is writable for the byte count passed.
    let filled = unsafe {
        GetTokenInformation(
            token,
            class,
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
            &mut returned,
        )
    };
    let error = io::Error::last_os_error();
    // The token handle was opened above and is closed exactly once.
    unsafe { CloseHandle(token) };
    if filled == 0 {
        return Err(error);
    }
    // Both the user and the owner records begin with the SID pointer, which
    // points into this same buffer.
    let sid = unsafe { *buffer.as_ptr().cast::<PSID>() };
    sid_string(sid)
}

impl Identity {
    fn current() -> Result<Self, String> {
        let read = |class| {
            token_sid(class).map_err(|_| "Process identity cannot be determined".to_string())
        };
        Ok(Identity {
            user: read(TokenUser)?,
            owner: read(TokenOwner)?,
        })
    }

    fn owns(&self, sid: &str) -> bool {
        sid == self.user || sid == self.owner
    }
}

fn read_security(
    owner: PSID,
    dacl: *mut ACL,
    descriptor: PSECURITY_DESCRIPTOR,
) -> io::Result<Security> {
    let mut control = 0u16;
    let mut revision = 0u32;
    // The descriptor stays allocated until the caller frees it.
    if unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let aces = if dacl.is_null() {
        None
    } else {
        // The list pointer refers into the live descriptor.
        let count = unsafe { (*dacl).AceCount };
        let mut aces = Vec::with_capacity(usize::from(count));
        for index in 0..u32::from(count) {
            let mut entry: *mut c_void = null_mut();
            // The index is below the entry count of this list.
            if unsafe { GetAce(dacl, index, &mut entry) } == 0 {
                return Err(io::Error::last_os_error());
            }
            // Every entry starts with the common header.
            let header = unsafe { entry.cast::<ACE_HEADER>().read_unaligned() };
            let (mask, sid) = if matches!(header.AceType, 0 | 1 | 9 | 10) {
                let ace = entry.cast::<ACCESS_ALLOWED_ACE>();
                // These entry kinds share the mask and SID layout.
                let mask = unsafe { (&raw const (*ace).Mask).read_unaligned() };
                let sid = unsafe { &raw mut (*ace).SidStart }.cast::<c_void>();
                (mask, sid_string(sid)?)
            } else {
                (0, String::new())
            };
            aces.push(Ace {
                kind: header.AceType,
                flags: header.AceFlags,
                mask,
                sid,
            });
        }
        Some(aces)
    };
    Ok(Security {
        owner: sid_string(owner)?,
        protected: control & SE_DACL_PROTECTED != 0,
        aces,
    })
}

fn security(file: &File) -> Result<Security, String> {
    let mut owner: PSID = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // The file owns a live handle and every output pointer is valid.
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    if status != ERROR_SUCCESS || descriptor.is_null() {
        return Err("Private state security descriptor is unreadable".into());
    }
    let result = read_security(owner, dacl, descriptor);
    // The descriptor was allocated by the system for this caller to free.
    unsafe { LocalFree(descriptor) };
    result.map_err(|_| "Private state security descriptor is unreadable".to_string())
}

fn verify_private(file: &File, identity: &Identity, leaf: bool) -> Result<(), String> {
    let security = security(file)?;
    if !identity.owns(&security.owner) {
        return Err("A private state entry belongs to another principal".into());
    }
    if leaf && !security.protected {
        return Err("Private state directory must have a protected access list".into());
    }
    let Some(aces) = security.aces else {
        return Err("A private state entry has no access list".into());
    };
    if aces.is_empty()
        || aces
            .iter()
            .any(|ace| ace.kind != ALLOW || ace.sid != identity.user)
    {
        return Err("A private state entry grants access beyond its operator".into());
    }
    Ok(())
}

fn verify_ancestor(file: &File, identity: &Identity) -> Result<(), String> {
    let security = security(file)?;
    let trusted = |sid: &str| identity.owns(sid) || SYSTEM_PRINCIPALS.contains(&sid);
    if !trusted(&security.owner) {
        return Err("A private state ancestor belongs to an untrusted principal".into());
    }
    let Some(aces) = security.aces else {
        return Err("A private state ancestor has no access list".into());
    };
    for ace in aces {
        if ace.flags & INHERIT_ONLY != 0 || matches!(ace.kind, 1 | 10) {
            continue;
        }
        if !matches!(ace.kind, ALLOW | ALLOW_CALLBACK)
            || (ace.mask & REPLACE_RIGHTS != 0 && !trusted(&ace.sid))
        {
            return Err("A private state ancestor can be replaced by another principal".into());
        }
    }
    Ok(())
}

pub(super) fn create_private(path: &Path) -> io::Result<()> {
    let user = token_sid(TokenUser)?;
    let sddl = wide(OsStr::new(&format!("O:{user}D:P(A;OICI;FA;;;{user})")));
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // The descriptor text is NUL terminated and outlives the call.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let name = wide(path.as_os_str());
    // The name is NUL terminated and the attributes live through the call.
    let created = unsafe { CreateDirectoryW(name.as_ptr(), &attributes) };
    let error = io::Error::last_os_error();
    // The descriptor was allocated by the system for this caller to free.
    unsafe { LocalFree(descriptor) };
    if created == 0 {
        return Err(error);
    }
    Ok(())
}

pub(super) fn verify_ancestors(path: &Path, chain: &[File]) -> Result<(), String> {
    let drive = path
        .ancestors()
        .last()
        .ok_or_else(|| "Private state path has no drive".to_string())?;
    let drive = wide(drive.as_os_str());
    // The drive root text is NUL terminated and outlives the call.
    if unsafe { GetDriveTypeW(drive.as_ptr()) } != DRIVE_FIXED {
        return Err("Private state must be on a fixed local drive".into());
    }
    let identity = Identity::current()?;
    for ancestor in chain {
        verify_ancestor(ancestor, &identity)?;
    }
    Ok(())
}

pub(super) fn verify_chain(path: &Path, chain: &[File]) -> Result<(), String> {
    let Some((leaf, ancestors)) = chain.split_last() else {
        return Err("Private state directory chain is empty".into());
    };
    if ancestors.is_empty() {
        return Err("Private state cannot be a drive root".into());
    }
    verify_ancestors(path, ancestors)?;
    verify_private(leaf, &Identity::current()?, true)
}

pub(super) fn verify_entry(file: &File) -> Result<(), String> {
    verify_private(file, &Identity::current()?, false)
}

pub(super) fn verify_control(file: &File) -> Result<(), String> {
    verify_private(file, &Identity::current()?, true)
}

pub(super) fn release(file: &File) {
    let mut offset = OVERLAPPED::default();
    // Match the single byte at offset zero locked by LockFileEx.
    let _ = unsafe { UnlockFileEx(file.as_raw_handle(), 0, 1, 0, &mut offset) };
}

pub(super) fn lease(file: &File) -> Result<(), String> {
    let mut offset = OVERLAPPED::default();
    // Lock the first byte of the lease file.
    if unsafe {
        LockFileEx(
            file.as_raw_handle(),
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            1,
            0,
            &mut offset,
        )
    } == 0
    {
        return Err("Private state is already in use or cannot be locked".into());
    }
    Ok(())
}
