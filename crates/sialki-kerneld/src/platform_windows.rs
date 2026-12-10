use crate::Daemon;
use std::ffi::{c_void, OsString};
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::path::Path;
use std::ptr::null_mut;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::windows::named_pipe::ServerOptions;
use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_NOT_CONNECTED, HANDLE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
    TOKEN_USER,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

pub fn check_parent(_expected: u32) -> io::Result<()> {
    // The launcher joins a Job Object before it sends the bootstrap bytes.
    Ok(())
}

pub async fn watch_parent(_expected: u32) {
    std::future::pending::<()>().await;
}

struct LocalMemory(*mut c_void);

impl Drop for LocalMemory {
    fn drop(&mut self) {
        // SAFETY: this pointer was allocated by a Win32 conversion function.
        unsafe { LocalFree(self.0) };
    }
}

struct Token(HANDLE);

impl Drop for Token {
    fn drop(&mut self) {
        // SAFETY: the token is an owned handle returned by OpenProcessToken.
        unsafe { CloseHandle(self.0) };
    }
}

fn current_sid() -> io::Result<String> {
    let mut handle = null_mut();
    // SAFETY: the out pointer is valid and the process handle is the current process.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = Token(handle);
    let mut size = 0;
    // SAFETY: a null buffer with zero length queries the required buffer size.
    unsafe { GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut size) };
    if size < size_of::<TOKEN_USER>() as u32 {
        return Err(io::Error::last_os_error());
    }
    let words = (size as usize).div_ceil(size_of::<usize>());
    let mut data = vec![0usize; words];
    // SAFETY: the buffer has the queried size and pointer alignment.
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            data.as_mut_ptr().cast(),
            size,
            &mut size,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful TokenUser query initialized the buffer as TOKEN_USER.
    let sid = unsafe { (*data.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut string = null_mut();
    // SAFETY: the SID lives in data through the conversion and the out pointer is valid.
    if unsafe { ConvertSidToStringSidW(sid, &mut string) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _memory = LocalMemory(string.cast());
    let mut length = 0;
    // SAFETY: ConvertSidToStringSidW returned a nul terminated wide string.
    let slice = unsafe {
        while *string.add(length) != 0 {
            length += 1;
        }
        std::slice::from_raw_parts(string, length)
    };
    OsString::from_wide(slice)
        .into_string()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid Windows user SID"))
}

fn owner_security(sid: &str) -> io::Result<LocalMemory> {
    let sddl: Vec<u16> = format!("O:{sid}D:P(A;;GA;;;{sid})")
        .encode_utf16()
        .chain([0])
        .collect();
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: SDDL is nul terminated and the descriptor out pointer is valid.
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
    Ok(LocalMemory(descriptor))
}

fn peer_closed(error: &io::Error) -> bool {
    error.raw_os_error().is_some_and(|code| {
        matches!(
            code as u32,
            ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED
        )
    })
}

pub async fn serve(endpoint: &Path, daemon: &mut Daemon) -> io::Result<()> {
    let sid = current_sid()?;
    let prefix = format!(r"\\.\pipe\sialki-cinema-{sid}-");
    let endpoint = endpoint.as_os_str();
    let session = endpoint
        .to_str()
        .and_then(|name| name.strip_prefix(&prefix))
        .ok_or(io::ErrorKind::InvalidInput)?;
    if session.len() != 32 || !session.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(io::ErrorKind::InvalidInput.into());
    }

    let descriptor = owner_security(&sid)?;
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    // SAFETY: the security attributes and their owned descriptor stay live through creation.
    let mut pipe = unsafe {
        ServerOptions::new()
            .first_pipe_instance(true)
            .max_instances(1)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(endpoint, (&raw mut attributes).cast::<c_void>())?
    };
    loop {
        match pipe.connect().await {
            Ok(()) => {
                if daemon.exchange(&mut pipe).await.is_ok() {
                    // Give the client a chance to consume buffered response bytes first.
                    let _ = tokio::time::timeout(Duration::from_secs(1), pipe.read_u8()).await;
                }
            }
            Err(error) if peer_closed(&error) => {}
            Err(error) => return Err(error),
        }
        if let Err(error) = pipe.disconnect() {
            if !peer_closed(&error) {
                return Err(error);
            }
        }
    }
}
