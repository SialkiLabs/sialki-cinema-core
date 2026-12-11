use crate::Daemon;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UnixListener;

pub fn check_parent(expected: u32) -> io::Result<()> {
    // SAFETY: getppid takes no arguments and has no memory preconditions.
    if unsafe { libc::getppid() } as u32 == expected {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "kernel launcher is no longer the parent",
        ))
    }
}

pub fn watch_parent(expected: u32) -> io::Result<()> {
    std::thread::Builder::new()
        .name("parent-pid-watch".into())
        .spawn(move || {
            while check_parent(expected).is_ok() {
                std::thread::sleep(Duration::from_millis(50));
            }
            std::process::exit(0);
        })?;
    Ok(())
}

pub async fn serve(endpoint: &Path, daemon: &Arc<Daemon>) -> io::Result<()> {
    let dir = endpoint.parent().ok_or(io::ErrorKind::InvalidInput)?;
    // SAFETY: geteuid takes no arguments and has no memory preconditions.
    let uid = unsafe { libc::geteuid() };
    if !endpoint.is_absolute()
        || endpoint.file_name().and_then(|name| name.to_str()) != Some("kernel.sock")
        || !dir
            .file_name()
            .is_some_and(|name| name.to_string_lossy().starts_with("sialki-ipc-"))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "kernel runtime directory must be private to its owner",
        ));
    }
    sialki_kernel::state::verify_runtime_directory(dir).map_err(io::Error::other)?;
    // SAFETY: only this runtime thread creates files during the socket bind.
    let old_mask = unsafe { libc::umask(0o177) };
    let listener = UnixListener::bind(endpoint);
    // SAFETY: restore the process mask immediately after the bind.
    unsafe { libc::umask(old_mask) };
    let listener = listener?;
    fs::set_permissions(endpoint, fs::Permissions::from_mode(0o600))?;
    loop {
        let (stream, _) = listener.accept().await?;
        if stream
            .peer_cred()
            .is_ok_and(|credentials| credentials.uid() == uid)
        {
            daemon.accept(stream);
        }
    }
}
