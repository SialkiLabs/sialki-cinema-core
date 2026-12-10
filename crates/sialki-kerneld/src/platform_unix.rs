use crate::Daemon;
use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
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

pub async fn watch_parent(expected: u32) {
    while check_parent(expected).is_ok() {
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

struct Endpoint(PathBuf);

impl Drop for Endpoint {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
        if let Some(parent) = self.0.parent() {
            let _ = fs::remove_dir(parent);
        }
    }
}

pub async fn serve(endpoint: &Path, daemon: &mut Daemon) -> io::Result<()> {
    let dir = endpoint.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let directory = fs::symlink_metadata(dir)?;
    // SAFETY: geteuid takes no arguments and has no memory preconditions.
    let uid = unsafe { libc::geteuid() };
    if !endpoint.is_absolute()
        || endpoint.file_name().and_then(|name| name.to_str()) != Some("kernel.sock")
        || !dir
            .file_name()
            .is_some_and(|name| name.to_string_lossy().starts_with("sialki-ipc-"))
        || !directory.is_dir()
        || directory.uid() != uid
        || directory.permissions().mode() & 0o777 != 0o700
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "kernel runtime directory must be private to its owner",
        ));
    }
    // SAFETY: only this runtime thread creates files during the socket bind.
    let old_mask = unsafe { libc::umask(0o177) };
    let listener = UnixListener::bind(endpoint);
    // SAFETY: restore the process mask immediately after the bind.
    unsafe { libc::umask(old_mask) };
    let listener = listener?;
    let _cleanup = Endpoint(endpoint.to_path_buf());
    fs::set_permissions(endpoint, fs::Permissions::from_mode(0o600))?;
    loop {
        let (mut stream, _) = listener.accept().await?;
        let _ = daemon.exchange(&mut stream).await;
    }
}
