use rustix::fs::fstat;
use rustix::process::geteuid;
use std::fs::File;
use std::path::Path;

const STICKY: u32 = 0o1000;
const OTHERS_WRITE: u32 = 0o022;

#[cfg(target_os = "macos")]
fn verify_acl(file: &File) -> Result<(), String> {
    use std::os::fd::AsRawFd;
    const FILESEC_HEADER: usize = 44;
    const ACE_BYTES: usize = 24;
    let mut attr = libc::attrlist {
        bitmapcount: libc::ATTR_BIT_MAP_COUNT,
        reserved: 0,
        commonattr: libc::ATTR_CMN_EXTENDED_SECURITY,
        volattr: 0,
        dirattr: 0,
        fileattr: 0,
        forkattr: 0,
    };
    let mut bytes = [0u8; 12 + FILESEC_HEADER + 128 * ACE_BYTES];
    // This reads attributes of the open descriptor into the bounded buffer.
    let result = unsafe {
        libc::fgetattrlist(
            file.as_raw_fd(),
            (&raw mut attr).cast(),
            bytes.as_mut_ptr().cast(),
            bytes.len(),
            0,
        )
    };
    let rejected =
        || "Private state requires a readable access list with no extended grants".to_string();
    if result != 0 {
        return Err(rejected());
    }
    let get = |data: &[u8], offset: usize| -> u32 {
        u32::from_ne_bytes(
            data[offset..offset + 4]
                .try_into()
                .expect("checked field bounds"),
        )
    };
    let size = get(&bytes, 8) as usize;
    if size == 0 {
        return Ok(());
    }
    let start = (get(&bytes, 4) as usize)
        .checked_add(4)
        .ok_or_else(rejected)?;
    let end = start.checked_add(size).ok_or_else(rejected)?;
    let data = bytes
        .get(start..end)
        .filter(|data| data.len() >= FILESEC_HEADER)
        .ok_or_else(rejected)?;
    let count = get(data, 36);
    if get(data, 0) != 0x012c_c16d || size > get(&bytes, 0) as usize {
        return Err(rejected());
    }
    if count == u32::MAX {
        return Ok(());
    }
    if count > 128 || data.len() != FILESEC_HEADER + count as usize * ACE_BYTES {
        return Err(rejected());
    }
    for entry in data[FILESEC_HEADER..].as_chunks::<ACE_BYTES>().0 {
        let flags = get(entry, 16);
        if flags & 0x100 == 0 && flags & 0xf != 2 {
            return Err(rejected());
        }
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn verify_acl(_file: &File) -> Result<(), String> {
    Ok(())
}

#[allow(clippy::unnecessary_cast)]
fn owner_and_mode(file: &File) -> Result<(u32, u32), String> {
    verify_acl(file)?;
    let stat = fstat(file).map_err(|_| "Private state metadata is unreadable".to_string())?;
    Ok((stat.st_uid as u32, stat.st_mode as u32))
}

#[cfg(target_os = "linux")]
#[allow(clippy::unnecessary_cast)]
fn local_filesystem(file: &File) -> Result<bool, String> {
    let stat = rustix::fs::fstatfs(file)
        .map_err(|_| "Private state filesystem is unreadable".to_string())?;
    let magic = if std::mem::size_of_val(&stat.f_type) == 4 {
        u64::from(stat.f_type as u32)
    } else {
        stat.f_type as u64
    };
    Ok(local_linux_filesystem(magic))
}

#[cfg(target_os = "linux")]
fn local_linux_filesystem(magic: u64) -> bool {
    const LOCAL: [u64; 7] = [
        0x0000_ef53, // ext2, ext3, ext4
        0x5846_5342, // XFS
        0x9123_683e, // Btrfs
        0xf2f5_2010, // F2FS
        0x0102_1994, // tmpfs
        0x2fc1_2fc1, // ZFS
        0xca45_1a4e, // bcachefs
    ];
    LOCAL.contains(&magic)
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn linux_private_state_requires_a_known_local_filesystem() {
    for local in [
        0xef53,
        0x5846_5342,
        0x9123_683e,
        0xf2f5_2010,
        0x0102_1994,
        0x2fc1_2fc1,
        0xca45_1a4e,
    ] {
        assert!(local_linux_filesystem(local), "{local:#x}");
    }
    for refused in [
        0x5346_414f,
        0x6969,
        0x517b,
        0xff53_4d42,
        0xfe53_4d42,
        0x6573_5546,
        0x0102_1997,
        0x794c_7630,
        0xdead_beef,
        0x1_0000_ef53,
    ] {
        assert!(!local_linux_filesystem(refused), "{refused:#x}");
    }
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
#[allow(clippy::unnecessary_cast)]
fn local_filesystem(file: &File) -> Result<bool, String> {
    const MNT_LOCAL: u32 = 0x1000;
    let stat = rustix::fs::fstatfs(file)
        .map_err(|_| "Private state filesystem is unreadable".to_string())?;
    Ok((stat.f_flags as u32) & MNT_LOCAL != 0)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios")))]
fn local_filesystem(_file: &File) -> Result<bool, String> {
    Ok(true)
}

#[cfg(any(not(target_os = "ios"), test))]
pub(super) fn create_private(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(path)
}

#[cfg(any(target_os = "ios", test))]
pub(super) fn ensure_sandbox_child(
    chain: &[File],
    name: Option<&std::ffi::OsStr>,
) -> Result<(), String> {
    use rustix::fs::{mkdirat, Mode};
    let (Some(parent), Some(name)) = (chain.last(), name) else {
        return Err("Missing sandbox parent or directory name".into());
    };
    if Path::new(name).file_name() != Some(name) {
        return Err("Invalid sandbox directory name".into());
    }
    // Both new and existing directories are opened and verified by the caller.
    match mkdirat(parent, name, Mode::RUSR | Mode::WUSR | Mode::XUSR) {
        Ok(()) | Err(rustix::io::Errno::EXIST) => Ok(()),
        Err(_) => Err("Cannot create private sandbox directory".into()),
    }
}

#[cfg(not(target_os = "ios"))]
pub(super) fn verify_ancestors(_path: &Path, ancestors: &[File]) -> Result<(), String> {
    let user = geteuid().as_raw();
    for ancestor in ancestors {
        let (owner, mode) = owner_and_mode(ancestor)?;
        if owner != 0 && owner != user {
            return Err("A private state ancestor belongs to another user".into());
        }
        if mode & OTHERS_WRITE != 0 && mode & STICKY == 0 {
            return Err("A private state ancestor is writable by other users".into());
        }
    }
    if ancestors
        .last()
        .is_some_and(|parent| !local_filesystem(parent).unwrap_or(false))
    {
        return Err("Private state must be on a local filesystem".into());
    }
    Ok(())
}

#[cfg(target_os = "ios")]
pub(super) fn verify_ancestors(path: &Path, ancestors: &[File]) -> Result<(), String> {
    verify_sandbox_parents(path, ancestors)
}

#[cfg(any(target_os = "ios", test))]
fn verify_sandbox_parents(path: &Path, parents: &[File]) -> Result<(), String> {
    if path.parent().is_none() || parents.is_empty() {
        return Err("Private state requires an opened sandbox parent".into());
    }
    for parent in parents {
        let (owner, mode) = owner_and_mode(parent)?;
        if owner != geteuid().as_raw() || (mode & OTHERS_WRITE != 0 && mode & STICKY == 0) {
            return Err("Private state parent is not controlled by the operator".into());
        }
        if !local_filesystem(parent)? {
            return Err("Private state must be on a local filesystem".into());
        }
    }
    Ok(())
}

#[cfg(not(target_os = "ios"))]
pub(super) fn verify_chain(path: &Path, chain: &[File]) -> Result<(), String> {
    let Some((leaf, ancestors)) = chain.split_last() else {
        return Err("Private state directory chain is empty".into());
    };
    if ancestors.is_empty() {
        return Err("Private state cannot be the filesystem root".into());
    }
    verify_ancestors(path, ancestors)?;
    verify_leaf(leaf, 0o777)
}

#[cfg(target_os = "ios")]
pub(super) fn verify_chain(path: &Path, chain: &[File]) -> Result<(), String> {
    verify_sandbox_chain(path, chain)
}

#[cfg(any(target_os = "ios", test))]
fn verify_sandbox_chain(path: &Path, chain: &[File]) -> Result<(), String> {
    if !path.is_absolute() || path.parent().is_none() {
        return Err("Private state requires an absolute directory below the root".into());
    }
    let Some((leaf, ancestors)) = chain.split_last() else {
        return Err("Private state directory chain is empty".into());
    };
    if !ancestors.is_empty() {
        verify_sandbox_parents(path, ancestors)?;
    }
    verify_leaf(leaf, 0o7777)
}

fn verify_leaf(leaf: &File, permission_mask: u32) -> Result<(), String> {
    let (owner, mode) = owner_and_mode(leaf)?;
    if owner != geteuid().as_raw() {
        return Err("Private state directory belongs to another user".into());
    }
    if mode & permission_mask != 0o700 {
        return Err("Private state directory must have mode 0700".into());
    }
    if !local_filesystem(leaf)? {
        return Err("Private state must be on a local filesystem".into());
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn sandbox_state_checks_parent_and_leaf_independently() {
    use std::os::unix::fs::PermissionsExt;
    let fixture = super::tests::StateFixture::new();
    let path = &fixture.private;
    let chain = [
        File::open(path).unwrap(),
        File::open(path.join("control")).unwrap(),
    ];
    assert!(verify_sandbox_chain(Path::new("/"), &chain[..1]).is_err());
    assert!(verify_sandbox_chain(path, &[]).is_err());
    assert!(verify_sandbox_parents(path, &[]).is_err());
    verify_sandbox_chain(path, &chain[..1]).unwrap();
    verify_sandbox_parents(path, &chain[..1]).unwrap();
    let child = Some(std::ffi::OsStr::new("nested"));
    assert!(ensure_sandbox_child(&chain[..1], Some(std::ffi::OsStr::new(".."))).is_err());
    ensure_sandbox_child(&chain[..1], child).unwrap();
    ensure_sandbox_child(&chain[..1], child).unwrap();
    assert!(path.join("nested").is_dir());
    verify_sandbox_chain(&path.join("control"), &chain).unwrap();
    #[cfg(not(target_os = "ios"))]
    assert!(verify_chain(path, &chain[..1]).is_err());
    chain[0]
        .set_permissions(std::fs::Permissions::from_mode(0o722))
        .unwrap();
    assert!(verify_sandbox_chain(path, &chain[..1]).is_err());
    assert!(verify_sandbox_chain(&path.join("control"), &chain).is_err());
    assert!(verify_sandbox_parents(path, &chain[..1]).is_err());
    chain[0]
        .set_permissions(std::fs::Permissions::from_mode(0o1722))
        .unwrap();
    verify_sandbox_parents(path, &chain[..1]).unwrap();
    assert!(verify_sandbox_chain(path, &chain[..1]).is_err());
}

pub(super) fn verify_entry(file: &File) -> Result<(), String> {
    let (owner, mode) = owner_and_mode(file)?;
    if owner != geteuid().as_raw() {
        return Err("A private state entry belongs to another user".into());
    }
    if mode & 0o077 != 0 {
        return Err("A private state entry is accessible to other users".into());
    }
    Ok(())
}

pub(super) fn verify_control(file: &File) -> Result<(), String> {
    let (owner, mode) = owner_and_mode(file)?;
    if owner != geteuid().as_raw() || mode & 0o777 != 0o700 {
        return Err(
            "Private control directory must be owned by its operator and have mode 0700".into(),
        );
    }
    Ok(())
}

pub(super) fn release(file: &File) {
    // A descriptor copied during process creation can outlive this file.
    let _ = rustix::fs::flock(file, rustix::fs::FlockOperation::Unlock);
}

pub(super) fn lease(file: &File) -> Result<(), String> {
    rustix::fs::flock(file, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| "Private state is already in use or cannot be locked".to_string())
}
