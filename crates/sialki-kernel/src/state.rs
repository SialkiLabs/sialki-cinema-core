//! Operator private state directory, kept apart from every review workspace.
//!
//! The ledger database, the host attester pins, the trusted evidence index
//! and the launch control files live here and nowhere else. The directory
//! must be owned by the operator, closed to every other principal, located
//! on a local volume and reachable only through ancestors that no other
//! unprivileged principal can replace. The whole handle chain stays open for
//! the lifetime of the service, and every read verifies the anchored
//! directory identity again, so a replaced directory fails closed.
//!
//! SQLite keeps its stock VFS. Safety comes from the directory rules plus a
//! check of the database and its sidecar files before the first open.

use crate::gates::containment::{open_contained_directory, ContainedDirectory, ProjectRoot};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

#[cfg(unix)]
#[path = "state/unix.rs"]
mod platform;
#[cfg(windows)]
#[path = "state/windows.rs"]
mod platform;

pub const LEDGER_FILE: &str = "sialki-ledger.db";
pub const CONTROL_DIRECTORY: &str = "control";
pub const HOST_ATTESTERS_FILE: &str = "host-attesters.json";
pub const TRUST_INDEX_FILE: &str = ".cinema-council/trusted-evidence.json";

const LEDGER_SUFFIXES: [&str; 4] = ["", "-wal", "-shm", "-journal"];

#[derive(Debug)]
pub struct PrivateState {
    root: ProjectRoot,
    guard: ContainedDirectory,
    _lease: File,
}

#[cfg(any(target_os = "ios", test))]
fn sandbox_descendants(chain: &[File], guard_depth: usize) -> Result<&[File], String> {
    if guard_depth != 1 || chain.is_empty() {
        return Err("Invalid private state sandbox chain".into());
    }
    Ok(&chain[guard_depth..])
}

impl Drop for PrivateState {
    fn drop(&mut self) {
        platform::release(&self._lease);
    }
}

fn fold(path: &Path) -> Vec<OsString> {
    path.components()
        .map(|part| {
            if cfg!(windows) {
                OsString::from(part.as_os_str().to_string_lossy().to_lowercase())
            } else {
                part.as_os_str().to_os_string()
            }
        })
        .collect()
}

fn bind(path: &Path) -> Result<(ProjectRoot, ContainedDirectory), String> {
    if !path.is_absolute() {
        return Err("Private state path must be absolute".into());
    }
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|_| "Private state directory is missing or unreadable".to_string())?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err("Private state path must be a real directory, never a link".into());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const REPARSE_POINT: u32 = 0x400;
        if metadata.file_attributes() & REPARSE_POINT != 0 {
            return Err("Private state path must not be a reparse point".into());
        }
    }
    let root = ProjectRoot::new("PRJ-STATE", path).map_err(|error| error.message)?;
    if fold(path) != fold(root.real_path()) {
        return Err(
            "Private state path must be canonical, with no links or short names in it".into(),
        );
    }
    let guard = open_contained_directory(Path::new("."), &root, false)
        .map_err(|error| error.message)?
        .ok_or_else(|| "Private state directory is missing".to_string())?;
    platform::verify_chain(root.real_path(), guard.chain())?;
    Ok((root, guard))
}

#[cfg(unix)]
pub fn verify_runtime_directory(path: &Path) -> Result<(), String> {
    bind(path).map(drop)
}

impl PrivateState {
    /// Creates a missing private state directory, then verifies it and its
    /// control directory. An existing directory is verified, never repaired.
    pub fn provision(path: &Path) -> Result<(), String> {
        #[cfg(target_os = "ios")]
        crate::gates::containment::validate_sandbox_root(path)
            .map_err(|_| "Invalid private state sandbox path".to_string())?;
        if !path.is_absolute() {
            return Err("Private state path must be absolute".into());
        }
        let parent = path.parent().ok_or("Private state must have a parent")?;
        let parent_root = ProjectRoot::new("PRJ-STATE", parent).map_err(|error| error.message)?;
        if fold(parent) != fold(parent_root.real_path()) {
            return Err("Private state parent must be canonical".into());
        }
        let parent_guard = open_contained_directory(Path::new("."), &parent_root, false)
            .map_err(|error| error.message)?
            .ok_or("Private state parent is missing")?;
        platform::verify_ancestors(parent_root.real_path(), parent_guard.chain())?;
        #[cfg(target_os = "ios")]
        platform::ensure_sandbox_child(parent_guard.chain(), path.file_name())?;
        #[cfg(not(target_os = "ios"))]
        match std::fs::symlink_metadata(path) {
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => platform::create_private(path)
                .map_err(|_| "Private state directory cannot be created".to_string())?,
            Err(_) => return Err("Private state directory is unreadable".into()),
        }
        let (root, _guard) = bind(path)?;
        #[cfg(target_os = "ios")]
        platform::ensure_sandbox_child(_guard.chain(), Some(OsStr::new(CONTROL_DIRECTORY)))?;
        #[cfg(not(target_os = "ios"))]
        if let Err(error) = platform::create_private(&root.real_path().join(CONTROL_DIRECTORY)) {
            if error.kind() != ErrorKind::AlreadyExists {
                return Err("Private control directory cannot be created".into());
            }
        }
        let control = open_contained_directory(Path::new(CONTROL_DIRECTORY), &root, false)
            .map_err(|error| error.message)?
            .ok_or_else(|| "Private control directory is unavailable".to_string())?;
        let handle = control
            .chain()
            .last()
            .ok_or_else(|| "Private control directory is unavailable".to_string())?;
        platform::verify_control(handle)
    }

    /// Opens a provisioned private state directory for one workspace.
    pub fn open(state_dir: &Path, workspace: &ProjectRoot) -> Result<Self, String> {
        let (root, guard) = bind(state_dir)?;
        let state = fold(root.real_path());
        let work = fold(workspace.real_path());
        if state.starts_with(&work) || work.starts_with(&state) {
            return Err(
                "Private state and the project workspace must not contain each other".into(),
            );
        }
        let name = OsStr::new("daemon.lock");
        let lease = match guard.create_file(name) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::AlreadyExists => guard
                .open_file(name)
                .map_err(|_| "Private state lease cannot be opened".to_string())?,
            Err(_) => return Err("Private state lease cannot be created".into()),
        };
        platform::verify_entry(&lease)?;
        platform::lease(&lease)?;
        Ok(PrivateState {
            root,
            guard,
            _lease: lease,
        })
    }

    pub fn path(&self) -> &Path {
        self.root.real_path()
    }

    /// Verifies the database and its sidecar files, then returns the path
    /// that the stock SQLite VFS may open.
    pub fn ledger_path(&self) -> Result<PathBuf, String> {
        self.verify()?;
        let mut database = false;
        for suffix in LEDGER_SUFFIXES {
            let name = format!("{LEDGER_FILE}{suffix}");
            match self.guard.open_file(OsStr::new(&name)) {
                Ok(file) => {
                    platform::verify_entry(&file)?;
                    if suffix.is_empty() {
                        database = true;
                    } else if !database {
                        return Err(format!("Ledger file {name} exists without its database"));
                    }
                }
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(_) => {
                    return Err(format!(
                        "Ledger file {name} is a link, has several links, is busy or is not a regular file"
                    ))
                }
            }
        }
        if !database {
            self.guard
                .create_file(OsStr::new(LEDGER_FILE))
                .map_err(|_| "Ledger database could not be created privately".to_string())?;
        }
        Ok(self.root.real_path().join(LEDGER_FILE))
    }

    pub(crate) fn verify(&self) -> Result<(), String> {
        let current = open_contained_directory(Path::new("."), &self.root, false)
            .map_err(|error| error.message)?
            .ok_or_else(|| "Private state directory disappeared".to_string())?;
        platform::verify_chain(self.root.real_path(), current.chain())
    }

    /// Reads one operator file through the anchored directory chain. A
    /// missing file or directory yields `None`.
    pub(crate) fn read_private(
        &self,
        relative: &Path,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, String> {
        self.verify()?;
        let (Some(parent), Some(name)) = (relative.parent(), relative.file_name()) else {
            return Err("Private state file name is invalid".into());
        };
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let Some(directory) =
            open_contained_directory(parent, &self.root, false).map_err(|error| error.message)?
        else {
            return Ok(None);
        };
        let chain = directory.chain();
        #[cfg(target_os = "ios")]
        let descendants = sandbox_descendants(chain, self.guard.chain().len())?;
        #[cfg(not(target_os = "ios"))]
        let descendants = chain.get(self.guard.chain().len()..).unwrap_or(&[]);
        for handle in descendants {
            platform::verify_entry(handle)?;
        }
        let file = match directory.open_file(name) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(_) => {
                return Err("Private state file is a link or is not a single regular file".into())
            }
        };
        platform::verify_entry(&file)?;
        let mut data = Vec::new();
        file.take((max_bytes as u64).saturating_add(1))
            .read_to_end(&mut data)
            .map_err(|_| "Private state file is unreadable".to_string())?;
        if data.len() > max_bytes {
            return Err("Private state file exceeds its byte limit".into());
        }
        Ok(Some(data))
    }
}

#[cfg(test)]
pub(crate) mod tests;

#[test]
fn sandbox_reads_skip_only_the_verified_root() {
    let fixture = tests::StateFixture::new();
    let state = fixture.open();
    let control = open_contained_directory(Path::new(CONTROL_DIRECTORY), &state.root, false)
        .unwrap()
        .unwrap();
    let chain = control.chain();
    assert_eq!(chain.len(), state.guard.chain().len() + 1);
    let sandbox = &chain[chain.len() - 2..];
    assert!(sandbox_descendants(&sandbox[..1], 1).unwrap().is_empty());
    let nested = sandbox_descendants(sandbox, 1).unwrap();
    assert_eq!(nested.len(), 1);
    assert!(std::ptr::eq(&nested[0], &sandbox[1]));
    assert!(sandbox_descendants(&[], 1).is_err());
    assert!(sandbox_descendants(sandbox, 0).is_err());
    assert!(sandbox_descendants(sandbox, 2).is_err());
}
