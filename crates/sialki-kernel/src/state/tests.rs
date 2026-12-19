use super::*;
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) struct StateFixture {
    base: PathBuf,
    pub workspace: PathBuf,
    pub private: PathBuf,
}

impl StateFixture {
    pub fn new() -> Self {
        #[cfg(windows)]
        let parent = PathBuf::from(std::env::var_os("USERPROFILE").expect("Windows user profile"));
        #[cfg(unix)]
        let parent = std::env::temp_dir();
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let base = parent
            .canonicalize()
            .unwrap()
            .join(format!("sialki-test-{}-{time}-{id}", std::process::id()));
        #[cfg(windows)]
        let base = PathBuf::from(base.to_str().unwrap().trim_start_matches(r"\\?\"));
        platform::create_private(&base).unwrap();
        let workspace = base.join("workspace");
        let private = base.join("state");
        fs::create_dir(&workspace).unwrap();
        PrivateState::provision(&private).unwrap();
        Self {
            base,
            workspace,
            private,
        }
    }

    pub(crate) fn open(&self) -> PrivateState {
        let workspace = ProjectRoot::new("PRJ-TEST", &self.workspace).unwrap();
        PrivateState::open(&self.private, &workspace).unwrap()
    }
}

impl Drop for StateFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

#[test]
fn insecure_state_is_refused_and_state_cannot_be_inside_workspace() {
    let fixture = StateFixture::new();
    let root = ProjectRoot::new("PRJ-TEST", &fixture.workspace).unwrap();
    let inside = fixture.workspace.join("state");
    PrivateState::provision(&inside).unwrap();
    assert!(PrivateState::open(&inside, &root).is_err());
    #[cfg(unix)]
    let insecure = {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fixture.private, fs::Permissions::from_mode(0o755)).unwrap();
        fixture.private.clone()
    };
    #[cfg(windows)]
    let insecure = {
        let path = fixture.base.join("insecure");
        fs::create_dir(&path).unwrap();
        path
    };
    assert!(PrivateState::open(&insecure, &root).is_err());
}

#[test]
fn private_state_lease_pins_ancestor_and_excludes_second_daemon() {
    let fixture = StateFixture::new();
    let state = fixture.open();
    let root = ProjectRoot::new("PRJ-TEST", &fixture.workspace).unwrap();
    assert!(PrivateState::open(&fixture.private, &root).is_err());
    drop(root);
    let shifted = fixture.base.with_extension("moved");
    #[cfg(windows)]
    assert!(fs::rename(&fixture.base, &shifted).is_err());
    #[cfg(unix)]
    {
        fs::rename(&fixture.base, &shifted).unwrap();
        fs::create_dir(&fixture.base).unwrap();
        fs::create_dir(&fixture.private).unwrap();
        assert!(state.ledger_path().is_err());
        fs::remove_dir(&fixture.private).unwrap();
        fs::remove_dir(&fixture.base).unwrap();
        fs::rename(&shifted, &fixture.base).unwrap();
    }
    drop(state);
    let _reopened = fixture.open();
}

#[cfg(unix)]
#[test]
fn private_state_releases_lease_while_duplicate_remains_open() {
    let fixture = StateFixture::new();
    let root = ProjectRoot::new("PRJ-TEST", &fixture.workspace).unwrap();
    let state = fixture.open();
    let duplicate = state._lease.try_clone().unwrap();
    drop(state);

    let reopened = fixture.open();
    assert_eq!(
        PrivateState::open(&fixture.private, &root).unwrap_err(),
        "Private state is already in use or cannot be locked"
    );
    drop(reopened);
    let _next = fixture.open();
    drop(duplicate);
}

#[test]
fn ledger_and_all_sidecars_reject_hard_links() {
    for suffix in LEDGER_SUFFIXES {
        let fixture = StateFixture::new();
        if !suffix.is_empty() {
            fixture.open().ledger_path().unwrap();
        }
        let target = fixture.workspace.join("target");
        fs::write(&target, b"sentinel").unwrap();
        let name = fixture.private.join(format!("{LEDGER_FILE}{suffix}"));
        fs::hard_link(&target, &name).unwrap();
        assert!(fixture.open().ledger_path().is_err(), "accepted {name:?}");
        assert_eq!(fs::read(&target).unwrap(), b"sentinel");
    }
}

#[test]
fn ledger_and_all_sidecars_reject_symlinks() {
    for suffix in LEDGER_SUFFIXES {
        let fixture = StateFixture::new();
        if !suffix.is_empty() {
            fixture.open().ledger_path().unwrap();
        }
        let target = fixture.workspace.join("target");
        fs::write(&target, b"sentinel").unwrap();
        let name = fixture.private.join(format!("{LEDGER_FILE}{suffix}"));
        #[cfg(unix)]
        let link = std::os::unix::fs::symlink(&target, &name);
        #[cfg(windows)]
        let link = std::os::windows::fs::symlink_file(&target, &name);
        if let Err(error) = link {
            assert_ne!(
                std::env::var("CI").as_deref(),
                Ok("true"),
                "required symlink fixture: {error}"
            );
            return;
        }
        assert!(fixture.open().ledger_path().is_err(), "accepted {name:?}");
        assert_eq!(fs::read(&target).unwrap(), b"sentinel");
    }
}

#[cfg(target_os = "macos")]
#[test]
fn private_state_refuses_extended_grants_on_its_ancestor() {
    let fixture = StateFixture::new();
    let workspace = ProjectRoot::new("PRJ-TEST", &fixture.workspace).unwrap();
    let status = std::process::Command::new("/bin/chmod")
        .args(["+a", "everyone allow delete_child"])
        .arg(&fixture.base)
        .status()
        .unwrap();
    assert!(status.success(), "required macOS access list fixture");
    assert!(PrivateState::open(&fixture.private, &workspace).is_err());
}
