//! Clean room tests for project root containment and path security (I-01).

use sialki_kernel::gates::containment::{
    check_windows_reserved_and_ads, load_allowlist, read_contained_bytes, verify_path_containment,
    verify_project_identity, verify_project_root, ContainmentError, ProjectRoot,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> TempDir {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "sialki-containment-{}-{nanos}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn root(project_id: &str, dir: &TempDir) -> ProjectRoot {
    ProjectRoot::new(project_id, dir.path()).unwrap()
}

#[test]
fn reserved_device_names_rejected() {
    for name in ["CON", "NUL", "COM1", "con.txt", "CONIN$", "LPT9.log"] {
        let candidate = format!("C:\\proj\\{name}");
        let err = check_windows_reserved_and_ads(&candidate).unwrap_err();
        assert_eq!(err.reason, "RESERVED_DEVICE_NAME", "name: {name}");
        assert_eq!(err.exit_code, 3);
        assert_eq!(err.rule, "I-01");
    }
}

#[test]
fn alternate_data_stream_rejected() {
    let err = check_windows_reserved_and_ads("C:\\proj\\file.txt:stream").unwrap_err();
    assert_eq!(err.reason, "WINDOWS_ADS_REJECTED");
}

#[test]
fn unc_and_drive_relative_rejected() {
    for path in ["\\\\server\\share", "//server/share", "C:foo", "C:"] {
        let err = check_windows_reserved_and_ads(path).unwrap_err();
        assert_eq!(err.reason, "INVALID_PATH", "path: {path}");
    }
}

#[test]
fn unsafe_characters_rejected() {
    for path in [
        "",
        "C:\\a<b",
        "C:\\a|b",
        "C:\\a\"b",
        "C:\\a?b",
        "C:\\a*b",
        "C:\\a\u{1}b",
    ] {
        let err = check_windows_reserved_and_ads(path).unwrap_err();
        assert_eq!(err.reason, "INVALID_PATH", "path: {path:?}");
    }
}

#[test]
fn trailing_dot_or_space_rejected() {
    for path in ["C:\\proj\\name.", "C:\\proj\\name ", "C:\\proj\\aux "] {
        let err = check_windows_reserved_and_ads(path).unwrap_err();
        assert_eq!(err.reason, "INVALID_PATH", "path: {path}");
    }
}

#[test]
fn path_escape_outside_root_is_exit_three() {
    let inside = TempDir::new();
    let outside = TempDir::new();
    let root = root("PRJ-TEST", &inside);
    let escape = outside.path().join("secret.fdx");
    std::fs::write(&escape, b"x").unwrap();
    let err = verify_path_containment(&escape, &root).unwrap_err();
    assert_eq!(err.reason, "PATH_ESCAPE");
    assert_eq!(err.exit_code, 3);
    assert_eq!(err.rule, "I-01");
}

#[test]
fn contained_relative_path_resolves_inside_root() {
    let dir = TempDir::new();
    let root = root("PRJ-TEST", &dir);
    std::fs::write(dir.path().join("file.txt"), b"x").unwrap();
    let resolved = verify_path_containment(Path::new("file.txt"), &root).unwrap();
    assert!(resolved.is_absolute());
    assert!(resolved.starts_with(root.real_path()));
}

#[test]
fn lexical_parent_traversal_rejected_before_io() {
    let dir = TempDir::new();
    let root = root("PRJ-TEST", &dir);
    let err = read_contained_bytes(Path::new("../outside.txt"), &root, 1024).unwrap_err();
    assert_eq!(err.reason, "AMBIGUOUS_PATH");
}

#[test]
fn cross_project_write_rejected_with_exit_two() {
    let dir = TempDir::new();
    let root = root("PRJ-TEST", &dir);
    let err = verify_project_identity("PRJ-OTHER", &root).unwrap_err();
    assert_eq!(err.reason, "CROSS_PROJECT_WRITE");
    assert_eq!(err.exit_code, 2);
    assert!(verify_project_identity("PRJ-TEST", &root).is_ok());
}

#[test]
fn read_contained_bytes_enforces_byte_limit() {
    let dir = TempDir::new();
    let root = root("PRJ-TEST", &dir);
    let file = dir.path().join("data.bin");
    std::fs::write(&file, b"0123456789").unwrap();
    let err = read_contained_bytes(&file, &root, 9).unwrap_err();
    assert_eq!(err.reason, "INPUT_TOO_LARGE");
    assert_eq!(
        read_contained_bytes(&file, &root, 10).unwrap(),
        b"0123456789"
    );
}

#[test]
fn directory_read_rejected() {
    let dir = TempDir::new();
    let root = root("PRJ-TEST", &dir);
    let err = read_contained_bytes(dir.path(), &root, 1024).unwrap_err();
    assert_eq!(err.reason, "INVALID_FILE_KIND");
}

#[test]
fn project_root_argument_validation() {
    let dir = TempDir::new();
    let registered = root("PRJ-TEST", &dir);
    let allowlist = vec![registered.clone()];
    assert_eq!(
        verify_project_root("", &allowlist).unwrap_err().reason,
        "EMPTY_PROJECT"
    );
    assert_eq!(
        verify_project_root("relative/path", &allowlist)
            .unwrap_err()
            .reason,
        "RELATIVE_PATH_REJECTED"
    );
    assert_eq!(
        verify_project_root("\\\\server\\share", &allowlist)
            .unwrap_err()
            .reason,
        "UNC_REJECTED"
    );
    assert_eq!(
        verify_project_root("C:foo", &allowlist).unwrap_err().reason,
        "DRIVE_RELATIVE_REJECTED"
    );
    let unregistered = TempDir::new();
    let err = verify_project_root(unregistered.path().to_str().unwrap(), &allowlist).unwrap_err();
    assert_eq!(err.reason, "PATH_ESCAPE");
    let found = verify_project_root(dir.path().to_str().unwrap(), &allowlist).unwrap();
    assert_eq!(found.project_id(), "PRJ-TEST");
}

#[test]
fn allowlist_loads_closed_shape_and_rejects_invalid() {
    let dir = TempDir::new();
    let roots_file = dir.path().join("roots.json");
    let project_dir = TempDir::new();
    let valid = format!(
        "{{\"schema_version\":\"1.0.0\",\"roots\":[{{\"project_id\":\"PRJ-TEST\",\"path\":{}}}]}}",
        serde_json::to_string(project_dir.path().to_str().unwrap()).unwrap()
    );
    std::fs::write(&roots_file, valid.as_bytes()).unwrap();
    let allowlist = load_allowlist(&roots_file).unwrap();
    assert_eq!(allowlist.len(), 1);
    assert_eq!(allowlist[0].project_id(), "PRJ-TEST");

    let duplicate = format!(
        "{{\"schema_version\":\"1.0.0\",\"roots\":[{{\"project_id\":\"PRJ-TEST\",\"path\":{}}},{{\"project_id\":\"PRJ-TEST\",\"path\":{}}}]}}",
        serde_json::to_string(project_dir.path().to_str().unwrap()).unwrap(),
        serde_json::to_string(project_dir.path().to_str().unwrap()).unwrap()
    );
    std::fs::write(&roots_file, duplicate.as_bytes()).unwrap();
    assert_eq!(
        load_allowlist(&roots_file).unwrap_err().reason,
        "ALLOWLIST_INVALID"
    );

    std::fs::write(&roots_file, b"{\"schema_version\":\"9.9.9\",\"roots\":[]}").unwrap();
    assert_eq!(
        load_allowlist(&roots_file).unwrap_err().reason,
        "ALLOWLIST_INVALID"
    );

    std::fs::write(
        &roots_file,
        b"{\"schema_version\":\"1.0.0\",\"roots\":[{\"project_id\":\"PRJ-TEST\",\"path\":\"relative/dir\"}]}",
    )
    .unwrap();
    assert_eq!(
        load_allowlist(&roots_file).unwrap_err().reason,
        "ALLOWLIST_INVALID"
    );

    let missing = dir.path().join("absent.json");
    assert!(load_allowlist(&missing).unwrap().is_empty());
}

#[test]
fn symlink_escape_is_rejected() {
    let inside = TempDir::new();
    let outside = TempDir::new();
    let root = root("PRJ-TEST", &inside);
    let target = outside.path().join("secret.txt");
    std::fs::write(&target, b"secret").unwrap();
    let link = inside.path().join("link.txt");
    #[cfg(unix)]
    let created = std::os::unix::fs::symlink(&target, &link);
    #[cfg(windows)]
    let created = std::os::windows::fs::symlink_file(&target, &link);
    if created.is_err() {
        assert_ne!(std::env::var("CI").as_deref(), Ok("true"), "required symlink fixture: {created:?}");
        eprintln!("symlink creation unavailable on this host; escape covered by PATH_ESCAPE test");
        return;
    }
    let err = read_contained_bytes(&link, &root, 1024).unwrap_err();
    assert!(err.reason == "PATH_ESCAPE" || err.reason == "REPARSE_REJECTED");
}

#[test]
fn internal_symlink_is_rejected_before_reading() {
    let dir = TempDir::new();
    let root = root("PRJ-TEST", &dir);
    let original = dir.path().join("original");
    std::fs::create_dir(&original).unwrap();
    std::fs::write(original.join("data.bin"), b"contained data").unwrap();
    let link = dir.path().join("alias");
    #[cfg(unix)]
    let created = std::os::unix::fs::symlink(&original, &link);
    #[cfg(windows)]
    let created = std::os::windows::fs::symlink_dir(&original, &link);
    if created.is_err() {
        assert_ne!(std::env::var("CI").as_deref(), Ok("true"), "required symlink fixture: {created:?}");
        eprintln!("symlink creation unavailable on this host");
        return;
    }
    let error = read_contained_bytes(Path::new("alias/data.bin"), &root, 1024).unwrap_err();
    assert_eq!(error.reason, "REPARSE_REJECTED");
    let error = root
        .child_create("PRJ-CHILD", Path::new("alias/child"))
        .unwrap_err();
    assert_eq!(error.reason, "REPARSE_REJECTED");
    assert!(!original.join("child").exists());
}

#[test]
fn multiply_linked_file_is_rejected_on_all_platforms() {
    let inside = TempDir::new();
    let outside = TempDir::new();
    let root = root("PRJ-TEST", &inside);
    let outside_file = outside.path().join("original.bin");
    let linked_file = inside.path().join("linked.bin");
    std::fs::write(&outside_file, b"out of scope").unwrap();
    std::fs::hard_link(outside_file, &linked_file).unwrap();
    let error = read_contained_bytes(&linked_file, &root, 1024).unwrap_err();
    assert_eq!(error.reason, "INVALID_FILE_KIND");
}

#[test]
fn anchored_root_rejects_a_replacement_directory() {
    let dir = TempDir::new();
    let current = dir.path().join("current");
    let moved = dir.path().join("moved");
    std::fs::create_dir(&current).unwrap();
    let root = ProjectRoot::new("PRJ-TEST", &current).unwrap();
    std::fs::rename(&current, &moved).unwrap();
    std::fs::create_dir(&current).unwrap();
    std::fs::write(current.join("data.bin"), b"replacement").unwrap();
    let error = read_contained_bytes(Path::new("data.bin"), &root, 1024).unwrap_err();
    assert_eq!(error.reason, "PATH_ESCAPE");
}

#[cfg(windows)]
#[test]
fn verbatim_disk_root_is_admitted_and_network_roots_fail_closed() {
    let dir = TempDir::new();
    std::fs::write(dir.path().join("data.bin"), b"contained").unwrap();

    let verbatim = std::fs::canonicalize(dir.path()).unwrap();
    assert!(verbatim.to_string_lossy().starts_with(r"\\?\"));
    let root = ProjectRoot::new("PRJ-TEST", &verbatim).unwrap();
    let real = root.real_path().to_string_lossy().into_owned();
    assert!(!real.starts_with(r"\\"));
    assert_eq!(
        read_contained_bytes(Path::new("data.bin"), &root, 1024).unwrap(),
        b"contained"
    );
    assert_eq!(
        read_contained_bytes(&root.real_path().join("data.bin"), &root, 1024).unwrap(),
        b"contained"
    );
    let error = read_contained_bytes(&verbatim.join("data.bin"), &root, 1024).unwrap_err();
    assert_eq!(error.reason, "UNC_REJECTED");

    // The loopback share names the same directory, so admission would be a bypass.
    let (drive, rest) = real.split_once(':').unwrap();
    for network in [
        format!(r"\\localhost\{drive}${rest}"),
        format!(r"\\?\UNC\localhost\{drive}${rest}"),
    ] {
        let error = ProjectRoot::new("PRJ-TEST", Path::new(&network)).unwrap_err();
        assert_eq!(error.reason, "SAFE_IO_FAILED", "path: {network}");
    }
}

#[test]
fn child_project_is_opened_and_anchored_under_parent() {
    let dir = TempDir::new();
    let root = root("PRJ-TEST", &dir);
    let relative = Path::new("projects/child");
    let child = root.child_create("PRJ-CHILD", relative).unwrap();
    std::fs::write(child.root_path().join("data.bin"), b"child data").unwrap();
    let reopened = root.child_open("PRJ-CHILD", relative).unwrap();
    assert_eq!(reopened.project_id(), "PRJ-CHILD");
    assert_eq!(
        read_contained_bytes(Path::new("data.bin"), &reopened, 1024).unwrap(),
        b"child data"
    );
}

#[test]
fn containment_error_defaults() {
    let err = ContainmentError::new("message", "PATH_ESCAPE");
    assert_eq!(err.exit_code, 3);
    assert_eq!(err.rule, "I-01");
    assert_eq!(err.to_string(), "message");
}
