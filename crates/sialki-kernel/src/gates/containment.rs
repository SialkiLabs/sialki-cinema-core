//! Project root containment and path security gate (I-01).
//!
//! Clean room port of the frozen oracle containment semantics: lexical
//! Windows path hazards, UNC and drive relative rejection, reserved device
//! names, alternate data streams, realpath containment against the project
//! root, closed allowlist loading and bounded contained reads.
//!
//! File I/O retains the opened directory chain and validates the opened
//! file. Unix descends from the volume root or the iOS sandbox directory.
//! Windows holds the directory handles against write and delete opens.

use crate::canonical::parse_ijson;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

#[cfg(unix)]
#[path = "containment/unix.rs"]
mod platform;
#[cfg(windows)]
#[path = "containment/windows.rs"]
mod platform;

const WIN_RESERVED_NAMES: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

pub const MAX_CONTAINED_BYTES: usize = 64 * 1024 * 1024;

/// Publish complete bytes without replacing an existing directory entry.
/// Each component is opened relative to the previous directory handle.
pub fn publish_new(
    home: &Path,
    folder: &str,
    name: &str,
    temporary: &str,
    bytes: &[u8],
) -> io::Result<()> {
    for part in [folder, name, temporary] {
        if part.is_empty()
            || part.len() > 120
            || part.ends_with(['.', ' '])
            || !part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b" ._-".contains(&b))
            || check_windows_reserved_and_ads(part).is_err()
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
    }
    let mut dir = platform::Directory::open_absolute(home)?;
    dir.enter(OsStr::new(folder), true)?;
    dir.publish(OsStr::new(temporary), OsStr::new(name), bytes)
}

#[derive(Debug, Clone)]
pub struct ContainmentError {
    pub message: String,
    pub exit_code: i64,
    pub rule: String,
    pub reason: String,
}

impl ContainmentError {
    pub fn new(message: &str, reason: &str) -> Self {
        Self::with_exit(message, 3, reason)
    }

    pub fn with_exit(message: &str, exit_code: i64, reason: &str) -> Self {
        ContainmentError {
            message: message.to_string(),
            exit_code,
            rule: "I-01".to_string(),
            reason: reason.to_string(),
        }
    }
}

impl fmt::Display for ContainmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ContainmentError {}

#[derive(Debug, Clone)]
pub struct ProjectRoot {
    project_id: String,
    root_path: PathBuf,
    absolute_path: PathBuf,
    real_path: PathBuf,
    anchor: Arc<File>,
}

// Inspect the original bytes before Path can discard dots or empty components.
#[cfg(any(target_os = "ios", test))]
pub(crate) fn validate_sandbox_root(path: &Path) -> io::Result<()> {
    let bytes = path.as_os_str().as_encoded_bytes();
    let Some(rest) = bytes.strip_prefix(b"/") else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    if rest
        .split(|&byte| byte == b'/')
        .any(|part| part.is_empty() || part == b"." || part == b".." || part.contains(&0))
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(())
}

impl ProjectRoot {
    pub fn new(project_id: &str, root_path: &Path) -> Result<Self, ContainmentError> {
        #[cfg(target_os = "ios")]
        validate_sandbox_root(root_path).map_err(containment_io_error)?;
        let absolute_path = std::path::absolute(root_path).map_err(containment_io_error)?;
        let real_path = std::fs::canonicalize(&absolute_path)
            .map(strip_verbatim)
            .map_err(containment_io_error)?;
        #[cfg(target_os = "ios")]
        if root_path.as_os_str() != real_path.as_os_str() {
            return Err(ContainmentError::new(
                "Sandbox root must be canonical",
                "INVALID_PATH",
            ));
        }
        let directory =
            platform::Directory::open_absolute(&real_path).map_err(containment_io_error)?;
        Self::bind(
            project_id,
            root_path.to_path_buf(),
            absolute_path,
            real_path,
            &directory,
        )
    }

    fn bind(
        project_id: &str,
        root_path: PathBuf,
        absolute_path: PathBuf,
        real_path: PathBuf,
        directory: &platform::Directory,
    ) -> Result<Self, ContainmentError> {
        let anchor = directory.anchor().map_err(containment_io_error)?;
        Ok(ProjectRoot {
            project_id: project_id.to_string(),
            root_path,
            absolute_path,
            real_path,
            anchor: Arc::new(anchor),
        })
    }

    pub fn child_create(&self, project_id: &str, path: &Path) -> Result<Self, ContainmentError> {
        self.child(project_id, path, true)
    }

    pub fn child_open(&self, project_id: &str, path: &Path) -> Result<Self, ContainmentError> {
        self.child(project_id, path, false)
    }

    fn child(&self, project_id: &str, path: &Path, create: bool) -> Result<Self, ContainmentError> {
        let relative = contained_relative(path, self)?;
        if relative.as_os_str().is_empty() {
            return Err(ContainmentError::new(
                "Project root is not a child",
                "INVALID_FILE_KIND",
            ));
        }
        let directory = descend(self, &relative, create)?.ok_or_else(|| {
            ContainmentError::new("Contained project directory is missing", "SAFE_IO_FAILED")
        })?;
        Self::bind(
            project_id,
            self.root_path.join(&relative),
            self.absolute_path.join(&relative),
            self.real_path.join(relative),
            &directory.0,
        )
    }

    pub fn project_id(&self) -> &str {
        &self.project_id
    }

    pub fn root_path(&self) -> &Path {
        &self.root_path
    }

    pub fn real_path(&self) -> &Path {
        &self.real_path
    }
}

pub fn is_unc_path(path_str: &str) -> bool {
    let norm = path_str.replace('/', "\\");
    norm.starts_with("\\\\")
}

pub fn is_drive_relative(path_str: &str) -> bool {
    let bytes = path_str.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' {
        return bytes.len() == 2 || (bytes[2] != b'/' && bytes[2] != b'\\');
    }
    false
}

pub fn check_windows_reserved_and_ads(path_str: &str) -> Result<(), ContainmentError> {
    if path_str.is_empty() || path_str.chars().any(|c| c < ' ' || "<>\"|?*".contains(c)) {
        return Err(ContainmentError::new(
            "Empty or unsafe path characters",
            "INVALID_PATH",
        ));
    }
    if is_unc_path(path_str) || is_drive_relative(path_str) {
        return Err(ContainmentError::new(
            "Network, device or drive-relative path rejected",
            "INVALID_PATH",
        ));
    }
    let bytes = path_str.as_bytes();
    let after_drive = if bytes.len() >= 2 && bytes[1] == b':' {
        &path_str[2..]
    } else {
        path_str
    };
    if after_drive.contains(':') {
        return Err(ContainmentError::new(
            &format!("Windows Alternate Data Stream (ADS) syntax detected: {path_str:?}"),
            "WINDOWS_ADS_REJECTED",
        ));
    }
    for part in path_str.split(['\\', '/']) {
        if part.is_empty() || part == "." || part == ".." {
            continue;
        }
        if part.ends_with(' ') || part.ends_with('.') {
            return Err(ContainmentError::new(
                "Ambiguous trailing dot/space in path",
                "INVALID_PATH",
            ));
        }
        let base_name = part.split('.').next().unwrap_or("").trim_end_matches(' ');
        let base_name = base_name
            .to_uppercase()
            .replace('\u{b9}', "1")
            .replace('\u{b2}', "2")
            .replace('\u{b3}', "3");
        if WIN_RESERVED_NAMES.contains(&base_name.as_str())
            || base_name == "CONIN$"
            || base_name == "CONOUT$"
        {
            return Err(ContainmentError::new(
                &format!("Windows reserved device name detected: {part:?}"),
                "RESERVED_DEVICE_NAME",
            ));
        }
    }
    Ok(())
}

fn strip_verbatim(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        use std::path::Prefix;
        let mut parts = path.components();
        if let (Some(Component::Prefix(prefix)), Some(Component::RootDir)) =
            (parts.next(), parts.next())
        {
            if let Prefix::VerbatimDisk(drive) = prefix.kind() {
                let root = PathBuf::from(format!("{}:\\", char::from(drive)));
                return root.join(parts.as_path());
            }
        }
    }
    path
}

fn resolve_real(path: &Path) -> Result<PathBuf, ContainmentError> {
    if let Ok(real) = std::fs::canonicalize(path) {
        return Ok(strip_verbatim(real));
    }
    let parent = path
        .parent()
        .ok_or_else(|| ContainmentError::new("Path cannot be resolved", "INVALID_PATH"))?;
    let name = path
        .file_name()
        .ok_or_else(|| ContainmentError::new("Path cannot be resolved", "INVALID_PATH"))?;
    if parent == path {
        return Err(ContainmentError::new(
            "Path cannot be resolved",
            "INVALID_PATH",
        ));
    }
    Ok(resolve_real(parent)?.join(name))
}

fn normcase(text: &str) -> String {
    if cfg!(windows) {
        text.to_lowercase()
    } else {
        text.to_string()
    }
}

fn strip_registered_root<'a>(path: &'a Path, root: &Path) -> Option<&'a Path> {
    if let Ok(relative) = path.strip_prefix(root) {
        return Some(relative);
    }
    #[cfg(windows)]
    {
        let mut candidate = path.components();
        for prefix in root.components() {
            let part = candidate.next()?;
            if part != prefix
                && part.as_os_str().to_str()?.to_lowercase()
                    != prefix.as_os_str().to_str()?.to_lowercase()
            {
                return None;
            }
        }
        Some(candidate.as_path())
    }
    #[cfg(unix)]
    None
}

fn contained_relative(candidate: &Path, root: &ProjectRoot) -> Result<PathBuf, ContainmentError> {
    let raw_str = candidate.to_string_lossy();
    if is_unc_path(&raw_str) {
        return Err(ContainmentError::new(
            &format!("UNC candidate path rejected: {raw_str:?}"),
            "UNC_REJECTED",
        ));
    }
    check_windows_reserved_and_ads(&raw_str)?;
    if raw_str.split(['\\', '/']).any(|part| part == "..") {
        return Err(ContainmentError::new(
            "Lexical parent traversal is not an admitted file path",
            "AMBIGUOUS_PATH",
        ));
    }
    let relative = if candidate.is_absolute() {
        strip_registered_root(candidate, &root.absolute_path)
            .or_else(|| strip_registered_root(candidate, &root.real_path))
            .ok_or_else(|| {
                ContainmentError::new("Candidate is outside the project", "PATH_ESCAPE")
            })?
    } else {
        candidate
    };
    let mut clean = PathBuf::new();
    for component in relative.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(name) => clean.push(name),
            _ => {
                return Err(ContainmentError::new(
                    "Unsupported path component",
                    "INVALID_PATH",
                ))
            }
        }
    }
    Ok(clean)
}

pub fn verify_path_containment(
    candidate: &Path,
    root: &ProjectRoot,
) -> Result<PathBuf, ContainmentError> {
    let relative = contained_relative(candidate, root)?;
    if let (Some(parent), Some(name)) = (relative.parent(), relative.file_name()) {
        if let Some(directory) = descend(root, parent, false)? {
            directory.entry_exists(name)?;
        }
    }
    Ok(root.real_path.join(relative))
}

pub fn verify_project_root(
    project_arg: &str,
    allowlist: &[ProjectRoot],
) -> Result<ProjectRoot, ContainmentError> {
    if project_arg.trim().is_empty() {
        return Err(ContainmentError::new(
            "Project root argument cannot be empty",
            "EMPTY_PROJECT",
        ));
    }
    if is_unc_path(project_arg) {
        return Err(ContainmentError::new(
            &format!("UNC paths rejected for --project: {project_arg:?}"),
            "UNC_REJECTED",
        ));
    }
    if is_drive_relative(project_arg) {
        return Err(ContainmentError::new(
            &format!("Drive-relative paths rejected for --project: {project_arg:?}"),
            "DRIVE_RELATIVE_REJECTED",
        ));
    }
    let path = Path::new(project_arg);
    if !path.is_absolute() {
        return Err(ContainmentError::new(
            &format!("Relative paths rejected for --project: {project_arg:?}"),
            "RELATIVE_PATH_REJECTED",
        ));
    }
    check_windows_reserved_and_ads(project_arg)?;
    let candidate_real = resolve_real(path)?;
    for entry in allowlist {
        if normcase(&candidate_real.to_string_lossy())
            == normcase(&entry.real_path.to_string_lossy())
        {
            return Ok(entry.clone());
        }
    }
    Err(ContainmentError::new(
        &format!("Project path {candidate_real:?} is not registered in allowlist"),
        "PATH_ESCAPE",
    ))
}

pub fn verify_project_identity(
    artifact_project_id: &str,
    root: &ProjectRoot,
) -> Result<(), ContainmentError> {
    if artifact_project_id != root.project_id {
        return Err(ContainmentError::with_exit(
            &format!(
                "Cross-project write rejected: artifact project_id {artifact_project_id:?} != registered root {:?}",
                root.project_id
            ),
            2,
            "CROSS_PROJECT_WRITE",
        ));
    }
    Ok(())
}

fn containment_io_error(error: io::Error) -> ContainmentError {
    match error.kind() {
        io::ErrorKind::InvalidData => {
            ContainmentError::new("Symlink or reparse point rejected", "REPARSE_REJECTED")
        }
        io::ErrorKind::NotADirectory | io::ErrorKind::IsADirectory => ContainmentError::new(
            "Unexpected file kind or multiply linked file rejected",
            "INVALID_FILE_KIND",
        ),
        _ => ContainmentError::new("Contained I/O failed", "SAFE_IO_FAILED"),
    }
}

fn descend(
    root: &ProjectRoot,
    relative: &Path,
    create: bool,
) -> Result<Option<ContainedDirectory>, ContainmentError> {
    let mut directory =
        platform::Directory::open_absolute(&root.real_path).map_err(containment_io_error)?;
    if !directory
        .matches(&root.anchor)
        .map_err(containment_io_error)?
    {
        return Err(ContainmentError::new(
            "Registered project root was replaced",
            "PATH_ESCAPE",
        ));
    }
    for name in relative {
        match directory.enter(name, create) {
            Err(error) if !create && error.kind() == io::ErrorKind::NotFound => return Ok(None),
            result => result.map_err(containment_io_error)?,
        }
    }
    Ok(Some(ContainedDirectory(directory)))
}

#[derive(Debug)]
pub(crate) struct ContainedDirectory(platform::Directory);

impl ContainedDirectory {
    pub(crate) fn names(&self) -> io::Result<impl Iterator<Item = io::Result<OsString>> + '_> {
        self.0.names()
    }

    pub(crate) fn entry_exists(&self, name: &OsStr) -> Result<bool, ContainmentError> {
        self.0.entry_exists(name).map_err(containment_io_error)
    }

    pub(crate) fn read_file(
        &self,
        name: &OsStr,
        max_bytes: usize,
    ) -> Result<Vec<u8>, ContainmentError> {
        let file = self.0.open_file(name).map_err(containment_io_error)?;
        let mut data = Vec::new();
        file.take((max_bytes as u64).saturating_add(1))
            .read_to_end(&mut data)
            .map_err(containment_io_error)?;
        if data.len() > max_bytes {
            return Err(ContainmentError::new(
                "Input exceeds byte limit",
                "INPUT_TOO_LARGE",
            ));
        }
        Ok(data)
    }

    pub(crate) fn create_file(&self, name: &OsStr) -> io::Result<File> {
        self.0.create_file(name)
    }

    /// Opens a regular file that has exactly one link, never through a link.
    pub(crate) fn open_file(&self, name: &OsStr) -> io::Result<File> {
        self.0.open_file(name)
    }

    pub(crate) fn remove_file(&self, name: &OsStr) -> io::Result<()> {
        self.0.remove_file(name)
    }

    pub(crate) fn sync(&self) -> io::Result<()> {
        #[cfg(unix)]
        self.0.handles().last().expect("open directory").sync_all()?;
        Ok(())
    }

    /// Handles start at the sandbox directory on iOS and the volume root elsewhere.
    pub(crate) fn chain(&self) -> &[File] {
        self.0.handles()
    }
}

pub(crate) fn open_contained_directory(
    path: &Path,
    root: &ProjectRoot,
    create: bool,
) -> Result<Option<ContainedDirectory>, ContainmentError> {
    descend(root, &contained_relative(path, root)?, create)
}

pub fn read_contained_bytes(
    path: &Path,
    root: &ProjectRoot,
    max_bytes: usize,
) -> Result<Vec<u8>, ContainmentError> {
    if max_bytes < 1 {
        return Err(ContainmentError::new(
            "Read limit must be positive",
            "INVALID_PATH",
        ));
    }
    let relative = contained_relative(path, root)?;
    let (Some(parent), Some(name)) = (relative.parent(), relative.file_name()) else {
        return Err(ContainmentError::new(
            "Project root is not a file",
            "INVALID_FILE_KIND",
        ));
    };
    let directory = descend(root, parent, false)?.ok_or_else(|| {
        ContainmentError::new("Contained file directory is missing", "SAFE_IO_FAILED")
    })?;
    directory.read_file(name, max_bytes)
}

pub fn load_allowlist(roots_file: &Path) -> Result<Vec<ProjectRoot>, ContainmentError> {
    if !roots_file.exists() {
        return Ok(Vec::new());
    }
    let configuration_root = roots_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let configuration_root = if configuration_root.is_absolute() {
        configuration_root
    } else {
        std::env::current_dir()
            .map_err(|_| ContainmentError::new("Contained I/O failed (cwd)", "SAFE_IO_FAILED"))?
            .join(configuration_root)
    };
    let trusted = ProjectRoot::new("PRJ-INSTALLATION", &configuration_root)?;
    let raw = read_contained_bytes(
        &std::path::absolute(roots_file).map_err(containment_io_error)?,
        &trusted,
        MAX_CONTAINED_BYTES,
    )?;
    let text = std::str::from_utf8(&raw).map_err(|_| {
        ContainmentError::new("Installation root allowlist rejected", "ALLOWLIST_INVALID")
    })?;
    let data = parse_ijson(text).map_err(|_| {
        ContainmentError::new("Installation root allowlist rejected", "ALLOWLIST_INVALID")
    })?;
    validate_allowlist(&data)
}

fn allowlist_invalid() -> ContainmentError {
    ContainmentError::new("Installation root allowlist rejected", "ALLOWLIST_INVALID")
}

fn validate_allowlist(data: &serde_json::Value) -> Result<Vec<ProjectRoot>, ContainmentError> {
    let object = data.as_object().ok_or_else(allowlist_invalid)?;
    let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    if keys != ["roots", "schema_version"] {
        return Err(allowlist_invalid());
    }
    let schema = object["schema_version"]
        .as_str()
        .ok_or_else(allowlist_invalid)?;
    if schema != "1.0.0" && schema != "1.1.0" {
        return Err(allowlist_invalid());
    }
    let entries = object["roots"].as_array().ok_or_else(allowlist_invalid)?;
    if entries.len() > 10000 {
        return Err(allowlist_invalid());
    }
    let project_id_pattern = regex::Regex::new(r"^[A-Z][A-Z0-9]*-[A-Za-z0-9][A-Za-z0-9_-]{0,95}$")
        .expect("static allowlist pattern");
    let mut allowlist = Vec::new();
    let mut paths: Vec<String> = Vec::new();
    let mut project_ids: Vec<String> = Vec::new();
    for entry in entries {
        let entry = entry.as_object().ok_or_else(allowlist_invalid)?;
        if !entry.contains_key("project_id") || !entry.contains_key("path") {
            return Err(allowlist_invalid());
        }
        if entry
            .keys()
            .any(|k| k != "project_id" && k != "path" && k != "description")
        {
            return Err(allowlist_invalid());
        }
        let project_id = entry["project_id"].as_str().ok_or_else(allowlist_invalid)?;
        if !project_id_pattern.is_match(project_id) {
            return Err(allowlist_invalid());
        }
        let raw_path = entry["path"].as_str().ok_or_else(allowlist_invalid)?;
        if !Path::new(raw_path).is_absolute() {
            return Err(allowlist_invalid());
        }
        if let Some(description) = entry.get("description") {
            let description = description.as_str().ok_or_else(allowlist_invalid)?;
            if description.chars().count() > 8192 {
                return Err(allowlist_invalid());
            }
        }
        check_windows_reserved_and_ads(raw_path)?;
        let root =
            ProjectRoot::new(project_id, Path::new(raw_path)).map_err(|_| allowlist_invalid())?;
        let canonical_path = normcase(&root.real_path().to_string_lossy());
        if paths.contains(&canonical_path) || project_ids.iter().any(|id| id == project_id) {
            return Err(allowlist_invalid());
        }
        paths.push(canonical_path);
        project_ids.push(project_id.to_string());
        allowlist.push(root);
    }
    Ok(allowlist)
}

#[cfg(test)]
mod pin_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn sandbox_root_requires_absolute_normal_components() {
        for path in [
            "",
            ".",
            "..",
            "relative",
            "/",
            "//",
            "//app",
            "/app/",
            "/app//data",
            "/./app",
            "/app/.",
            "/app/./data",
            "/app/..",
            "/app/../data",
            "/app/\0data",
        ] {
            assert_eq!(
                validate_sandbox_root(Path::new(path)).unwrap_err().kind(),
                io::ErrorKind::InvalidInput,
                "{path:?}"
            );
        }
        for path in ["/app", "/private/var/mobile/App Data", "/app/.state"] {
            validate_sandbox_root(Path::new(path)).unwrap();
        }
    }

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let suffix = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "sialki-pins-{}-{suffix}-{}",
                std::process::id(),
                NEXT_DIR.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn ancestor_pin_keeps_reads_and_creates_on_the_admitted_directory() {
        let dir = TestDirectory::new();
        let root = ProjectRoot::new("PRJ-PINS", &dir.0).unwrap();
        let original = dir.0.join("outer/inner");
        let moved = dir.0.join("moved/inner");
        std::fs::create_dir_all(&original).unwrap();
        std::fs::write(original.join("read.txt"), b"original").unwrap();
        let pins = open_contained_directory(Path::new("outer/inner"), &root, false)
            .unwrap()
            .unwrap();

        #[cfg(unix)]
        let admitted = {
            std::fs::rename(original.parent().unwrap(), moved.parent().unwrap()).unwrap();
            std::fs::create_dir_all(&original).unwrap();
            std::fs::write(original.join("read.txt"), b"replacement").unwrap();
            moved.clone()
        };
        #[cfg(windows)]
        let admitted = {
            let error = std::fs::rename(original.parent().unwrap(), moved.parent().unwrap());
            assert!(error.is_err());
            original.clone()
        };

        assert_eq!(
            pins.read_file(OsStr::new("read.txt"), 24).unwrap(),
            b"original"
        );
        pins.create_file(OsStr::new("write.txt"))
            .unwrap()
            .sync_all()
            .unwrap();
        assert!(admitted.join("write.txt").is_file());
        #[cfg(unix)]
        assert!(!original.join("write.txt").exists());
        drop(pins);

        #[cfg(windows)]
        {
            std::fs::rename(original.parent().unwrap(), moved.parent().unwrap()).unwrap();
            assert!(moved.join("write.txt").is_file());
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn sandbox_chain_starts_at_the_admitted_directory() {
        use std::os::unix::fs::symlink;
        let fixture = TestDirectory::new();
        let base = fixture.0.canonicalize().unwrap();
        let root = base.join("root");
        let alias = base.join("alias");
        std::fs::create_dir_all(root.join("child")).unwrap();
        symlink(&root, &alias).unwrap();
        std::fs::write(base.join("file"), b"data").unwrap();
        for path in [alias.clone(), alias.join("child"), base.join("file")] {
            assert!(platform::Directory::open_sandbox(&path).is_err());
        }
        let mut dir = platform::Directory::open_sandbox(&root).unwrap();
        assert_eq!(dir.handles().len(), 1);
        let anchor = dir.anchor().unwrap();
        assert!(dir.matches(&anchor).unwrap());
        symlink(root.join("child"), root.join("link")).unwrap();
        assert!(dir.enter(OsStr::new("link"), false).is_err());
        dir.enter(OsStr::new("child"), false).unwrap();
        assert_eq!(dir.handles().len(), 2);
        std::fs::rename(&root, base.join("old")).unwrap();
        std::fs::create_dir(&root).unwrap();
        let replacement = platform::Directory::open_sandbox(&root).unwrap();
        assert!(!replacement.matches(&anchor).unwrap());
    }

    #[cfg(windows)]
    #[test]
    fn only_plain_disk_roots_are_opened() {
        assert_eq!(
            strip_verbatim(PathBuf::from(r"\\?\C:\project\data")),
            PathBuf::from(r"C:\project\data")
        );
        let network = PathBuf::from(r"\\?\UNC\server\share\project");
        assert_eq!(strip_verbatim(network.clone()), network);
        for path in [
            r"\\server\share\project",
            r"\\?\UNC\server\share\project",
            r"\\?\C:\project",
            r"\\.\C:\project",
            r"C:project",
            r"\project",
        ] {
            let error = platform::Directory::open_absolute(Path::new(path)).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "path: {path}");
        }
    }

    #[test]
    fn held_directory_lists_more_than_one_read_buffer() {
        let dir = TestDirectory::new();
        let root = ProjectRoot::new("PRJ-PINS", &dir.0).unwrap();
        let pins = open_contained_directory(Path::new("work"), &root, true)
            .unwrap()
            .unwrap();
        let expected: std::collections::BTreeSet<_> = (0..192)
            .map(|number| OsString::from(format!("entry-{number:04}.txt")))
            .collect();
        for name in &expected {
            pins.create_file(name).unwrap();
        }
        let actual = pins.names().unwrap().collect::<io::Result<_>>().unwrap();
        assert_eq!(expected, actual);
    }
}
