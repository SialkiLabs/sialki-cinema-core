//! Project root containment and path security gate (I-01).
//!
//! Clean room port of the frozen oracle containment semantics: lexical
//! Windows path hazards, UNC and drive relative rejection, reserved device
//! names, alternate data streams, realpath containment against the project
//! root, closed allowlist loading and bounded contained reads.
//!
//! The oracle pins ancestor handles (Windows no-share CreateFileW, POSIX
//! O_NOFOLLOW dirfd walks) for the whole I/O window. This kernel rejects
//! every symlink and reparse component plus multiply linked files before
//! reading and canonicalizes both sides of the containment check; full
//! handle pinning lands with the authenticated kerneld IPC step.

use crate::canonical::parse_ijson;
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};

const WIN_RESERVED_NAMES: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

pub const MAX_CONTAINED_BYTES: usize = 64 * 1024 * 1024;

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
    real_path: PathBuf,
}

impl ProjectRoot {
    pub fn new(project_id: &str, root_path: &Path) -> Result<Self, ContainmentError> {
        let real_path = resolve_real(root_path)?;
        Ok(ProjectRoot {
            project_id: project_id.to_string(),
            root_path: root_path.to_path_buf(),
            real_path,
        })
    }

    fn from_real(project_id: &str, real_path: PathBuf) -> Self {
        ProjectRoot {
            project_id: project_id.to_string(),
            root_path: real_path.clone(),
            real_path,
        }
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
    if path_str.is_empty()
        || path_str
            .chars()
            .any(|c| c < ' ' || "<>\"|?*".contains(c))
    {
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
    let text = path.to_string_lossy();
    if let Some(rest) = text.strip_prefix("\\\\?\\UNC\\") {
        PathBuf::from(format!("\\\\{rest}"))
    } else if let Some(rest) = text.strip_prefix("\\\\?\\") {
        PathBuf::from(rest)
    } else {
        path
    }
}

fn resolve_real(path: &Path) -> Result<PathBuf, ContainmentError> {
    if let Ok(real) = std::fs::canonicalize(path) {
        return Ok(strip_verbatim(real));
    }
    let parent = path.parent().ok_or_else(|| {
        ContainmentError::new("Path cannot be resolved", "INVALID_PATH")
    })?;
    let name = path.file_name().ok_or_else(|| {
        ContainmentError::new("Path cannot be resolved", "INVALID_PATH")
    })?;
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

fn is_within(candidate: &Path, root: &Path) -> bool {
    let candidate_text = normcase(&candidate.to_string_lossy());
    let root_text = normcase(&root.to_string_lossy());
    let mut candidate_components = Path::new(&candidate_text).components();
    for root_component in Path::new(&root_text).components() {
        match candidate_components.next() {
            Some(component) if component == root_component => {}
            _ => return false,
        }
    }
    true
}

pub fn verify_path_containment(
    candidate: &Path,
    root: &ProjectRoot,
) -> Result<PathBuf, ContainmentError> {
    let raw_str = candidate.to_string_lossy();
    if is_unc_path(&raw_str) {
        return Err(ContainmentError::new(
            &format!("UNC candidate path rejected: {raw_str:?}"),
            "UNC_REJECTED",
        ));
    }
    check_windows_reserved_and_ads(&raw_str)?;
    let path = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        root.root_path.join(candidate)
    };
    let candidate_real = resolve_real(&path)?;
    let root_real = resolve_real(&root.real_path)?;
    if !is_within(&candidate_real, &root_real) {
        return Err(ContainmentError::new(
            &format!(
                "Candidate path {candidate_real:?} escapes project root {root_real:?}"
            ),
            "PATH_ESCAPE",
        ));
    }
    Ok(candidate_real)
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

fn is_reparse(metadata: &std::fs::Metadata) -> bool {
    if metadata.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x400 != 0 {
            return true;
        }
    }
    false
}

fn reject_link_components(target: &Path, root_real: &Path) -> Result<(), ContainmentError> {
    let mut current = target;
    loop {
        let metadata = std::fs::symlink_metadata(current).map_err(|_| {
            ContainmentError::new("Contained I/O failed (stat)", "SAFE_IO_FAILED")
        })?;
        if is_reparse(&metadata) {
            return Err(ContainmentError::new(
                "Reparse point access rejected",
                "REPARSE_REJECTED",
            ));
        }
        if current == root_real {
            return Ok(());
        }
        match current.parent() {
            Some(parent) if parent != current => current = parent,
            _ => return Ok(()),
        }
    }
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
    let raw_str = path.to_string_lossy();
    if raw_str.split(['\\', '/']).any(|part| part == "..") {
        return Err(ContainmentError::new(
            "Lexical parent traversal is not an admitted file path",
            "AMBIGUOUS_PATH",
        ));
    }
    let resolved = verify_path_containment(path, root)?;
    let root_real = resolve_real(&root.real_path)?;
    if normcase(&resolved.to_string_lossy()) == normcase(&root_real.to_string_lossy()) {
        return Err(ContainmentError::new(
            "Project root is not a file",
            "INVALID_FILE_KIND",
        ));
    }
    reject_link_components(&resolved, &root_real)?;
    let metadata = std::fs::metadata(&resolved).map_err(|_| {
        ContainmentError::new("Contained I/O failed (stat)", "SAFE_IO_FAILED")
    })?;
    if !metadata.is_file() {
        return Err(ContainmentError::new(
            "Nonregular or multiply linked file rejected",
            "INVALID_FILE_KIND",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.nlink() != 1 {
            return Err(ContainmentError::new(
                "Nonregular or multiply linked file rejected",
                "INVALID_FILE_KIND",
            ));
        }
    }
    let file = std::fs::File::open(&resolved).map_err(|_| {
        ContainmentError::new("Contained I/O failed (open)", "SAFE_IO_FAILED")
    })?;
    let mut data = Vec::new();
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|_| {
            ContainmentError::new("Contained I/O failed (read)", "SAFE_IO_FAILED")
        })?;
    if data.len() > max_bytes {
        return Err(ContainmentError::new(
            "Input exceeds byte limit",
            "INPUT_TOO_LARGE",
        ));
    }
    Ok(data)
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
    let raw = read_contained_bytes(roots_file, &trusted, MAX_CONTAINED_BYTES)?;
    let text = std::str::from_utf8(&raw)
        .map_err(|_| ContainmentError::new("Installation root allowlist rejected", "ALLOWLIST_INVALID"))?;
    let data = parse_ijson(text)
        .map_err(|_| ContainmentError::new("Installation root allowlist rejected", "ALLOWLIST_INVALID"))?;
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
    let schema = object["schema_version"].as_str().ok_or_else(allowlist_invalid)?;
    if schema != "1.0.0" && schema != "1.1.0" {
        return Err(allowlist_invalid());
    }
    let entries = object["roots"].as_array().ok_or_else(allowlist_invalid)?;
    if entries.len() > 10000 {
        return Err(allowlist_invalid());
    }
    let project_id_pattern = regex::Regex::new(
        r"^[A-Z][A-Z0-9]*-[A-Za-z0-9][A-Za-z0-9_-]{0,95}$",
    )
    .expect("static allowlist pattern");
    let mut allowlist = Vec::new();
    let mut paths: Vec<String> = Vec::new();
    let mut project_ids: Vec<String> = Vec::new();
    for entry in entries {
        let entry = entry.as_object().ok_or_else(allowlist_invalid)?;
        if !entry.contains_key("project_id") || !entry.contains_key("path") {
            return Err(allowlist_invalid());
        }
        if entry.keys().any(|k| k != "project_id" && k != "path" && k != "description") {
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
        let resolved = resolve_real(Path::new(raw_path))?;
        let canonical_path = normcase(&resolved.to_string_lossy());
        if paths.contains(&canonical_path) || project_ids.iter().any(|id| id == project_id) {
            return Err(allowlist_invalid());
        }
        if !resolved.is_dir() {
            return Err(allowlist_invalid());
        }
        paths.push(canonical_path);
        project_ids.push(project_id.to_string());
        allowlist.push(ProjectRoot::from_real(project_id, resolved));
    }
    Ok(allowlist)
}