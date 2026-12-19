use rustix::fs::{self, AtFlags, Dir, FileType, Mode, OFlags};
use rustix::io::Errno;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::unix::ffi::OsStrExt;
#[cfg(not(target_os = "ios"))]
use std::path::Component;
use std::path::Path;

const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

#[derive(Debug)]
pub(super) struct Directory(Vec<File>);

impl Directory {
    pub(super) fn publish(&self, temp: &OsStr, name: &OsStr, bytes: &[u8]) -> io::Result<()> {
        use std::io::Write;
        use std::os::unix::fs::MetadataExt;
        let dir = self.current();
        let meta = dir.metadata()?;
        if meta.uid() != rustix::process::geteuid().as_raw() || meta.mode() & 0o077 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut file = self.create_file(temp)?;
        let result = (|| -> io::Result<()> {
            file.write_all(bytes)?;
            file.sync_all()?;
            fs::linkat(dir, temp, dir, name, AtFlags::empty())?;
            Ok(())
        })();
        let cleanup = self.remove_file(temp);
        result?;
        cleanup?;
        dir.sync_all()
    }

    #[cfg(not(target_os = "ios"))]
    pub(super) fn open_absolute(path: &Path) -> io::Result<Self> {
        let mut components = path.components();
        if components.next() != Some(Component::RootDir) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let volume = fs::open("/", DIRECTORY_FLAGS, Mode::empty()).map_err(io::Error::from)?;
        let mut directory = Self(vec![File::from(volume)]);
        for component in components {
            let Component::Normal(name) = component else {
                return Err(io::ErrorKind::InvalidInput.into());
            };
            directory.enter(name, false)?;
        }
        Ok(directory)
    }

    #[cfg(target_os = "ios")]
    pub(super) fn open_absolute(path: &Path) -> io::Result<Self> {
        Self::open_sandbox(path)
    }

    #[cfg(any(target_os = "ios", all(test, target_os = "macos")))]
    pub(super) fn open_sandbox(path: &Path) -> io::Result<Self> {
        super::validate_sandbox_root(path)?;
        // Darwin forbids combining NOFOLLOW_ANY with NOFOLLOW. Check the
        // entire path and require the retained handle to name the same inode.
        let flags = DIRECTORY_FLAGS.difference(OFlags::NOFOLLOW) | OFlags::NOFOLLOW_ANY;
        let checked = File::from(fs::open(path, flags, Mode::empty())?);
        let root = File::from(fs::open(path, DIRECTORY_FLAGS, Mode::empty())?);
        let directory = Self(vec![root]);
        if !directory.matches(&checked)? {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(directory)
    }

    fn current(&self) -> &File {
        self.0.last().expect("directory chain includes its root")
    }

    pub(super) fn anchor(&self) -> io::Result<File> {
        self.current().try_clone()
    }

    pub(super) fn matches(&self, anchor: &File) -> io::Result<bool> {
        let current = fs::fstat(self.current()).map_err(io::Error::from)?;
        let anchored = fs::fstat(anchor).map_err(io::Error::from)?;
        Ok(current.st_dev == anchored.st_dev && current.st_ino == anchored.st_ino)
    }

    fn classify_open_error(&self, name: &OsStr, error: Errno) -> io::Error {
        if error == Errno::LOOP
            || (error == Errno::NOTDIR
                && matches!(self.entry_type(name), Ok(Some(FileType::Symlink))))
        {
            return io::ErrorKind::InvalidData.into();
        }
        error.into()
    }

    pub(super) fn enter(&mut self, name: &OsStr, create: bool) -> io::Result<()> {
        let dir = self.current();
        let opened = match fs::openat(dir, name, DIRECTORY_FLAGS, Mode::empty()) {
            Err(Errno::NOENT) if create => {
                match fs::mkdirat(dir, name, Mode::RUSR | Mode::WUSR | Mode::XUSR) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(error) => return Err(error.into()),
                }
                fs::openat(dir, name, DIRECTORY_FLAGS, Mode::empty())
            }
            result => result,
        };
        let fd = opened.map_err(|error| self.classify_open_error(name, error))?;
        self.0.push(File::from(fd));
        Ok(())
    }

    pub(super) fn names(&self) -> io::Result<impl Iterator<Item = io::Result<OsString>>> {
        let listing = Dir::read_from(self.current()).map_err(io::Error::from)?;
        Ok(listing.filter_map(|entry| match entry {
            Ok(entry) => match entry.file_name().to_bytes() {
                b"." | b".." => None,
                name => Some(Ok(OsStr::from_bytes(name).to_os_string())),
            },
            Err(error) => Some(Err(error.into())),
        }))
    }

    fn entry_type(&self, name: &OsStr) -> io::Result<Option<FileType>> {
        match fs::statat(self.current(), name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => Ok(Some(FileType::from_raw_mode(stat.st_mode))),
            Err(Errno::NOENT) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) fn entry_exists(&self, name: &OsStr) -> io::Result<bool> {
        match self.entry_type(name)? {
            Some(FileType::Symlink) => Err(io::ErrorKind::InvalidData.into()),
            entry => Ok(entry.is_some()),
        }
    }

    pub(super) fn open_file(&self, name: &OsStr) -> io::Result<File> {
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let fd = fs::openat(self.current(), name, flags, Mode::empty())
            .map_err(|error| self.classify_open_error(name, error))?;
        let stat = fs::fstat(&fd).map_err(io::Error::from)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile || stat.st_nlink != 1 {
            return Err(io::ErrorKind::IsADirectory.into());
        }
        Ok(File::from(fd))
    }

    pub(super) fn create_file(&self, name: &OsStr) -> io::Result<File> {
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        fs::openat(self.current(), name, flags, Mode::RUSR | Mode::WUSR)
            .map(File::from)
            .map_err(io::Error::from)
    }

    pub(super) fn handles(&self) -> &[File] {
        &self.0
    }

    pub(super) fn remove_file(&self, name: &OsStr) -> io::Result<()> {
        fs::unlinkat(self.current(), name, AtFlags::empty()).map_err(io::Error::from)
    }
}
