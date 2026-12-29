//! Files and directories: an open that does not follow a link, a directory held open and worked in by name, what the kernel says
//! about a file's owner and mode, access and free-space questions, and the sync of a directory. Which path is refused, and in
//! which words, is the caller's.
//!
//! The owner and mode facts read a [`std::fs::Metadata`] as POSIX has them (a uid, permission bits, a link count, a device and
//! inode pair), because the refusal sentences that are built from them print them that way.

use std::ffi::CString;
use std::fs::{self, DirBuilder, File, FileType, Metadata, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use super::flock::FileKey;

fn c_string(bytes: &[u8]) -> io::Result<CString> {
    CString::new(bytes).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
}

/// A path made of the bytes of another (a `PATH` entry, say): a name here is bytes, whether or not they are UTF-8.
#[must_use]
pub fn name_from_bytes(bytes: &[u8]) -> &std::ffi::OsStr {
    std::os::unix::ffi::OsStrExt::from_bytes(bytes)
}

// ------------------------------------------------------------------------------------------------------------------ opening

/// Open an existing file for reading: a link at the last component is not followed, and a FIFO does not block the call.
pub fn open_read_no_follow(path: impl AsRef<Path>) -> io::Result<File> {
    OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW).open(path)
}

/// [`open_read_no_follow`] that WAITS on a FIFO with no writer: for a caller whose open has always had no `O_NONBLOCK`.
pub fn open_read_no_follow_waiting(path: impl AsRef<Path>) -> io::Result<File> {
    OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(path)
}

/// Open for reading FOLLOWING links (a system certificate directory is a farm of them), without blocking on a FIFO.
pub fn open_read_nonblocking(path: impl AsRef<Path>) -> io::Result<File> {
    OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(path)
}

/// Open a file for writing without truncating it and without following a link at the last component, without blocking on a FIFO.
/// With `create_new` the file must not exist yet; a file this call makes is readable and writable by its owner alone.
pub fn open_overwrite(path: impl AsRef<Path>, create_new: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW).mode(0o600);
    if create_new {
        options.create_new(true);
    }
    options.open(path)
}

/// Make a new private file (owner alone) for writing, exclusively and never through a link; the descriptor does not survive an
/// exec and is non-blocking until [`set_blocking`].
pub fn create_private_temp(path: impl AsRef<Path>) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC).mode(0o600).open(path)
}

/// Make a new private file (owner alone) for writing, exclusively and never through a link.
pub fn create_private_new(path: impl AsRef<Path>) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).mode(0o600).open(path)
}

/// Make a new private file (owner alone) for writing, exclusively, with no flag but those: the exclusive creation is what refuses
/// a link already there ([`create_private_new`] also says `O_NOFOLLOW`).
pub fn create_private_write_new(path: impl AsRef<Path>) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)
}

/// Open a file for appending, making it (owner alone) if it is missing. A link is followed.
pub fn open_append_private(path: impl AsRef<Path>) -> io::Result<File> {
    OpenOptions::new().append(true).create(true).mode(0o600).open(path)
}

/// Open the lock file at `path` for reading and writing, making it (owner alone) if it is missing, truncating nothing. A link is
/// followed ([`HeldDir::open_lock_file`] is the one that refuses it).
pub fn open_lock_file_following(path: impl AsRef<Path>) -> io::Result<File> {
    OpenOptions::new().read(true).write(true).create(true).mode(0o600).open(path)
}

/// Make a symbolic link at `link` that points at `target`.
pub fn symlink(target: impl AsRef<Path>, link: impl AsRef<Path>) -> io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

/// Make a new private file (owner alone) for reading and writing, exclusively.
pub fn create_private_read_write(path: impl AsRef<Path>) -> io::Result<File> {
    OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(path)
}

/// Open an existing file for reading and writing, not following a link at the last component.
pub fn open_read_write_no_follow(path: impl AsRef<Path>) -> io::Result<File> {
    OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOFOLLOW).open(path)
}

/// Open a file for writing, making it if it is missing (owner and umask decide the mode): a link is never followed and nothing is
/// truncated.
pub fn open_or_create_no_follow(path: impl AsRef<Path>) -> io::Result<File> {
    OpenOptions::new().write(true).create(true).custom_flags(libc::O_NOFOLLOW).open(path)
}

/// Make the reads and writes of an open file wait again. Best effort: a descriptor whose flags cannot be read is left as it is.
pub fn set_blocking(file: &File) {
    let _ = try_set_blocking(file);
}

/// [`set_blocking`] for a caller that refuses a descriptor it could not change.
pub fn try_set_blocking(file: &File) -> io::Result<()> {
    let fd = file.as_raw_fd();
    // SAFETY: `fd` is the descriptor `file` owns for the length of this call, and `fcntl` with `F_GETFL`/`F_SETFL` touches no memory.
    let done = unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 { -1 } else { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) }
    };
    if done < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// A path that names the file this handle has open, whatever its name means a moment later. Resolving it (every link in it)
/// gives the real path of what was opened.
#[must_use]
pub fn path_of_open_file(file: &File) -> String {
    format!("/proc/self/fd/{}", file.as_raw_fd())
}

/// Make the entries of a directory durable (a rename into it, a file made in it). Best effort.
pub fn sync_dir(directory: impl AsRef<Path>) {
    if let Ok(d) = File::open(directory) {
        let _ = d.sync_all();
    }
}

// ------------------------------------------------------------------------------------------------------------------ modes

/// A directory builder whose directories get `mode` (less the umask).
#[must_use]
pub fn dir_builder(mode: u32) -> DirBuilder {
    let mut b = DirBuilder::new();
    b.mode(mode);
    b
}

/// Set the permission bits of the file at `path`.
pub fn set_permission_bits(path: impl AsRef<Path>, mode: u32) -> io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

/// Set the permission bits of an OPEN file, whatever its name means by now.
pub fn set_open_permission_bits(file: &File, mode: u32) -> io::Result<()> {
    // SAFETY: `file` is open for the length of the call, which touches no memory.
    if unsafe { libc::fchmod(file.as_raw_fd(), mode) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------------------------ facts

/// The uid that owns the file.
#[must_use]
pub fn owner_uid(meta: &Metadata) -> u32 {
    meta.uid()
}

/// The permission bits (`st_mode & 0o7777`).
#[must_use]
pub fn permission_bits(meta: &Metadata) -> u32 {
    meta.mode() & 0o7777
}

/// The whole mode word: the kind of file and its permission bits (`st_mode`).
#[must_use]
pub fn mode_bits(meta: &Metadata) -> u32 {
    meta.mode()
}

/// What moves when somebody writes or relinks a file: two readings of ONE file that differ say it changed between them. It does not
/// say which file was read, so a caller that looks by path compares [`file_identity`] too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChangeStamp {
    pub size: u64,
    pub mtime: i64,
    pub mtime_nsec: i64,
    pub ctime: i64,
    pub ctime_nsec: i64,
    pub links: u64,
}

/// The [`ChangeStamp`] of this reading.
#[must_use]
pub fn change_stamp(meta: &Metadata) -> ChangeStamp {
    ChangeStamp { size: meta.size(), mtime: meta.mtime(), mtime_nsec: meta.mtime_nsec(), ctime: meta.ctime(), ctime_nsec: meta.ctime_nsec(), links: meta.nlink() }
}

/// The gid of the group that owns the file.
#[must_use]
pub fn group_gid(meta: &Metadata) -> u32 {
    meta.gid()
}

/// May its group write it?
#[must_use]
pub fn is_group_writable(meta: &Metadata) -> bool {
    meta.mode() & 0o020 != 0
}

/// May a member of its group pass through it?
#[must_use]
pub fn is_searchable_by_group(meta: &Metadata) -> bool {
    meta.mode() & 0o010 != 0
}

/// Does the path carry a POSIX access list? With one, the group bits of its mode are the list's MASK: they no longer say what its group
/// may do, nor that nobody but the group is meant. A link is not followed. No such attribute, or a file system that keeps none, is `false`;
/// any other failure to ask is `true`, the answer that trusts less. A directory's DEFAULT list is another attribute and not this one.
#[must_use]
pub fn has_access_acl(path: &Path) -> bool {
    let Ok(c) = c_string(path.as_os_str().as_bytes()) else { return true };
    // SAFETY: both names are NUL-terminated and outlive the call, and a size of 0 asks for the length only, so nothing is written.
    let got = unsafe { libc::lgetxattr(c.as_ptr(), c"system.posix_acl_access".as_ptr(), std::ptr::null_mut(), 0) };
    got >= 0 || !matches!(io::Error::last_os_error().raw_os_error(), Some(libc::ENODATA | libc::EOPNOTSUPP))
}

/// May everybody write it?
#[must_use]
pub fn is_world_writable(meta: &Metadata) -> bool {
    meta.mode() & 0o002 != 0
}

/// Is the sticky bit set (in a directory: nobody replaces what is not theirs)?
#[must_use]
pub fn is_sticky(meta: &Metadata) -> bool {
    meta.mode() & 0o1000 != 0
}

/// May a user who is neither the owner nor in the group pass through it?
#[must_use]
pub fn is_searchable_by_others(meta: &Metadata) -> bool {
    meta.mode() & 0o001 != 0
}

/// Has anybody at all the right to run it?
#[must_use]
pub fn is_executable_by_anyone(meta: &Metadata) -> bool {
    meta.mode() & 0o111 != 0
}

/// How many names the file has.
#[must_use]
pub fn link_count(meta: &Metadata) -> u64 {
    meta.nlink()
}

/// What tells one file from every other on this box while it exists: the device and the inode.
#[must_use]
pub fn file_identity(meta: &Metadata) -> (u64, u64) {
    (meta.dev(), meta.ino())
}

/// Are these two readings of one file?
#[must_use]
pub fn same_file(a: &Metadata, b: &Metadata) -> bool {
    file_identity(a) == file_identity(b)
}

/// A FIFO, a socket or a block device: what a write meant for a file must not go to. A character device is not one of them.
#[must_use]
pub fn is_pipe_socket_or_block_device(kind: FileType) -> bool {
    kind.is_fifo() || kind.is_socket() || kind.is_block_device()
}

/// A FIFO.
#[must_use]
pub fn is_fifo(kind: FileType) -> bool {
    kind.is_fifo()
}

/// A character device (a terminal, `/dev/null`).
#[must_use]
pub fn is_character_device(kind: FileType) -> bool {
    kind.is_char_device()
}

// ------------------------------------------------------------------------------------------------------------------ errors

/// The C library's words for an error number.
#[must_use]
pub fn strerror(n: i32) -> String {
    // SAFETY: `strerror` returns a NUL-terminated string valid until the next call on this thread; copied at once.
    unsafe {
        let p = libc::strerror(n);
        if p.is_null() { String::new() } else { std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned() }
    }
}

/// The three failures a caller words itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Missing,
    /// Permission denied by the file system's bits (`EACCES`, and not `EPERM`).
    AccessDenied,
    ReadOnly,
}

/// Which of [`Denial`] an error is, by the error number the system gave.
#[must_use]
pub fn denial(e: &io::Error) -> Option<Denial> {
    match e.raw_os_error() {
        Some(libc::ENOENT) => Some(Denial::Missing),
        Some(libc::EACCES) => Some(Denial::AccessDenied),
        Some(libc::EROFS) => Some(Denial::ReadOnly),
        _ => None,
    }
}

/// Did an open that follows no link and wants a directory find a link or something else?
#[must_use]
pub fn is_link_or_not_directory(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR))
}

// ------------------------------------------------------------------------------------------------------------------ access

/// `access(path, mode)` with a `libc` `R_OK`/`W_OK`/`X_OK` mode (the REAL uid): can this user do that to the path? A path with a
/// NUL is `false`. It asks what the kernel says and never reads mode bits (a mode-755 file on a `noexec` mount, or an owner-only
/// file of somebody else's, is not executable by this user whatever its bits say). Takes any path, so a name that is not UTF-8 is
/// asked about as it is.
fn access(path: impl AsRef<Path>, mode: i32) -> bool {
    let Ok(c) = CString::new(path.as_ref().as_os_str().as_bytes()) else { return false };
    // SAFETY: `c` is a NUL-terminated path that outlives the call.
    unsafe { libc::access(c.as_ptr(), mode) == 0 }
}

/// May this user write the file at `path`?
#[must_use]
pub fn may_write(path: impl AsRef<Path>) -> bool {
    access(path, libc::W_OK)
}

/// Does the kernel let this process's REAL user execute what is at `path`? True for a directory that user may pass through, so a
/// caller that wants a program asks for a regular file first.
#[must_use]
pub fn may_execute(path: impl AsRef<Path>) -> bool {
    access(path, libc::X_OK)
}

/// May this user make entries in the directory at `path`?
#[must_use]
pub fn may_create_in(path: impl AsRef<Path>) -> bool {
    access(path, libc::W_OK | libc::X_OK)
}

/// What the file system holding a path says about itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Volume {
    pub read_only: bool,
    /// No block left for an ordinary user.
    pub full: bool,
    /// The bytes an ordinary user can still write.
    pub available_bytes: u64,
}

/// Why a volume could not be asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VolumeError {
    /// The path holds a NUL.
    Nul,
    /// The error number of the call.
    Os(i32),
}

/// `statvfs` of `path`.
pub fn volume(path: &str) -> Result<Volume, VolumeError> {
    let Ok(c) = CString::new(path) else { return Err(VolumeError::Nul) };
    // SAFETY: zeroed `statvfs` and a NUL-terminated path, both live across the call.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &raw mut st) } != 0 {
        return Err(VolumeError::Os(io::Error::last_os_error().raw_os_error().unwrap_or(0)));
    }
    #[allow(clippy::useless_conversion)]
    let available_bytes = u64::from(st.f_bavail).saturating_mul(u64::from(st.f_frsize));
    Ok(Volume { read_only: st.f_flag & libc::ST_RDONLY != 0, full: st.f_bavail == 0, available_bytes })
}

/// The kernel's table of this process's mounts, one line each. The caller reads and parses it.
pub const MOUNT_TABLE: &str = "/proc/self/mountinfo";

// ------------------------------------------------------------------------------------------------------------------ a held directory

/// A directory held open. Everything asked of it by name is asked of THAT directory, whatever its path names by then: a name is
/// one entry of it, and one that is empty, `.`, `..` or holds a `/` or a NUL is an error (`EINVAL`) and reaches nothing. The
/// handle does not survive an exec.
#[derive(Debug)]
pub struct HeldDir(File);

/// What a name in a held directory is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    Regular,
    Directory,
    Symlink,
    Fifo,
    Other,
}

/// One name of a held directory, looked at without following it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub kind: EntryKind,
    pub uid: u32,
    /// `st_mode & 0o7777`.
    pub permission_bits: u32,
    /// Which file it is, for the table of held locks.
    pub key: FileKey,
    /// `st_mode`: the kind and the permission bits.
    pub mode: u32,
    /// How many names the file has.
    pub links: u64,
    pub size: i64,
    /// The device and the inode, as [`file_identity`] gives them.
    pub identity: (u64, u64),
}

#[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
fn entry_of(st: &libc::stat) -> Entry {
    let kind = match st.st_mode & libc::S_IFMT {
        libc::S_IFREG => EntryKind::Regular,
        libc::S_IFDIR => EntryKind::Directory,
        libc::S_IFLNK => EntryKind::Symlink,
        libc::S_IFIFO => EntryKind::Fifo,
        _ => EntryKind::Other,
    };
    Entry {
        kind,
        uid: st.st_uid,
        permission_bits: st.st_mode & 0o7777,
        key: FileKey::new(st.st_dev, st.st_ino),
        mode: st.st_mode as u32,
        links: st.st_nlink as u64,
        size: st.st_size as i64,
        identity: (st.st_dev as u64, st.st_ino as u64),
    }
}

/// `fstat` of an open file.
pub fn open_file_facts(file: &File) -> io::Result<Entry> {
    // SAFETY: an all-zero `stat` is a valid value for the call to fill in.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `file` is open and `st` is a writable `stat`.
    if unsafe { libc::fstat(file.as_raw_fd(), &raw mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(entry_of(&st))
}

/// The name of one entry of a held directory, never a path that leads out of it or back to it.
fn entry_name(name: &str) -> io::Result<CString> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    c_string(name.as_bytes())
}

fn owned(fd: i32) -> io::Result<File> {
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just returned by `open` or `openat` and nothing else owns it.
    Ok(File::from(unsafe { OwnedFd::from_raw_fd(fd) }))
}

impl HeldDir {
    /// Open `path` itself when it is a directory; a link there is an error and is not followed (a path that ends in `/` names what
    /// the link points at, so the caller takes the slash off).
    pub fn open(path: impl AsRef<Path>) -> io::Result<HeldDir> {
        let c = c_string(path.as_ref().as_os_str().as_bytes())?;
        // SAFETY: `c` is a valid NUL-terminated path for the length of the call.
        let fd = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        owned(fd).map(HeldDir)
    }

    /// `/`, held only to be walked from (`O_PATH`): a walk needs search permission on a directory, not read permission.
    pub fn open_search_root() -> io::Result<HeldDir> {
        let c = c_string(b"/")?;
        // SAFETY: `c` is a valid NUL-terminated path for the length of the call.
        let fd = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) };
        owned(fd).map(HeldDir)
    }

    /// [`HeldDir::open_dir`] for a walk (`O_PATH`): search permission is enough, and a link there is still an error.
    pub fn open_dir_for_search(&self, name: &str) -> io::Result<HeldDir> {
        let c = entry_name(name)?;
        // SAFETY: `self.0` is an open descriptor and `c` a valid NUL-terminated name for the length of the call.
        let fd = unsafe { libc::openat(self.0.as_raw_fd(), c.as_ptr(), libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        owned(fd).map(HeldDir)
    }

    /// Open the file `name` for reading: a link there is an error and is not followed, and a FIFO does not block the call.
    pub fn open_read(&self, name: &str) -> io::Result<File> {
        let c = entry_name(name)?;
        // SAFETY: `self.0` is an open descriptor and `c` a valid NUL-terminated name for the length of the call.
        let fd = unsafe { libc::openat(self.0.as_raw_fd(), c.as_ptr(), libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC) };
        owned(fd)
    }

    /// `fstat` of the directory that is held.
    pub fn facts(&self) -> io::Result<Entry> {
        open_file_facts(&self.0)
    }

    /// A path that names the held directory itself, whatever its name means now ([`path_of_open_file`]).
    #[must_use]
    pub fn path(&self) -> String {
        path_of_open_file(&self.0)
    }

    /// Give the file `from` the second name `to`, replacing nothing (`to` taken is `AlreadyExists`); a link at `from` is not followed.
    pub fn link(&self, from: &str, to: &str) -> io::Result<()> {
        let (a, b) = (entry_name(from)?, entry_name(to)?);
        // SAFETY: `self.0` is open and both names are NUL-terminated.
        if unsafe { libc::linkat(self.0.as_raw_fd(), a.as_ptr(), self.0.as_raw_fd(), b.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Rename `from` to `to`, both entries of this directory. What is at `to` is replaced.
    pub fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        let (a, b) = (entry_name(from)?, entry_name(to)?);
        // SAFETY: `self.0` is open and both names are NUL-terminated.
        if unsafe { libc::renameat(self.0.as_raw_fd(), a.as_ptr(), self.0.as_raw_fd(), b.as_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Remove the name `name`, which is not a directory, saying why when it could not.
    pub fn unlink(&self, name: &str) -> io::Result<()> {
        let c = entry_name(name)?;
        // SAFETY: `self.0` is open and `c` is NUL-terminated.
        if unsafe { libc::unlinkat(self.0.as_raw_fd(), c.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Open the directory `name` inside this one; a link there is an error and is not followed.
    pub fn open_dir(&self, name: &str) -> io::Result<HeldDir> {
        let c = entry_name(name)?;
        // SAFETY: `self.0` is an open descriptor and `c` a valid NUL-terminated name for the length of the call.
        let fd = unsafe { libc::openat(self.0.as_raw_fd(), c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        owned(fd).map(HeldDir)
    }

    /// The same open directory with its handle clear of the descriptors a child is given ([`super::flock::clear_of_child_descriptors`]).
    pub fn clear_of_child_descriptors(self) -> io::Result<HeldDir> {
        super::flock::clear_of_child_descriptors(self.0).map(HeldDir)
    }

    /// What the system says of the directory that is held.
    pub fn metadata(&self) -> io::Result<Metadata> {
        self.0.metadata()
    }

    /// Look at `name` without following it.
    pub fn entry(&self, name: &str) -> io::Result<Entry> {
        let c = entry_name(name)?;
        // SAFETY: an all-zero `stat` is a valid value for the call to fill in.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `self.0` is open, `c` is NUL-terminated and `st` is a writable `stat`.
        if unsafe { libc::fstatat(self.0.as_raw_fd(), c.as_ptr(), &raw mut st, libc::AT_SYMLINK_NOFOLLOW) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(entry_of(&st))
    }

    /// Remove the name `name`, which is not a directory. `true` when it was removed.
    #[must_use]
    pub fn remove_file(&self, name: &str) -> bool {
        self.unlink(name).is_ok()
    }

    /// Remove the directory `name` if it holds nothing. `true` when it was removed.
    #[must_use]
    pub fn remove_empty_dir(&self, name: &str) -> bool {
        let Ok(c) = entry_name(name) else { return false };
        // SAFETY: `self.0` is open and `c` is NUL-terminated.
        unsafe { libc::unlinkat(self.0.as_raw_fd(), c.as_ptr(), libc::AT_REMOVEDIR) == 0 }
    }

    /// Remove the directory `name` and everything in it, following no link inside it. The path runs through the held directory,
    /// so the one it names is the one that was opened.
    pub fn remove_tree(&self, name: &str) -> io::Result<()> {
        entry_name(name)?;
        fs::remove_dir_all(format!("{}/{name}", path_of_open_file(&self.0)))
    }

    /// The names in the held directory.
    pub fn read_dir(&self) -> io::Result<fs::ReadDir> {
        fs::read_dir(path_of_open_file(&self.0))
    }

    /// Open the file `name` for a lock, making it (owner alone) if it is missing: never through a link, without blocking on a
    /// FIFO, and the handle does not survive an exec.
    pub fn open_lock_file(&self, name: &str) -> io::Result<File> {
        let c = entry_name(name)?;
        // SAFETY: `c` is a NUL-terminated name and `self.0` a live directory descriptor.
        let fd = unsafe { libc::openat(self.0.as_raw_fd(), c.as_ptr(), libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK, 0o600 as libc::c_uint) };
        owned(fd)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("iris-os-files-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn no_open_here_follows_a_link_at_the_last_component() {
        // each open is asked for a planted link: ELOOP says the flag is there and is the one this platform means
        let dir = scratch("nofollow");
        fs::write(dir.join("target"), "x").unwrap();
        std::os::unix::fs::symlink(dir.join("target"), dir.join("link")).unwrap();
        let link = dir.join("link");
        let held = HeldDir::open(&dir).unwrap();
        for (what, opened) in [
            ("open_read_no_follow", open_read_no_follow(&link)),
            ("open_overwrite", open_overwrite(&link, false)),
            ("open_read_write_no_follow", open_read_write_no_follow(&link)),
            ("open_or_create_no_follow", open_or_create_no_follow(&link)),
            ("open_lock_file", held.open_lock_file("link")),
            ("open_read_no_follow_waiting", open_read_no_follow_waiting(&link)),
            ("open_read", held.open_read("link")),
        ] {
            let err = opened.expect_err(what);
            assert_eq!(err.raw_os_error(), Some(libc::ELOOP), "{what}: {err}");
        }
        fs::create_dir(dir.join("inner")).unwrap();
        std::os::unix::fs::symlink(dir.join("inner"), dir.join("dirlink")).unwrap();
        let walk = HeldDir::open_search_root().unwrap().open_dir_for_search("dev");
        assert!(walk.is_ok(), "a walk starts at the root");
        for (what, opened) in [("HeldDir::open", HeldDir::open(dir.join("dirlink"))), ("open_dir", held.open_dir("dirlink")), ("open_dir_for_search", held.open_dir_for_search("dirlink"))] {
            assert!(is_link_or_not_directory(&opened.expect_err(what)), "{what}");
        }
        assert_eq!(fs::read_to_string(dir.join("target")).unwrap(), "x");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_held_directory_takes_the_name_of_an_entry_and_nothing_else() {
        let dir = scratch("names");
        for sub in ["held/kept", "outside"] {
            fs::create_dir_all(dir.join(sub)).unwrap();
            fs::write(dir.join(sub).join("file"), "x").unwrap();
        }
        let held = HeldDir::open(dir.join("held")).unwrap();
        let absolute = dir.join("outside/file").to_str().unwrap().to_string();
        for name in ["", ".", "..", "../outside", "../outside/file", "kept/file", "kept/", absolute.as_str(), "a\0b"] {
            assert!(held.remove_tree(name).is_err(), "remove_tree {name:?}");
            assert!(!held.remove_file(name), "remove_file {name:?}");
            assert!(!held.remove_empty_dir(name), "remove_empty_dir {name:?}");
            assert!(held.entry(name).is_err(), "entry {name:?}");
            assert!(held.open_dir(name).is_err(), "open_dir {name:?}");
            assert!(held.open_lock_file(name).is_err(), "open_lock_file {name:?}");
            assert!(held.open_read(name).is_err(), "open_read {name:?}");
            assert!(held.open_dir_for_search(name).is_err(), "open_dir_for_search {name:?}");
            assert!(held.unlink(name).is_err(), "unlink {name:?}");
            assert!(held.link(name, "new").is_err() && held.link("new", name).is_err(), "link {name:?}");
            assert!(held.rename(name, "new").is_err() && held.rename("new", name).is_err(), "rename {name:?}");
        }
        assert!(dir.join("held/kept/file").is_file() && dir.join("outside/file").is_file(), "nothing was removed");
        held.remove_tree("kept").unwrap();
        assert!(!dir.join("held/kept").exists());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod access_list_tests {
    use super::has_access_acl;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    /// Give `path` the list `u::rw-, u:65534:rw-, g::r--, m::rw-, o::---` under `name`, in the kernel's own layout.
    fn set_list(path: &Path, name: &std::ffi::CStr) {
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        let mut value = 2u32.to_le_bytes().to_vec();
        for (tag, perm, id) in [(0x01u16, 6u16, u32::MAX), (0x02, 6, 65534), (0x04, 4, u32::MAX), (0x10, 6, u32::MAX), (0x20, 0, u32::MAX)] {
            value.extend(tag.to_le_bytes());
            value.extend(perm.to_le_bytes());
            value.extend(id.to_le_bytes());
        }
        // SAFETY: two NUL-terminated names and a buffer of the length given, all live across the call.
        let done = unsafe { libc::setxattr(c.as_ptr(), name.as_ptr(), value.as_ptr().cast(), value.len(), 0) };
        assert_eq!(done, 0, "could not set {name:?}: {}", std::io::Error::last_os_error());
    }

    #[test]
    fn an_access_list_is_seen_a_default_list_is_not_and_what_cannot_be_asked_counts() {
        let dir = std::env::temp_dir().join(format!("iris-os-acl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("plain")).unwrap();
        std::fs::write(dir.join("listed"), "x").unwrap();
        assert!(!has_access_acl(&dir.join("listed")) && !has_access_acl(&dir.join("plain")));
        set_list(&dir.join("listed"), c"system.posix_acl_access");
        set_list(&dir.join("plain"), c"system.posix_acl_default");
        assert!(has_access_acl(&dir.join("listed")));
        assert!(!has_access_acl(&dir.join("plain")), "a default list is not an access list");
        assert!(has_access_acl(&dir.join("not-there")), "a question that fails is not a no");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
