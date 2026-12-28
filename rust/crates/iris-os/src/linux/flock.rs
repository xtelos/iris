//! `flock` on an open file, and the kernel's table of who holds one (`/proc/locks`). A process id read from that table is for
//! showing to a person: nothing here acts on a process.

use std::fs::{self, File, Metadata};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;

/// Which file a lock is on, as the table names it: the device's major and minor numbers and the inode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FileKey(u64, u64, u64);

impl FileKey {
    pub(crate) fn new(dev: u64, ino: u64) -> FileKey {
        FileKey(libc::major(dev).into(), libc::minor(dev).into(), ino)
    }

    /// The key of the file this metadata was read from.
    #[must_use]
    pub fn of(meta: &Metadata) -> FileKey {
        FileKey::new(meta.dev(), meta.ino())
    }
}

/// The handle moved to 5 or above (same open file description, so a lock on it stays) and the original closed: descriptors 3
/// and 4 are where a browser's pipe is put, and a lock must never be found there.
pub fn clear_of_child_descriptors(file: File) -> io::Result<File> {
    if file.as_raw_fd() >= 5 {
        return Ok(file);
    }
    // SAFETY: `fcntl(F_DUPFD_CLOEXEC, 5)` on a descriptor this function owns; it returns a new descriptor or -1.
    let moved = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 5) };
    if moved < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `moved` is a descriptor the kernel just made and nothing else owns.
    Ok(File::from(unsafe { OwnedFd::from_raw_fd(moved) }))
}

/// The number of the handle's descriptor, for a test that checks what a child inherits.
#[must_use]
pub fn handle_number(file: &File) -> i32 {
    file.as_raw_fd()
}

/// Take the exclusive lock without waiting: `Ok(false)` when somebody else holds it (or the call was interrupted).
pub fn try_lock_exclusive(file: &File) -> io::Result<bool> {
    // SAFETY: `flock` on a live descriptor with two flags.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(true);
    }
    let e = io::Error::last_os_error();
    match e.raw_os_error() {
        Some(libc::EWOULDBLOCK | libc::EINTR) => Ok(false),
        _ => Err(e),
    }
}

/// Can the table of held locks be read at all?
#[must_use]
pub fn holders_readable() -> bool {
    File::open("/proc/locks").is_ok()
}

/// `/proc/locks` FLOCK rows as `(file, pid)`; empty when it cannot be read. A row starting `->` is a blocked waiter, and a lock
/// taken without waiting never has one, so those are not holders.
#[must_use]
pub fn holders() -> Vec<(FileKey, u32)> {
    let Ok(text) = fs::read_to_string("/proc/locks") else { return Vec::new() };
    text.lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 6 || parts[1] == "->" || parts[1] != "FLOCK" {
                return None;
            }
            let mut dev = parts[5].split(':');
            let (maj, mnr, ino) = (dev.next()?, dev.next()?, dev.next()?);
            Some((FileKey(u64::from_str_radix(maj, 16).ok()?, u64::from_str_radix(mnr, 16).ok()?, ino.parse().ok()?), parts[4].parse().ok()?))
        })
        .collect()
}
