//! `registry.writability`: can a Store at `path` write its state? MEASURED, never tried: nothing is created, opened for writing or touched.
//!
//! It lived in the front crate (`iris doctor`) until P8-32 round 2: `Store::blocked_reason` ends in it in the frozen Python (`return writability(path)[1]`),
//! and the dev-server start, one crate below the front, says that reason in its `started` and `started-unrecorded` answers.

use std::fs;
use std::path::Path;

use iris_verdict::pystr;

use crate::contain::dirname;

fn py_oserror_name(n: i32) -> &'static str {
    match n {
        libc::ENOENT => "FileNotFoundError",
        libc::EACCES | libc::EPERM => "PermissionError",
        libc::ENOTDIR => "NotADirectoryError",
        libc::EISDIR => "IsADirectoryError",
        libc::EEXIST => "FileExistsError",
        _ => "OSError",
    }
}

fn strerror(n: i32) -> String {
    // SAFETY: `strerror` returns a NUL-terminated string valid until the next call on this thread; copied at once.
    unsafe {
        let p = libc::strerror(n);
        if p.is_null() { String::new() } else { std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned() }
    }
}

/// `os.access(path, mode)` (the REAL uid, as the Python's is): can this user `R_OK`/`W_OK`/`X_OK` the path? A path with a NUL is `false`. Public since P8-48: `ffmpeg` locating asks `X_OK` of a file by what the
/// kernel says, never by reading mode bits (a mode-755 file on a `noexec` mount, or an owner-only file of somebody else's, is not executable by this user whatever its bits say). Takes any path, so a
/// name that is not UTF-8 is asked about as it is.
pub fn access(path: impl AsRef<Path>, mode: i32) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(path.as_ref().as_os_str().as_bytes()) else { return false };
    // SAFETY: `c` is a NUL-terminated path that outlives the call.
    unsafe { libc::access(c.as_ptr(), mode) == 0 }
}

fn lexists(path: &str) -> bool {
    fs::symlink_metadata(path).is_ok()
}

/// `registry.writability`: `(writable, reason)`. The nearest EXISTING ancestor of the directory is what must be writable (a missing directory is created by
/// the first write), then whether the filesystem is read-only or out of blocks for an ordinary user, then whether an existing sidecar lock can be opened.
#[must_use]
pub fn writability(path: &str) -> (bool, Option<String>) {
    let d = {
        let d = dirname(path);
        if d.is_empty() { ".".to_string() } else { d }
    };
    let mut probe = d;
    while !lexists(&probe) {
        let parent = dirname(&probe);
        if parent == probe {
            break;
        }
        probe = parent;
    }
    if !Path::new(&probe).is_dir() {
        return (false, Some(format!("{probe} is not a directory, so {path} cannot be created")));
    }
    if !access(&probe, libc::W_OK | libc::X_OK) {
        return (false, Some(format!("{probe} is not writable by this user")));
    }
    let Ok(c) = std::ffi::CString::new(probe.as_str()) else { return (false, Some(format!("could not measure {path}: ValueError: embedded null byte"))) };
    // SAFETY: zeroed `statvfs` and a NUL-terminated path, both live across the call.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &raw mut st) } != 0 {
        let n = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return (false, Some(format!("could not measure {path}: {}: [Errno {n}] {}: {}", py_oserror_name(n), strerror(n), pystr::str_repr(&probe))));
    }
    if st.f_flag & libc::ST_RDONLY != 0 {
        return (false, Some(format!("{probe} is on a read-only filesystem")));
    }
    if st.f_bavail == 0 {
        return (false, Some(format!("{probe} is on a full filesystem")));
    }
    let lock = format!("{path}.lock");
    if lexists(&lock) && !access(&lock, libc::W_OK) {
        return (false, Some(format!("the lock file {lock} cannot be opened for writing")));
    }
    (true, None)
}
