//! `registry.writability`: can a Store at `path` write its state? MEASURED, never tried: nothing is created, opened for writing or touched.
//!
//! It lived in the front crate (`iris doctor`) until P8-32 round 2: `Store::blocked_reason` ends in it in the frozen Python (`return writability(path)[1]`),
//! and the dev-server start, one crate below the front, says that reason in its `started` and `started-unrecorded` answers.

use std::fs;
use std::io;
use std::path::Path;

use iris_os::files;
use iris_verdict::pystr;

use crate::contain::dirname;

/// The Python's exception class for an error number.
fn py_oserror_name(n: i32) -> &'static str {
    match io::Error::from_raw_os_error(n).kind() {
        io::ErrorKind::NotFound => "FileNotFoundError",
        io::ErrorKind::PermissionDenied => "PermissionError",
        io::ErrorKind::NotADirectory => "NotADirectoryError",
        io::ErrorKind::IsADirectory => "IsADirectoryError",
        io::ErrorKind::AlreadyExists => "FileExistsError",
        _ => "OSError",
    }
}

/// `os.access(path, mode)` (the REAL uid, as the Python's is), public since P8-48: `ffmpeg` locating asks `X_OK` of a file by what the kernel says. See [`files::access`].
pub use iris_os::files::access;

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
    if !files::may_create_in(&probe) {
        return (false, Some(format!("{probe} is not writable by this user")));
    }
    let volume = match files::volume(&probe) {
        Ok(v) => v,
        Err(files::VolumeError::Nul) => return (false, Some(format!("could not measure {path}: ValueError: embedded null byte"))),
        Err(files::VolumeError::Os(n)) => {
            return (false, Some(format!("could not measure {path}: {}: [Errno {n}] {}: {}", py_oserror_name(n), files::strerror(n), pystr::str_repr(&probe))));
        }
    };
    if volume.read_only {
        return (false, Some(format!("{probe} is on a read-only filesystem")));
    }
    if volume.full {
        return (false, Some(format!("{probe} is on a full filesystem")));
    }
    let lock = format!("{path}.lock");
    if lexists(&lock) && !files::may_write(&lock) {
        return (false, Some(format!("the lock file {lock} cannot be opened for writing")));
    }
    (true, None)
}
