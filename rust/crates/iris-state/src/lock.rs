//! The lock sidecar: `flock` on `<state file>.lock`, never on the state file itself (C-5).
//!
//! A write replaces the state file (a temp file, then a rename), so its inode changes on every write and a lock held on the
//! state file's own inode would be released by the very write it guards. Both implementations lock the same SIDECAR with the
//! same `flock(LOCK_EX)`, so the kernel serialises them against each other: one blocks while the other holds, in both
//! directions (`std::fs::File::lock` is `flock(2)` on Linux and macOS, which P8-02 found, so there is no lock crate).
//!
//! `acquire` blocks without a timeout, as the Python's `registry.Lock.__enter__` does: a writer that gave up would be a
//! writer that skipped the serialisation. [`Lock::try_acquire`] is the one non-blocking form, for a probe that wants to know
//! whether somebody else holds the lock without waiting for it (the doctor, and the tests that prove the exclusion).
//!
//! **Stricter than the Python on one point (security audit LOW-6).** The Python opens the sidecar with `open(path, "w")`, which
//! follows a symlink at `<state>.lock` and TRUNCATES its target: a link planted in a state directory another account can write
//! empties any file this user can. The Rust opens it with `O_NOFOLLOW` and without `O_TRUNC` (the lock file's content means
//! nothing), and a sidecar that is a symlink is [`LockError::Symlink`]: nothing is locked and nothing is written.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// `O_NOFOLLOW`, by platform (no libc crate): the value differs between the architectures Linux supports and from the BSDs.
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm", target_arch = "powerpc", target_arch = "powerpc64")))]
const O_NOFOLLOW: i32 = 0o100_000;
#[cfg(all(target_os = "linux", not(any(target_arch = "aarch64", target_arch = "arm", target_arch = "powerpc", target_arch = "powerpc64"))))]
const O_NOFOLLOW: i32 = 0o400_000;
#[cfg(not(target_os = "linux"))]
const O_NOFOLLOW: i32 = 0x100;

/// The sidecar's path: the state file's path with `.lock` appended (`registry.Lock`).
#[must_use]
pub fn sidecar_of(state_file: &Path) -> PathBuf {
    let mut s = state_file.as_os_str().to_owned();
    s.push(".lock");
    PathBuf::from(s)
}

/// Why a lock could not be taken.
#[derive(Debug)]
pub enum LockError {
    /// The sidecar is a symlink (or became one while it was opened): refused, never followed.
    Symlink(PathBuf),
    /// Anything else the file system said.
    Io(io::Error),
}

impl From<io::Error> for LockError {
    fn from(e: io::Error) -> LockError {
        LockError::Io(e)
    }
}

impl std::fmt::Display for LockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LockError::Symlink(p) => write!(f, "the lock file {} is a symlink, which iris will not open", p.display()),
            LockError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for LockError {}

fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

/// The sentence for a sidecar that is a symlink, or `None` (what `iris doctor` and `blocked_reason` say).
#[must_use]
pub fn sidecar_problem(state_file: &Path) -> Option<String> {
    let side = sidecar_of(state_file);
    is_symlink(&side).then(|| {
        format!(
            "the lock file {} is a symlink, and iris will not lock through one (opening it for writing would follow the link and truncate whatever it points \
             at). Remove the link yourself (iris never deletes it) or point IRIS_SESSIONS and IRIS_STATE at a directory you own",
            side.display()
        )
    })
}

/// An exclusive hold on a registry's lock sidecar, released when it is dropped (the descriptor closes).
#[derive(Debug)]
pub struct Lock {
    file: File,
}

fn open_sidecar(state_file: &Path) -> Result<File, LockError> {
    let side = sidecar_of(state_file);
    if let Some(dir) = side.parent() {
        if !dir.as_os_str().is_empty() {
            fs::create_dir_all(dir)?;
        }
    }
    if is_symlink(&side) {
        return Err(LockError::Symlink(side));
    }
    // Create it if it is missing (owner and umask decide the mode), never follow a link, never truncate.
    let file = match OpenOptions::new().write(true).create(true).custom_flags(O_NOFOLLOW).open(&side) {
        Ok(f) => f,
        // `O_NOFOLLOW` on a link is ELOOP; a link that appeared after the check above is named as what it is
        Err(e) => return Err(if is_symlink(&side) { LockError::Symlink(side) } else { LockError::Io(e) }),
    };
    // The descriptor must be the file the path names NOW: a swap between the open and here is refused.
    match (file.metadata(), fs::symlink_metadata(&side)) {
        (Ok(a), Ok(b)) if !b.file_type().is_symlink() && a.dev() == b.dev() && a.ino() == b.ino() => Ok(file),
        _ => Err(LockError::Symlink(side)),
    }
}

impl Lock {
    /// Take the exclusive lock, waiting as long as it takes.
    pub fn acquire(state_file: &Path) -> Result<Lock, LockError> {
        let file = open_sidecar(state_file)?;
        file.lock()?;
        Ok(Lock { file })
    }

    /// Take the exclusive lock if nobody holds it, else `Ok(None)` at once.
    pub fn try_acquire(state_file: &Path) -> Result<Option<Lock>, LockError> {
        let file = open_sidecar(state_file)?;
        match file.try_lock() {
            Ok(()) => Ok(Some(Lock { file })),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(e)) => Err(LockError::Io(e)),
        }
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("iris-state-lock-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn a_second_try_is_refused_while_the_first_holds_and_succeeds_after() {
        let dir = scratch("try");
        let state = dir.join("sessions.json");
        let first = Lock::acquire(&state).unwrap();
        assert!(Lock::try_acquire(&state).unwrap().is_none(), "the lock is exclusive");
        drop(first);
        assert!(Lock::try_acquire(&state).unwrap().is_some());
        assert!(sidecar_of(&state).ends_with("sessions.json.lock"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn o_nofollow_is_the_flag_this_platform_means() {
        // the constant is hand-written per platform: prove it refuses a link here (ELOOP), not merely that it compiles
        let dir = scratch("nofollow");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("target"), "x").unwrap();
        std::os::unix::fs::symlink(dir.join("target"), dir.join("link")).unwrap();
        let err = OpenOptions::new().write(true).custom_flags(O_NOFOLLOW).open(dir.join("link")).unwrap_err();
        assert_eq!(err.raw_os_error().map(|c| c == 40 || c == 62), Some(true), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }
}
