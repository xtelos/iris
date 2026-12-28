//! A profile directory iris made, and the launch guard that undoes a half-finished open.
//!
//! **The name carries its creator.** `iris-session-p<pid>t<starttime>-<random>`: the process that made it, by the `(pid, start
//! time)` identity pair of SPEC I-3. A directory that is made and then abandoned by a SIGKILL (no `Drop` runs) is the leak the
//! Python has no answer to, because nothing records it: the registry names a profile directory only once the browser is up. The
//! name is written by the same system call that makes the directory, so there is no window in which a directory exists without
//! its creator on it, and `iris-state`'s orphan sweep (`orphans.rs`) can tell a directory whose creator is gone from one an
//! open is still working on. A name is a claim, never an identity: the sweep removes through the containment tokens, only a real
//! directory this user owns, only when no record stands on it, and only when its creator's pair no longer names a running process.
//! A directory the frozen Python made carries no creator and is never touched by the sweep.
//!
//! [`Launch`] is the other half: the directory and the child, together, until the caller has recorded them. Dropped without
//! [`Launch::commit`] (an error, a `?`, a panic unwinding) it ends the child first and then removes the directory, so a failure
//! between spawn and record leaves neither.

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::Command;

use iris_os::files;

use crate::snapshot;
use crate::supervise::{Identity, SpawnError, Spec, Supervised, Supervisor};

/// The prefix every session's profile directory carries (`session._PROFILE_PREFIX`; `iris_state::contain::PROFILE_PREFIX`).
pub const PREFIX: &str = "iris-session-";

/// The `(pid, start time)` a directory name says made it, or `None` for a name with no creator on it (one the Python made, or
/// anything else). The shape is `iris-session-p<digits>t<digits>-<rest>`, and `<rest>` is not empty.
#[must_use]
pub fn creator_of(name: &str) -> Option<(u32, u64)> {
    let rest = name.strip_prefix(PREFIX)?.strip_prefix('p')?;
    let (pid, rest) = rest.split_once('t')?;
    let (start, tail) = rest.split_once('-')?;
    if tail.is_empty() || pid.is_empty() || start.is_empty() || !pid.bytes().all(|b| b.is_ascii_digit()) || !start.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((pid.parse().ok()?, start.parse().ok()?))
}

fn random_hex() -> io::Result<String> {
    let mut bytes = [0u8; 8];
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// A profile directory this process made and owns until [`ProfileDir::keep`].
#[derive(Debug)]
pub struct ProfileDir {
    path: PathBuf,
    armed: bool,
    /// An interrupt removes the directory too (P8-32 round 2): registered while a [`crate::interrupt::Scope`] is installed, and registered BEFORE the
    /// browser that uses it, so it runs after that browser's group is gone (latest first), as the Python's `finally` removes the directory after closing it.
    interrupt: Option<crate::interrupt::Cleanup>,
}

/// Remove `path` if it is still a real directory this user owns: the exact path a [`ProfileDir`] made, and never a symlink, a FIFO or somebody else's.
fn remove_ours(path: &Path) {
    let ours = fs::symlink_metadata(path).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink() && !files::is_fifo(m.file_type()) && Some(files::owner_uid(&m)) == snapshot::own_uid());
    if ours {
        let _ = fs::remove_dir_all(path);
    }
}

impl ProfileDir {
    /// Make `iris-session-p<pid>t<start>-<random>` directly inside `tmp`, mode 0700. The creator is THIS process, by its own
    /// identity pair; a process whose start time cannot be read makes no directory (a creator nobody can check is a leak).
    pub fn create(tmp: &Path) -> io::Result<ProfileDir> {
        ProfileDir::create_prefixed(tmp, PREFIX)
    }

    /// [`ProfileDir::create`] under another prefix (`iris-cut-` for the scratch browser of `iris cut`, P8-47): `<prefix>p<pid>t<start>-<random>`, the same creator claim, mode and
    /// removal. The prefix is the CALLER's and is not one the orphan sweep reads (it sweeps `iris-session-` directories only), so a cut's directory is removed by the value that
    /// made it or not at all, as the frozen `iris cut` removes its own `mkdtemp(prefix="iris-cut-")`.
    pub fn create_prefixed(tmp: &Path, prefix: &str) -> io::Result<ProfileDir> {
        let me = std::process::id();
        let start = snapshot::read(me).map(|s| s.starttime).ok_or_else(|| io::Error::other("this process's start time cannot be read"))?;
        for _ in 0..16 {
            let path = tmp.join(format!("{prefix}p{me}t{start}-{}", random_hex()?));
            match files::dir_builder(0o700).create(&path) {
                Ok(()) => {
                    // on an interrupt the browser's group is already gone (its job is registered later, so it runs first); a late write by a dying process
                    // can still leave one entry behind the first pass, so the removal is tried a few times
                    let job_path = path.clone();
                    let interrupt = crate::interrupt::register(move || {
                        for _ in 0..10 {
                            remove_ours(&job_path);
                            if !job_path.exists() {
                                break;
                            }
                            std::thread::sleep(std::time::Duration::from_millis(100));
                        }
                    });
                    return Ok(ProfileDir { path, armed: true, interrupt: Some(interrupt) });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(io::ErrorKind::AlreadyExists, "no unused profile directory name after 16 tries"))
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The directory now belongs to a record: it is no longer removed on drop.
    #[must_use]
    pub fn keep(mut self) -> PathBuf {
        self.armed = false;
        self.interrupt = None;
        std::mem::take(&mut self.path)
    }
}

impl Drop for ProfileDir {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        // The exact path this value made, and only if it is still a real directory this user owns (`remove_dir_all` removes a
        // symlink's own entry and never follows one, but a swapped-in directory of someone else's is not ours to empty).
        remove_ours(&self.path);
    }
}

/// Why a launch failed. Nothing is left behind in either case.
#[derive(Debug)]
pub enum LaunchError {
    Directory(io::Error),
    Spawn(SpawnError),
}

impl std::fmt::Display for LaunchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LaunchError::Directory(e) => write!(f, "could not make the profile directory: {e}"),
            LaunchError::Spawn(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for LaunchError {}

/// A profile directory and its child, held together until the caller has recorded them.
#[derive(Debug)]
pub struct Launch {
    // Declaration order is drop order: the child ends BEFORE its directory is removed, because the browser writes into it.
    child: Option<Supervised>,
    profile: Option<ProfileDir>,
}

impl Launch {
    /// Make the directory, then spawn on the dedicated thread with `configure` given the directory's path (to build
    /// `--user-data-dir=`). If the spawn fails the directory is removed before the error returns.
    pub fn begin<F>(supervisor: &Supervisor, tmp: &Path, spec: Spec, configure: F) -> Result<Launch, LaunchError>
    where
        F: FnOnce(&mut Command, &Path) + Send + 'static,
    {
        let profile = ProfileDir::create(tmp).map_err(LaunchError::Directory)?;
        let path = profile.path().to_path_buf();
        let child = supervisor.spawn(spec, move |cmd| configure(cmd, &path)).map_err(LaunchError::Spawn)?;
        Ok(Launch { child: Some(child), profile: Some(profile) })
    }

    #[must_use]
    pub fn pid(&self) -> u32 {
        self.child.as_ref().map_or(0, Supervised::pid)
    }

    #[must_use]
    pub fn identity(&self) -> Option<&Identity> {
        self.child.as_ref().map(Supervised::identity)
    }

    #[must_use]
    pub fn profile_path(&self) -> &Path {
        self.profile.as_ref().map_or(Path::new(""), ProfileDir::path)
    }

    /// The record is written: the guard and the directory pass to the caller, who now owns ending the one and removing the other.
    #[must_use]
    pub fn commit(mut self) -> (Supervised, PathBuf) {
        let child = self.child.take().expect("a launch commits once");
        let dir = self.profile.take().expect("a launch commits once").keep();
        (child, dir)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt as _;

    #[test]
    fn a_name_says_who_made_it_and_only_this_shape_does() {
        assert_eq!(creator_of("iris-session-p123t456-abcdef"), Some((123, 456)));
        assert_eq!(creator_of("iris-session-p1t0-x"), Some((1, 0)));
        for no in [
            "iris-session-abcdefgh",
            "iris-session-p123t456",
            "iris-session-p123t456-",
            "iris-session-pt456-x",
            "iris-session-p123t-x",
            "iris-session-p12a3t456-x",
            "iris-session-p-1t456-x",
            "xiris-session-p123t456-x",
            "iris-session-P123t456-x",
            "iris-session-p99999999999999999999t1-x",
        ] {
            assert_eq!(creator_of(no), None, "{no}");
        }
        // the first `t` and the first `-` split the creator from the rest, whatever the rest holds
        assert_eq!(creator_of("iris-session-p123t4-5t6-x"), Some((123, 4)));
    }

    #[test]
    fn a_created_directory_is_private_carries_its_creator_and_is_removed_on_drop() {
        let tmp = std::env::temp_dir().join(format!("iris-proc-profile-{}", std::process::id()));
        fs::create_dir_all(&tmp).unwrap();
        let dir = ProfileDir::create(&tmp).unwrap();
        let path = dir.path().to_path_buf();
        let name = path.file_name().unwrap().to_str().unwrap().to_string();
        let me = snapshot::read(std::process::id()).unwrap();
        assert_eq!(creator_of(&name), Some((me.pid, me.starttime)));
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o700);
        drop(dir);
        assert!(!path.exists());
        let kept = ProfileDir::create(&tmp).unwrap().keep();
        assert!(kept.is_dir(), "a kept directory is the record's now");
        fs::remove_dir_all(&tmp).unwrap();
    }
}
