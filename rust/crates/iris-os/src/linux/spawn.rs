//! The one door a supervised child is started through, and the handle held on it afterwards. Which child gets which containment,
//! and what is done when one of these calls fails, is `iris-proc`'s `supervise` module.
//!
//! **The kernel half.** Drop does not run on SIGKILL or a power cut. The child sets `PR_SET_PDEATHSIG` to SIGKILL BETWEEN `fork`
//! AND `exec`, before the program starts, and then checks its parent is still the process that forked it, which closes the
//! window in which the parent died before the `prctl`. A server that must outlive the iris process that started it
//! ([`Lifetime::Detached`]) does not get the signal; that is the only difference.

use std::ffi::OsStr;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use crate::pin::Pinned;
use crate::snapshot;
use crate::sys::{self, Sig};

/// The builder `configure` is given and the child it starts.
pub use std::process::{Child, Command};

/// How a child is set apart from iris's own group, so that one signal reaches its whole tree and none reaches iris.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Isolation {
    /// `setpgid(0, 0)`: the leader of a new process group.
    ProcessGroup,
    /// `setsid()`: the leader of a new session and group (a browser and a dev server both, as the Python does).
    Session,
}

/// Whether the child is signalled when its spawning thread dies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lifetime {
    /// `PR_SET_PDEATHSIG` = SIGKILL: the child dies with iris (a browser).
    DiesWithParent,
    /// No parent-death signal: the child outlives this process (a dev server a later `iris down` stops).
    Detached,
}

/// What a tool child may not exceed, applied in the child between `fork` and `exec` (the Python's `_limits`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// `RLIMIT_FSIZE`, the largest file the child may write, its logs included. Never looser than the hard limit the child inherited (the smaller of the two is set).
    pub file_size: u64,
    /// `RLIMIT_CORE`.
    pub core: u64,
    /// `RLIMIT_DATA` (D-20a, P8-48: the frozen Python sets none), `None` for no limit. Like the other two it is the smaller of this and the hard limit the child inherited.
    pub data: Option<u64>,
}

impl Limits {
    /// A file-size cap and no core dump: the pair the frozen `ffmpeg._limits` sets.
    #[must_use]
    pub fn capped(file_size: u64) -> Limits {
        Limits { file_size, core: 0, data: None }
    }

    /// The same limits and a memory limit (`RLIMIT_DATA`, bytes).
    #[must_use]
    pub fn with_data(self, data: u64) -> Limits {
        Limits { data: Some(data), ..self }
    }
}

/// How one child is to be contained. The fields are `iris-proc`'s `Spec`, borrowed.
#[derive(Clone, Copy, Debug)]
pub struct Containment<'a> {
    pub program: &'a OsStr,
    pub isolation: Isolation,
    pub lifetime: Lifetime,
    /// Descriptors (3 or above) that must SURVIVE into the child. Every other descriptor above 2 is marked close-on-exec.
    pub keep_fds: &'a [i32],
    pub limits: Option<Limits>,
    /// Run `program`, an absolute path, by `execve` itself (no `PATH` search and no `/bin/sh` fallback).
    pub direct_exec: bool,
}

/// Start `what.program` contained as `what` says. `configure` adds arguments, a working directory, an environment and stdio
/// (the default is the null device for all three). The thread this is called on is the one a parent-death signal watches.
pub fn spawn(what: &Containment<'_>, configure: impl FnOnce(&mut Command)) -> io::Result<Child> {
    // An ignored SIGCHLD makes the kernel reap every child at its exit, so a guard's group signal by number would go to a number it no
    // longer holds. Repaired before the fork (and refused if it cannot be).
    sys::ensure_sigchld_not_ignored()?;
    let mut cmd = Command::new(what.program);
    cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    if what.isolation == Isolation::ProcessGroup {
        cmd.process_group(0);
    }
    if what.direct_exec && !std::path::Path::new(what.program).is_absolute() {
        // no PATH search and no working-directory lookup: the path is the recorded one or nothing
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    let (isolation, lifetime, parent, limits) = (what.isolation, what.lifetime, std::process::id(), what.limits);
    // SAFETY: the closure runs in the forked child before exec and calls only async-signal-safe system calls (`setsid`, `prctl`,
    // `getppid`, `sigaction`, `getrlimit`, `setrlimit`); it allocates nothing and takes no lock. It is registered FIRST, so the parent-death
    // signal is armed before any closure `configure` adds. A tool's `SIGXFSZ` is put back to its default and its limits are set here, before
    // the exec, so the child is never unbounded for an instant (a `prlimit` after the spawn would leave that window).
    unsafe {
        cmd.pre_exec(move || {
            if isolation == Isolation::Session && libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            if lifetime == Lifetime::DiesWithParent {
                sys::set_parent_death_signal(Sig::Kill)?;
                // the process that forked us may have died before the prctl: then the signal will never come
                if std::os::unix::process::parent_id() != parent {
                    return Err(io::Error::from_raw_os_error(libc::ESRCH));
                }
            }
            if let Some(l) = limits {
                sys::sigxfsz_to_default()?;
                sys::limit_at_most(sys::Rlimit::FileSize, l.file_size)?;
                sys::limit_at_most(sys::Rlimit::Core, l.core)?;
                if let Some(data) = l.data {
                    sys::limit_at_most(sys::Rlimit::Data, data)?;
                }
            }
            Ok(())
        });
    }
    configure(&mut cmd);
    // Built BEFORE the fork, from what `configure` set (it allocates; the child may not). The environment of a direct exec is the variables `configure` gave
    // (`Command::env`), nothing inherited, whether or not `env_clear` was called.
    let image = if what.direct_exec {
        let envs = cmd.get_envs().filter_map(|(k, v)| v.map(|v| (k, v)));
        Some(sys::ExecImage::new(what.program, cmd.get_args(), envs)?)
    } else {
        None
    };
    // LAST, after any closure `configure` added (a caller that places the CDP pipe with `dup2` has done it by now): every descriptor
    // above 2 that is not in `keep_fds` becomes close-on-exec. `std` closes nothing it did not open, so a descriptor the iris process
    // itself inherited without CLOEXEC (the gate's own lock, found by it: fd 9) would otherwise be inherited by the browser and held
    // by it after iris died. The Python's `close_fds=True` is this. Marking, not closing, keeps `std`'s own exec-status pipe working.
    let mut keep = what.keep_fds.to_vec();
    keep.sort_unstable();
    // SAFETY: the closure calls only `close_range`/`fcntl` (async-signal-safe) over a slice it only reads.
    unsafe {
        cmd.pre_exec(move || sys::cloexec_all_but(&keep));
    }
    if let Some(image) = image {
        // LAST of all, after the close-on-exec marking: `execve` itself, so `Command`'s own `execvp` (and its `/bin/sh` fallback for a file that is not a program) never runs. It returns only on
        // failure, and the errno travels to the parent through `std`'s own status pipe as the spawn error.
        // SAFETY: the closure calls only `execve` over a fully built image, which is async-signal-safe and allocates nothing (`io::Error::from_raw_os_error` is a bare integer).
        unsafe {
            cmd.pre_exec(move || Err(image.exec()));
        }
    }
    cmd.spawn()
}

/// A child [`spawn`] started, held so that it can be asked about and ended together with what it started: a pidfd, and the
/// number that the child, unreaped, keeps allocated.
#[derive(Debug)]
pub struct Held {
    pidfd: OwnedFd,
    pid: u32,
}

impl Held {
    /// Hold `child`. Call it before the child is waited for.
    pub fn new(child: &Child) -> io::Result<Held> {
        let pid = child.id();
        // The child is unreaped, so its pid is ours until we wait: the descriptor refers to it.
        Ok(Held { pidfd: sys::pidfd_open(pid)?, pid })
    }

    /// A second handle on the same process, for a job that runs on another thread.
    pub fn try_clone(&self) -> io::Result<Held> {
        Ok(Held { pidfd: self.pidfd.try_clone()?, pid: self.pid })
    }

    /// Wait up to `timeout` for the child to have exited (it need not be reaped). A read of the held descriptor, never a signal.
    pub fn wait_exit(&self, timeout: Duration) -> io::Result<bool> {
        sys::pidfd_wait_exit(self.pidfd.as_fd(), timeout)
    }

    /// Signal the child's whole process group, by number: ONLY while the child is unreaped, which is what keeps the number its own.
    pub fn signal_tree(&self, sig: Sig) -> io::Result<()> {
        sys::kill_group(self.pid, sig)
    }

    /// SIGKILL the group through a pin on the child (it names the process it was opened for and answers `ESRCH` for one that is
    /// gone, whatever has the number now), then wait up to `budget` for the whole group to be gone.
    pub fn kill_tree_and_wait(self, budget: Duration) {
        let pid = self.pid;
        let pinned = Pinned::from_fd(self.pidfd, pid);
        let _ = pinned.signal(Sig::Kill, Some(pid));
        let end = std::time::Instant::now() + budget;
        while std::time::Instant::now() < end && snapshot::group_has_live_member(pid) {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// The status of a clean exit, for a caller that is asked to wait for a child it has already reaped.
#[must_use]
pub fn exit_success() -> ExitStatus {
    ExitStatus::from_raw(0)
}
