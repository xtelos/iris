//! The supervised child: one dedicated spawn thread (SPEC C-24), a guard whose drop terminates and reaps, a held pidfd, and
//! tree containment by process group (SPEC supervisor table, Linux column).
//!
//! **Why one thread.** `PR_SET_PDEATHSIG` is delivered when the THREAD that created the child exits, not when the process does
//! (R3 A3). A child spawned from a thread that later retires (an async runtime's blocking pool does this to its idle threads)
//! is killed under a live session. Every spawn here is therefore run by [`Supervisor`]'s one thread, which loops for the life of
//! the process and cannot be asked to exit: a panic inside a spawn is caught and answered, never allowed to end the loop, because
//! the thread's death would signal every live child at once. `spawn_core` is the work itself, and it is `pub(crate)` so the
//! negative control of the tests can run it on the WRONG thread and watch the child die.
//!
//! **What the guard owns.** A [`Supervised`] holds the unreaped [`Child`] (so its pid cannot be reused while iris holds it: a
//! signal to the group of an unreaped leader reaches that group and nothing else), a pidfd (liveness is a read of it, never a
//! signal), and the identity read at spawn. Dropping it sends SIGTERM to the group, waits a bounded grace, sends SIGKILL to the
//! group and reaps. A child is always the leader of its own group (or session), so one signal reaches the tree.
//!
//! **The kernel half.** Drop does not run on SIGKILL or a power cut. The child sets `PR_SET_PDEATHSIG` to SIGKILL BETWEEN `fork`
//! AND `exec`, before the program starts, and then checks its parent is still the process that forked it, which closes the
//! window in which the parent died before the `prctl`. A server that must outlive the iris process that started it
//! ([`Lifetime::Detached`]) does not get the signal; that is the only difference.
//!
//! **A tool** ([`Spec::tool`], P8-48: `ffmpeg`) is the same guard with two more things in the same `pre_exec` and one at its end: `SIGXFSZ` back to its default and
//! `RLIMIT_FSIZE`/`RLIMIT_CORE` (and `RLIMIT_DATA`, D-20a, when asked) set (the smaller of the inherited hard limit and the cap) right after the parent-death signal, and, after the close-on-exec marking, a direct
//! `execve` of the absolute path in place of `Command`'s `execvp`, which would hand a file the kernel cannot execute to `/bin/sh`. Both are off for a browser and a dev server.

use std::ffi::OsString;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Sender};
use std::sync::OnceLock;
use std::time::Duration;

use crate::snapshot;
use crate::sys::{self, Sig};

/// How long a dropped guard waits for SIGTERM to be enough before SIGKILL.
pub const DROP_GRACE: Duration = Duration::from_secs(2);
/// How long a kill waits for the kernel to report the exit before iris gives up on reaping (an uninterruptible process).
const KILL_WAIT: Duration = Duration::from_secs(5);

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

/// What to run, and how it is contained. The arguments, the working directory and the environment are the caller's, set in the
/// `configure` closure of [`Supervisor::spawn`].
///
/// `limits` and `direct_exec` are OPT-IN and both are off for [`Spec::browser`] and [`Spec::dev_server`]: a browser's own children would inherit an `RLIMIT_FSIZE`
/// (`docs/gotchas/browser-cdp.md`), and a browser or a dev server is started through `Command` as it always was. [`Spec::tool`] is the one constructor that turns them on.
#[derive(Clone, Debug)]
pub struct Spec {
    pub program: OsString,
    pub isolation: Isolation,
    pub lifetime: Lifetime,
    /// Descriptors (3 or above) that must SURVIVE into the child: the ones a `pre_exec` closure of `configure` places there (the CDP
    /// pipe at 3 and 4, P8-19). Every other descriptor above 2 the child inherited is marked close-on-exec before the exec.
    pub keep_fds: Vec<i32>,
    /// A file-size and core limit set in the child before `exec`, with `SIGXFSZ` put back to its default first (`None`: the child inherits iris's own limits and signal dispositions).
    pub limits: Option<Limits>,
    /// Run `program` by `execve` itself, from `program` as an ABSOLUTE path, with exactly the environment `configure` set and no `PATH` search (`None`/`false`: `Command`'s `execvp`, which runs a
    /// file the kernel cannot execute through `/bin/sh`). The child's `argv[0]` is `program`, whatever `configure` says to `arg0`. A failure is the spawn error, with its errno.
    pub direct_exec: bool,
}

impl Spec {
    /// A browser: its own session, dead when iris is.
    #[must_use]
    pub fn browser(program: impl Into<OsString>) -> Spec {
        Spec { program: program.into(), isolation: Isolation::Session, lifetime: Lifetime::DiesWithParent, keep_fds: Vec::new(), limits: None, direct_exec: false }
    }

    /// A dev server: its own session, and it stays up after this process exits.
    #[must_use]
    pub fn dev_server(program: impl Into<OsString>) -> Spec {
        Spec { program: program.into(), isolation: Isolation::Session, lifetime: Lifetime::Detached, keep_fds: Vec::new(), limits: None, direct_exec: false }
    }

    /// A tool iris runs for one job and then ends (P8-48, `ffmpeg`): its own session, dead when iris is, run by a direct `execve` of the absolute path `program` (so a text file with the execute bit is
    /// a spawn error and never a shell script), under `limits`. The environment is exactly what `configure` sets with `Command::env`; nothing of iris's own is inherited. Close-on-exec is set on every
    /// descriptor above 2 first, so only 0, 1 and 2 reach it.
    #[must_use]
    pub fn tool(program: impl Into<OsString>, limits: Limits) -> Spec {
        Spec { program: program.into(), isolation: Isolation::Session, lifetime: Lifetime::DiesWithParent, keep_fds: Vec::new(), limits: Some(limits), direct_exec: true }
    }

    /// Descriptors that survive into the child (see [`Spec::keep_fds`]).
    #[must_use]
    pub fn keeping(mut self, fds: &[i32]) -> Spec {
        self.keep_fds = fds.to_vec();
        self
    }
}

/// Why a spawn did not give a guard. In every case nothing was left running.
#[derive(Debug)]
pub enum SpawnError {
    /// `fork`/`exec` failed (no such program, a permission, `ENOMEM`).
    Spawn(io::Error),
    /// The child started but iris could not hold it (no pidfd), so it was killed and reaped rather than kept unheld.
    Unheld(io::Error),
    /// The child did not lead its own group, so one signal would not have reached its tree; it was killed and reaped.
    NotIsolated,
    /// The spawn thread is gone (it never exits on its own, so this is a process that is tearing down).
    SpawnerGone,
    /// The spawn panicked; the panic was caught on the spawn thread.
    Panicked(String),
}

impl std::fmt::Display for SpawnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SpawnError::Spawn(e) => write!(f, "could not start the program: {e}"),
            SpawnError::Unheld(e) => write!(f, "started the program but could not hold it (pidfd): {e}"),
            SpawnError::NotIsolated => write!(f, "the program did not become the leader of its own process group"),
            SpawnError::SpawnerGone => write!(f, "the spawn thread has ended"),
            SpawnError::Panicked(m) => write!(f, "the spawn panicked: {m}"),
        }
    }
}

impl std::error::Error for SpawnError {}

/// How a teardown ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// SIGTERM was enough within the grace.
    Terminated,
    /// It was not, and SIGKILL followed.
    Killed,
    /// The leader had already exited when the teardown started.
    AlreadyExited,
}

/// What a teardown reports.
#[derive(Clone, Copy, Debug)]
pub struct Exit {
    pub how: Ended,
    /// The leader's exit status, `None` only when it could not be collected (a process that would not die in [`KILL_WAIT`]).
    pub status: Option<ExitStatus>,
}

/// The identity of a child at spawn, in the shape a registry record carries it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub exe: Option<String>,
    pub starttime: Option<u64>,
}

/// A running child iris holds. Dropping it ends the child.
#[derive(Debug)]
pub struct Supervised {
    child: Option<Child>,
    pidfd: OwnedFd,
    pid: u32,
    identity: Identity,
    lifetime: Lifetime,
    spawned_on: u32,
    /// For a child that dies with iris (a browser): what an interrupt ends it with while a [`crate::interrupt::Scope`] is installed. Declared last, so it is
    /// dropped after the guard's own teardown has run.
    _interrupt: Option<crate::interrupt::Cleanup>,
}

/// What an interrupt does to a browser's group: SIGKILL through a pidfd clone (it names the process it was opened for and answers `ESRCH` for one that is
/// gone, whatever has the number now), then wait for the whole group to be gone, so the profile directory is removed after the processes that write into it.
fn end_group_on_interrupt(fd: OwnedFd, pid: u32) {
    let pinned = crate::pin::Pinned::from_fd(fd, pid);
    let _ = pinned.signal(Sig::Kill, Some(pid));
    let end = std::time::Instant::now() + Duration::from_secs(3);
    while std::time::Instant::now() < end && snapshot::group_has_live_member(pid) {
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A child that is killed and reaped unless it is disarmed: what holds it between `spawn` and the end of `spawn_core`.
struct Armed(Option<Child>);

impl Armed {
    fn take(mut self) -> Child {
        self.0.take().expect("armed")
    }
}

impl Drop for Armed {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let pgid = child.id();
            let _ = sys::kill_group(pgid, Sig::Kill);
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// The spawn itself. Runs on [`Supervisor`]'s thread; `pub(crate)` for the tests' negative control, which runs it elsewhere.
pub(crate) fn spawn_core(spec: &Spec, configure: impl FnOnce(&mut Command)) -> Result<Supervised, SpawnError> {
    // An ignored SIGCHLD makes the kernel reap every child at its exit, so a guard's group signal by number would go to a number it no
    // longer holds. Repaired before the fork (and refused if it cannot be).
    sys::ensure_sigchld_not_ignored().map_err(SpawnError::Spawn)?;
    let mut cmd = Command::new(&spec.program);
    cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    if spec.isolation == Isolation::ProcessGroup {
        cmd.process_group(0);
    }
    if spec.direct_exec && !std::path::Path::new(&spec.program).is_absolute() {
        // no PATH search and no working-directory lookup: the path is the recorded one or nothing
        return Err(SpawnError::Spawn(io::Error::from_raw_os_error(libc::EINVAL)));
    }
    let (isolation, lifetime, parent, limits) = (spec.isolation, spec.lifetime, std::process::id(), spec.limits);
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
    let image = if spec.direct_exec {
        let envs = cmd.get_envs().filter_map(|(k, v)| v.map(|v| (k, v)));
        Some(sys::ExecImage::new(&spec.program, cmd.get_args(), envs).map_err(SpawnError::Spawn)?)
    } else {
        None
    };
    // LAST, after any closure `configure` added (a caller that places the CDP pipe with `dup2` has done it by now): every descriptor
    // above 2 that is not in `keep_fds` becomes close-on-exec. `std` closes nothing it did not open, so a descriptor the iris process
    // itself inherited without CLOEXEC (the gate's own lock, found by it: fd 9) would otherwise be inherited by the browser and held
    // by it after iris died. The Python's `close_fds=True` is this. Marking, not closing, keeps `std`'s own exec-status pipe working.
    let mut keep = spec.keep_fds.clone();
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
    let spawned_on = sys::thread_id();
    let armed = Armed(Some(cmd.spawn().map_err(SpawnError::Spawn)?));
    let pid = armed.0.as_ref().map(Child::id).expect("armed");
    // The child is unreaped, so its pid is ours until we wait: the descriptor refers to it.
    let pidfd = sys::pidfd_open(pid).map_err(SpawnError::Unheld)?;
    let snap = snapshot::read(pid);
    if snap.as_ref().is_some_and(|s| s.pgid != pid) {
        return Err(SpawnError::NotIsolated);
    }
    let identity = Identity { exe: snap.as_ref().and_then(|s| s.exe.clone()), starttime: snap.as_ref().map(|s| s.starttime) };
    // a browser is ended by an interrupt too (P8-32 round 2): a clone of the descriptor, because the job runs on another thread
    let interrupt = if lifetime == Lifetime::DiesWithParent {
        pidfd.try_clone().ok().map(|fd| crate::interrupt::register(move || end_group_on_interrupt(fd, pid)))
    } else {
        None
    };
    Ok(Supervised { child: Some(armed.take()), pidfd, pid, identity, lifetime, spawned_on, _interrupt: interrupt })
}

type Job = Box<dyn FnOnce() + Send>;

/// The one thread every supervised child is spawned from.
pub struct Supervisor {
    jobs: Sender<Job>,
    thread: u32,
}

impl Supervisor {
    /// Start a spawn thread. Production code uses [`Supervisor::global`]: a second supervisor is a second thread whose end kills
    /// its children, which is what the tests use it for.
    pub fn start() -> io::Result<Supervisor> {
        let (jobs, rx) = mpsc::channel::<Job>();
        let (told, hear) = mpsc::channel::<u32>();
        std::thread::Builder::new().name("iris-spawner".to_string()).spawn(move || {
            let _ = told.send(sys::thread_id());
            // Ends only when every Sender is gone, which for the global supervisor is never.
            while let Ok(job) = rx.recv() {
                // a panic in a job must not end this loop: this thread's death would signal every live child
                let _ = catch_unwind(AssertUnwindSafe(job));
            }
        })?;
        let thread = hear.recv().map_err(|_| io::Error::other("the spawn thread did not start"))?;
        Ok(Supervisor { jobs, thread })
    }

    /// The process's one supervisor, started on first use.
    pub fn global() -> Result<&'static Supervisor, SpawnError> {
        static GLOBAL: OnceLock<Result<Supervisor, String>> = OnceLock::new();
        match GLOBAL.get_or_init(|| Supervisor::start().map_err(|e| e.to_string())) {
            Ok(s) => Ok(s),
            Err(e) => Err(SpawnError::Spawn(io::Error::other(e.clone()))),
        }
    }

    /// The kernel thread id every child of this supervisor is forked from.
    #[must_use]
    pub fn spawner_thread_id(&self) -> u32 {
        self.thread
    }

    /// Spawn on the dedicated thread and hand the guard back. `configure` runs ON that thread, after the supervisor's own setup,
    /// to add arguments, a working directory, an environment and stdio (the default is the null device for all three).
    pub fn spawn<F>(&self, spec: Spec, configure: F) -> Result<Supervised, SpawnError>
    where
        F: FnOnce(&mut Command) + Send + 'static,
    {
        let (reply, answer) = mpsc::sync_channel::<Result<Supervised, SpawnError>>(1);
        let job: Job = Box::new(move || {
            let out = match catch_unwind(AssertUnwindSafe(|| spawn_core(&spec, configure))) {
                Ok(r) => r,
                Err(payload) => {
                    let message = payload.downcast_ref::<&str>().map(|s| (*s).to_string()).or_else(|| payload.downcast_ref::<String>().cloned());
                    Err(SpawnError::Panicked(message.unwrap_or_else(|| "(not a string)".to_string())))
                }
            };
            // a caller that stopped listening drops the guard here, which ends the child
            let _ = reply.send(out);
        });
        self.jobs.send(job).map_err(|_| SpawnError::SpawnerGone)?;
        answer.recv().map_err(|_| SpawnError::SpawnerGone)?
    }
}

impl Supervised {
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// The group the child leads: its own pid, always (checked at spawn).
    #[must_use]
    pub fn pgid(&self) -> u32 {
        self.pid
    }

    #[must_use]
    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    /// The kernel thread this child was forked from (the supervisor's, in production).
    #[must_use]
    pub fn spawned_on(&self) -> u32 {
        self.spawned_on
    }

    #[must_use]
    pub fn lifetime(&self) -> Lifetime {
        self.lifetime
    }

    /// Is the leader still running? A read of the held pidfd: no signal is sent, and a zombie (exited, not yet reaped) is not
    /// running. `Err` is "could not tell", never `false`.
    pub fn is_running(&self) -> io::Result<bool> {
        if self.child.is_none() {
            return Ok(false);
        }
        sys::pidfd_wait_exit(self.pidfd.as_fd(), Duration::ZERO).map(|exited| !exited)
    }

    /// Wait up to `timeout` for the leader to exit (not to be reaped). `Ok(true)` when it has.
    pub fn wait_exit(&self, timeout: Duration) -> io::Result<bool> {
        if self.child.is_none() {
            return Ok(true);
        }
        sys::pidfd_wait_exit(self.pidfd.as_fd(), timeout)
    }

    /// Reap the leader if it has exited, without waiting.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        let Some(child) = self.child.as_mut() else { return Ok(None) };
        let got = child.try_wait()?;
        if got.is_some() {
            self.child = None;
        }
        Ok(got)
    }

    /// Wait for the leader and reap it.
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        let Some(mut child) = self.child.take() else { return Ok(ExitStatus::from_raw(0)) };
        child.wait()
    }

    /// SIGTERM to the group, a bounded grace, then SIGKILL to the group, then reap. The group is signalled while the leader is
    /// still unreaped, so its number cannot have been reused.
    pub fn terminate(&mut self, grace: Duration) -> io::Result<Exit> {
        if self.child.is_none() {
            return Ok(Exit { how: Ended::AlreadyExited, status: None });
        }
        let already = sys::pidfd_wait_exit(self.pidfd.as_fd(), Duration::ZERO)?;
        if !already {
            let _ = sys::kill_group(self.pid, Sig::Term);
        }
        let in_grace = already || sys::pidfd_wait_exit(self.pidfd.as_fd(), grace)?;
        // the leader (alive, or a zombie that still holds the number) pins the group: sweep what ignored SIGTERM
        let _ = sys::kill_group(self.pid, Sig::Kill);
        let status = self.reap_after_kill();
        let how = if already { Ended::AlreadyExited } else if in_grace { Ended::Terminated } else { Ended::Killed };
        Ok(Exit { how, status })
    }

    /// SIGKILL the group now and reap.
    pub fn kill(&mut self) -> io::Result<Exit> {
        if self.child.is_none() {
            return Ok(Exit { how: Ended::AlreadyExited, status: None });
        }
        let _ = sys::kill_group(self.pid, Sig::Kill);
        let status = self.reap_after_kill();
        Ok(Exit { how: Ended::Killed, status })
    }

    fn reap_after_kill(&mut self) -> Option<ExitStatus> {
        let mut child = self.child.take()?;
        match sys::pidfd_wait_exit(self.pidfd.as_fd(), KILL_WAIT) {
            Ok(true) => child.wait().ok(),
            // would not die (uninterruptible) or could not be read: waiting would hang a drop, so the corpse is left to init
            _ => {
                std::mem::forget(child);
                None
            }
        }
    }

    /// The child's piped stdout, once (the default is the null device; a caller that asked for a pipe in `configure` reads it here).
    pub fn take_stdout(&mut self) -> Option<std::process::ChildStdout> {
        self.child.as_mut()?.stdout.take()
    }

    /// Give up the guard WITHOUT ending the child: the caller takes the `Child` to reap it. Only for a [`Lifetime::Detached`]
    /// server a later process stops; a browser is never let go, because nothing else would end it.
    #[must_use]
    pub fn leave_running(mut self) -> Option<Child> {
        self.child.take()
    }
}

impl Drop for Supervised {
    fn drop(&mut self) {
        if self.child.is_some() {
            let _ = self.terminate(DROP_GRACE);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    fn sleep_spec() -> Spec {
        Spec::browser("sleep")
    }

    /// THE NEGATIVE CONTROL of C-24. `spawn_core` is the very function the dedicated thread runs; here it runs on an ORDINARY thread
    /// that then exits, which is what spawning from an async runtime's blocking pool does. The kernel signals the child when that
    /// thread dies, so the child is killed while this process lives. If this test ever fails, the survival tests in
    /// `tests/supervise.rs` prove nothing (they would pass whatever the spawner did).
    #[test]
    fn a_child_spawned_from_a_thread_that_exits_is_killed_while_the_process_lives() {
        let (tx, rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let child = spawn_core(&sleep_spec(), |c| {
                c.arg("600");
            })
            .expect("spawn");
            tx.send(child).unwrap();
        });
        let child = rx.recv().unwrap();
        worker.join().unwrap();
        assert!(child.wait_exit(Duration::from_secs(10)).unwrap(), "the spawning thread exited and the kernel killed the child");
    }

    /// The same control for a retiring idle pool thread (the form the survival test uses to stand in for an async runtime).
    #[test]
    fn a_child_spawned_from_a_retiring_idle_pool_thread_is_killed_too() {
        let (job_tx, job_rx) = mpsc::channel::<mpsc::Sender<Supervised>>();
        let pool = std::thread::spawn(move || {
            while let Ok(reply) = job_rx.recv_timeout(Duration::from_millis(150)) {
                reply
                    .send(spawn_core(&sleep_spec(), |c| {
                        c.arg("600");
                    })
                    .expect("spawn"))
                    .unwrap();
            }
        });
        let (reply_tx, reply_rx) = mpsc::channel();
        job_tx.send(reply_tx).unwrap();
        let child = reply_rx.recv().unwrap();
        pool.join().unwrap();
        assert!(child.wait_exit(Duration::from_secs(10)).unwrap(), "the pool thread retired and the kernel killed the child");
    }

    /// The same control for a tool (P8-48): its parent-death signal is armed in the same closure, ahead of the direct `execve` that replaces `Command`'s own.
    #[test]
    fn a_tool_child_spawned_from_a_thread_that_exits_is_killed_too() {
        let (tx, rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let child = spawn_core(&Spec::tool("/usr/bin/sleep", Limits::capped(1 << 20)), |c| {
                c.arg("600");
            })
            .expect("spawn");
            tx.send(child).unwrap();
        });
        let child = rx.recv().unwrap();
        worker.join().unwrap();
        assert!(child.wait_exit(Duration::from_secs(10)).unwrap(), "the spawning thread exited and the kernel killed the tool");
    }

    /// A `Detached` child is the one the control must NOT kill: the same wrong thread, no parent-death signal.
    #[test]
    fn the_same_wrong_thread_does_not_kill_a_detached_child() {
        let (tx, rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let child = spawn_core(&Spec::dev_server("sleep"), |c| {
                c.arg("600");
            })
            .expect("spawn");
            tx.send(child).unwrap();
        });
        let child = rx.recv().unwrap();
        worker.join().unwrap();
        std::thread::sleep(Duration::from_millis(500));
        assert!(child.is_running().unwrap());
    }
}
