//! The supervised child: one dedicated spawn thread (SPEC C-24), a guard whose drop terminates and reaps, a held pidfd, and
//! tree containment by process group (SPEC supervisor table, Linux column). The calls themselves are `iris-os`'s `spawn` module.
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
//! **A tool** ([`Spec::tool`], P8-48: `ffmpeg`) is the same guard with two more things in the same `pre_exec` and one at its end: `SIGXFSZ` back to its default and
//! `RLIMIT_FSIZE`/`RLIMIT_CORE` (and `RLIMIT_DATA`, D-20a, when asked) set (the smaller of the inherited hard limit and the cap) right after the parent-death signal, and, after the close-on-exec marking, a direct
//! `execve` of the absolute path in place of `Command`'s `execvp`, which would hand a file the kernel cannot execute to `/bin/sh`. Both are off for a browser and a dev server.

use std::ffi::OsString;
use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::process::ExitStatus;
use std::sync::mpsc::{self, Sender};
use std::sync::OnceLock;
use std::time::Duration;

use iris_os::spawn::{Child, Command, Containment, Held};

use crate::snapshot;
use crate::sys::{self, Sig};

pub use iris_os::spawn::{Isolation, Lifetime, Limits};

/// How long a dropped guard waits for SIGTERM to be enough before SIGKILL.
pub const DROP_GRACE: Duration = Duration::from_secs(2);
/// How long a kill waits for the kernel to report the exit before iris gives up on reaping (an uninterruptible process).
const KILL_WAIT: Duration = Duration::from_secs(5);
/// How long an interrupt waits for a browser's group to be gone, so the profile directory is removed after the processes that write into it.
const INTERRUPT_WAIT: Duration = Duration::from_secs(3);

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
    held: Held,
    pid: u32,
    identity: Identity,
    lifetime: Lifetime,
    spawned_on: u32,
    /// For a child that dies with iris (a browser): what an interrupt ends it with while a [`crate::interrupt::Scope`] is installed. Declared last, so it is
    /// dropped after the guard's own teardown has run.
    _interrupt: Option<crate::interrupt::Cleanup>,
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
    let what = Containment {
        program: &spec.program,
        isolation: spec.isolation,
        lifetime: spec.lifetime,
        keep_fds: &spec.keep_fds,
        limits: spec.limits,
        direct_exec: spec.direct_exec,
    };
    let lifetime = spec.lifetime;
    let spawned_on = sys::thread_id();
    let armed = Armed(Some(iris_os::spawn::spawn(&what, configure).map_err(SpawnError::Spawn)?));
    let pid = armed.0.as_ref().map(Child::id).expect("armed");
    let held = Held::new(armed.0.as_ref().expect("armed")).map_err(SpawnError::Unheld)?;
    let snap = snapshot::read(pid);
    if snap.as_ref().is_some_and(|s| s.pgid != pid) {
        return Err(SpawnError::NotIsolated);
    }
    let identity = Identity { exe: snap.as_ref().and_then(|s| s.exe.clone()), starttime: snap.as_ref().map(|s| s.starttime) };
    // a browser is ended by an interrupt too (P8-32 round 2): a clone of the descriptor, because the job runs on another thread
    let interrupt = if lifetime == Lifetime::DiesWithParent {
        held.try_clone().ok().map(|held| crate::interrupt::register(move || held.kill_tree_and_wait(INTERRUPT_WAIT)))
    } else {
        None
    };
    Ok(Supervised { child: Some(armed.take()), held, pid, identity, lifetime, spawned_on, _interrupt: interrupt })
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
        self.held.wait_exit(Duration::ZERO).map(|exited| !exited)
    }

    /// Wait up to `timeout` for the leader to exit (not to be reaped). `Ok(true)` when it has.
    pub fn wait_exit(&self, timeout: Duration) -> io::Result<bool> {
        if self.child.is_none() {
            return Ok(true);
        }
        self.held.wait_exit(timeout)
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
        let Some(mut child) = self.child.take() else { return Ok(iris_os::spawn::exit_success()) };
        child.wait()
    }

    /// SIGTERM to the group, a bounded grace, then SIGKILL to the group, then reap. The group is signalled while the leader is
    /// still unreaped, so its number cannot have been reused.
    pub fn terminate(&mut self, grace: Duration) -> io::Result<Exit> {
        if self.child.is_none() {
            return Ok(Exit { how: Ended::AlreadyExited, status: None });
        }
        let already = self.held.wait_exit(Duration::ZERO)?;
        if !already {
            let _ = self.held.signal_tree(Sig::Term);
        }
        let in_grace = already || self.held.wait_exit(grace)?;
        // the leader (alive, or a zombie that still holds the number) pins the group: sweep what ignored SIGTERM
        let _ = self.held.signal_tree(Sig::Kill);
        let status = self.reap_after_kill();
        let how = if already { Ended::AlreadyExited } else if in_grace { Ended::Terminated } else { Ended::Killed };
        Ok(Exit { how, status })
    }

    /// SIGKILL the group now and reap.
    pub fn kill(&mut self) -> io::Result<Exit> {
        if self.child.is_none() {
            return Ok(Exit { how: Ended::AlreadyExited, status: None });
        }
        let _ = self.held.signal_tree(Sig::Kill);
        let status = self.reap_after_kill();
        Ok(Exit { how: Ended::Killed, status })
    }

    fn reap_after_kill(&mut self) -> Option<ExitStatus> {
        let mut child = self.child.take()?;
        match self.held.wait_exit(KILL_WAIT) {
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
