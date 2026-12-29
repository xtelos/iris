//! The operator's interrupt (SIGINT, ctrl-C) over a one-shot run that has things to answer for: a browser, its profile directory, a dev server it started
//! (P8-32 round 2).
//!
//! **What the frozen Python does, and why this is not a flag.** A `KeyboardInterrupt` unwinds the run: `_run_browser`'s `finally` closes the browser and removes
//! the profile directory, `cmd_verify`'s `finally` stops the server it started, and the interpreter ends by the signal. A flag that a loop reads cannot be
//! that here: the run is blocked in condition-variable waits, child waits, socket reads and `lsof`, and an interrupt must end ALL of them promptly. So a
//! [`Scope`] turns SIGINT into one byte on a pipe (the only async-signal-safe act the handler performs), a dedicated thread reads it, runs every registered
//! cleanup LATEST FIRST (a browser is registered after the profile directory it uses and a dev server before either, so the order is the Python's `finally`
//! nesting), and ends the process BY the interrupt ([`crate::sys::die_by_interrupt`]), so the shell reads the signal, never an exit code.
//!
//! **The two rules that keep it honest.**
//!
//! * The thread that was running the work never gets ahead of the cleanup: a [`Cleanup`] dropped, or a [`Scope`] dropped, while an interrupt is in
//!   progress PARKS that thread for good (the cleanup thread ends the process), so a verdict is never printed, and no exit code chosen, between the signal and
//!   the end of the teardown. A [`Cleanup`] dropped before any interrupt removes its own job and costs nothing.
//! * A SECOND interrupt while the cleanup runs ends the process at once, with the default action: the Python's second ctrl-C aborts its `finally` the same way.
//!   The browser still dies with iris (`PR_SET_PDEATHSIG`), and an `iris-session-*` profile directory this leaves is the next run's orphan sweep to remove. An `iris-cut-*` directory (`iris cut`,
//!   P8-47) is NOT: the sweep reads `iris-session-` names only, so a cut's directory left by a second interrupt, or by SIGTERM, SIGHUP or SIGKILL (which have no scope), stays in the temporary
//!   directory for good, exactly as the frozen Python's `mkdtemp(prefix="iris-cut-")` does (`docs/gotchas/sessions-processes-state.md`, measured).
//!
//! A SIGINT the caller IGNORED before the scope began stays ignored: no handler, no thread, [`register`] inert (see [`Scope::install`]).
//!
//! Outside a [`Scope`] nothing changes: [`register`] returns an inert [`Cleanup`], the signal keeps whatever disposition the process had, and the MCP server,
//! which has its own stop handling, never installs one.

use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst};
use std::sync::{Mutex, OnceLock};

use iris_os::interrupt::{Handler, Termination, Wake};

pub use iris_os::interrupt::{in_progress, Flag};

type Job = Box<dyn FnOnce() + Send>;

/// How many [`Scope`]s are installed. [`register`] is live only while this is above zero.
static DEPTH: AtomicU32 = AtomicU32::new(0);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);
static JOBS: Mutex<Vec<(u64, Job)>> = Mutex::new(Vec::new());
static WATCHER: OnceLock<Result<(), String>> = OnceLock::new();

thread_local! {
    /// True on the cleanup thread itself: whatever a job does there, [`register`] hands back an inert [`Cleanup`] (a job that parked the one thread that ends the process would hang the exit).
    static ON_WATCH: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn jobs() -> std::sync::MutexGuard<'static, Vec<(u64, Job)>> {
    JOBS.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Is a [`Scope`] installed right now (so [`register`] is live)? False when none was, or when the caller ignored SIGINT as the scope began.
#[must_use]
pub fn installed() -> bool {
    DEPTH.load(SeqCst) > 0
}

/// Stop this thread for good. The cleanup thread ends the process, so there is nothing for this one to do.
pub fn park_forever() -> ! {
    loop {
        std::thread::park();
    }
}

/// The cleanup thread: wait for the byte, run every job latest first, end the process by the interrupt. Never returns.
fn watch(wake: Wake) {
    if !wake.wait() {
        // the pipe closed or failed: nothing can ever wake this thread, and the handler will find no reader (its write fails harmlessly)
        park_forever();
    }
    iris_os::interrupt::silence_stdio();
    ON_WATCH.with(|w| w.set(true));
    // The list is taken again after each batch until it is empty: a job registered WHILE the teardown runs (the working thread was making something when the interrupt came, and
    // registered it after the first take) is still run, latest first among its batch, before the process ends. Without this such a job sat on a list nobody read again.
    loop {
        let taken: Vec<(u64, Job)> = std::mem::take(&mut *jobs());
        if taken.is_empty() {
            break;
        }
        for (_, job) in taken.into_iter().rev() {
            // a job that panics must not stop the ones after it: the others still owe the same teardown
            let _ = catch_unwind(AssertUnwindSafe(job));
        }
    }
    iris_os::interrupt::die_as_taken()
}

fn start_watcher() -> io::Result<()> {
    let started = WATCHER.get_or_init(|| {
        let wake = iris_os::interrupt::wake_pipe().map_err(|e| e.to_string())?;
        std::thread::Builder::new().name("iris-interrupt".to_string()).spawn(move || watch(wake)).map(|_| ()).map_err(|e| e.to_string())
    });
    started.clone().map_err(io::Error::other)
}

/// A watch for the operator's interrupt over one stretch of work. While it is alive SIGINT runs the registered [`Cleanup`]s and ends the process by the
/// signal. Dropping it puts the previous disposition back, and parks the dropping thread if an interrupt has been taken (see the module).
pub struct Scope {
    /// `None` when SIGINT was IGNORED as the scope began: nothing was installed, so nothing is restored and nothing is counted.
    handler: Option<Handler>,
    /// SIGTERM and SIGHUP, for the ones [`Scope::install_with_termination`] took.
    also: Option<Termination>,
}

impl Scope {
    /// Install the watch. Fails (and installs nothing) when the pipe or the thread cannot be made: the caller runs on without it, as it did before.
    ///
    /// **A SIGINT the caller ignored stays ignored** (P8-32 round 4): the frozen Python turns SIGINT into a `KeyboardInterrupt` only when its disposition is the
    /// default at startup, so under `nohup` or a shell's background job it ignores the interrupt and finishes. A scope that installed its handler anyway made
    /// this process die BY a signal the caller had said it did not want, after tearing down a browser and a server for it. When SIGINT is ignored as the scope
    /// begins, nothing is installed (no thread, no handler): [`register`] stays inert and the disposition is left alone.
    pub fn install() -> io::Result<Scope> {
        if iris_os::interrupt::is_ignored()? {
            return Ok(Scope { handler: None, also: None });
        }
        start_watcher()?;
        let handler = Handler::install()?;
        DEPTH.fetch_add(1, SeqCst);
        Ok(Scope { handler: Some(handler), also: None })
    }

    /// [`Scope::install`], and SIGTERM and SIGHUP run the cleanups too (see [`Termination`] for which are taken).
    ///
    /// # Errors
    /// As [`Scope::install`].
    pub fn install_with_termination() -> io::Result<Scope> {
        let mut scope = Scope::install()?;
        // an ignored SIGINT started no thread, and the other two still need one to wake
        start_watcher()?;
        let also = Termination::install();
        if !also.is_empty() {
            if scope.handler.is_none() {
                DEPTH.fetch_add(1, SeqCst);
            }
            scope.also = Some(also);
        }
        Ok(scope)
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        let (handler, also) = (self.handler.take(), self.also.take());
        if handler.is_none() && also.is_none() {
            return;
        }
        // each puts back the action its install found
        drop((handler, also));
        DEPTH.fetch_sub(1, SeqCst);
        if in_progress() {
            park_forever();
        }
    }
}

/// A job an interrupt will run, until this is dropped. Inert (`id` 0) when no [`Scope`] was installed.
#[derive(Debug)]
pub struct Cleanup {
    id: u64,
}

impl Cleanup {
    /// A cleanup that is not registered anywhere.
    #[must_use]
    pub fn inert() -> Cleanup {
        Cleanup { id: 0 }
    }
}

/// Register `job` to run on an interrupt, after every job registered since and before every job registered earlier. The job runs on the cleanup thread,
/// so it must not need anything the working thread holds. Inert outside a [`Scope`].
///
/// **An interrupt already in progress parks the caller** (P8-48 review round 2, LOW-1): the job is on the list (the cleanup thread takes the list again until it is empty, so it still
/// runs), and the thread that was about to MAKE the thing the job takes back never makes it. A caller that makes the thing BEFORE it registers (a directory, a child) must check
/// [`in_progress`] after it has made it and take it back itself, because the job may have run already and found nothing; a caller that registers first and creates after must check
/// [`in_progress`] under whatever lock the job takes (the atomic writer does).
#[must_use]
pub fn register(job: impl FnOnce() + Send + 'static) -> Cleanup {
    if DEPTH.load(SeqCst) == 0 || ON_WATCH.with(std::cell::Cell::get) {
        return Cleanup::inert();
    }
    let id = NEXT_ID.fetch_add(1, SeqCst);
    jobs().push((id, Box::new(job)));
    if in_progress() {
        park_forever();
    }
    Cleanup { id }
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        if self.id == 0 {
            return;
        }
        let mut list = jobs();
        let at = list.iter().position(|(id, _)| *id == self.id);
        let taken = at.is_some();
        if let Some(i) = at {
            drop(list.remove(i));
        }
        drop(list);
        // an interrupt took this job (it is running or has run) or is about to: the work this belonged to is being ended by the cleanup thread
        if !taken || in_progress() {
            park_forever();
        }
    }
}
