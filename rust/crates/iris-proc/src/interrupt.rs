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
use std::os::fd::RawFd;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering::SeqCst};
use std::sync::{Mutex, OnceLock};

type Job = Box<dyn FnOnce() + Send>;

/// The write end of the pipe the handler uses. `-1` until a [`Scope`] has been installed once.
static WRITE_FD: AtomicI32 = AtomicI32::new(-1);
/// How many [`Scope`]s are installed. [`register`] is live only while this is above zero.
static DEPTH: AtomicU32 = AtomicU32::new(0);
/// Set by the handler on the first interrupt, never cleared: from then on the process is on its way to ending by the signal.
static IN_PROGRESS: AtomicBool = AtomicBool::new(false);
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

/// Has an interrupt been taken since this process started? Once true, the process is being ended by it.
#[must_use]
pub fn in_progress() -> bool {
    IN_PROGRESS.load(SeqCst)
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

extern "C" fn on_sigint(_sig: libc::c_int) {
    // SAFETY: `__errno_location` is async-signal-safe; the value is put back so the code this interrupted never sees the `write` below change it.
    let saved = unsafe { *libc::__errno_location() };
    if IN_PROGRESS.swap(true, SeqCst) {
        // A SECOND interrupt: no more cleanup. Default action back, and the signal again (both async-signal-safe).
        // SAFETY: a zeroed `sigaction` with the default handler; `raise` takes one integer.
        unsafe {
            let mut dfl: libc::sigaction = std::mem::zeroed();
            dfl.sa_sigaction = libc::SIG_DFL;
            libc::sigemptyset(&raw mut dfl.sa_mask);
            libc::sigaction(libc::SIGINT, &raw const dfl, std::ptr::null_mut());
            libc::raise(libc::SIGINT);
        }
    } else {
        let fd = WRITE_FD.load(SeqCst);
        let byte = 1u8;
        // SAFETY: `write` of one byte from a live local to a non-blocking pipe descriptor; a full pipe (impossible with one byte ever sent) would fail, not block.
        unsafe {
            libc::write(fd, (&raw const byte).cast(), 1);
        }
    }
    // SAFETY: restores what this handler found.
    unsafe {
        *libc::__errno_location() = saved;
    }
}

/// Point descriptors 1 and 2 at /dev/null for the rest of the process's life. No cleanup prints (none of the jobs registered in this tree does), but a job
/// that panics runs the default hook, which writes to stderr, and a write to a pipe nobody reads blocks for good: the thread that must end the process
/// would be the one stuck, and the browser's profile directory and a dev server would be left as if the interrupt had never been taken (the unexplained
/// hang of round 2, pinned by `a_cleanup_that_prints_or_panics_cannot_hang_the_exit_on_a_full_pipe`). The working thread is parked or on its way to being,
/// and nothing it could still say matters: the process ends by the signal and no verdict is printed.
fn silence_stdio() {
    // SAFETY: `open` of a constant path, then `dup2` of that descriptor over 1 and 2 (both are this process's own) and a close of the extra one.
    unsafe {
        let null = libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
        if null >= 0 {
            libc::dup2(null, 1);
            libc::dup2(null, 2);
            if null > 2 {
                libc::close(null);
            }
        }
    }
}

/// The cleanup thread: wait for the byte, run every job latest first, end the process by the interrupt. Never returns.
fn watch(read_fd: RawFd) {
    let mut byte = [0u8; 1];
    loop {
        // SAFETY: a one-byte read into a live local from a descriptor this module owns for the life of the process.
        let n = unsafe { libc::read(read_fd, byte.as_mut_ptr().cast(), 1) };
        if n == 1 {
            break;
        }
        if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        // the pipe closed or failed: nothing can ever wake this thread, and the handler will find no reader (its write fails harmlessly)
        park_forever();
    }
    silence_stdio();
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
    crate::sys::die_by_interrupt()
}

fn start_watcher() -> io::Result<()> {
    let started = WATCHER.get_or_init(|| {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `pipe2` writes two descriptors into the array, which has room for both.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error().to_string());
        }
        // SAFETY: `fcntl` on the write descriptor just created: the handler must never block.
        unsafe {
            let flags = libc::fcntl(fds[1], libc::F_GETFL);
            libc::fcntl(fds[1], libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
        WRITE_FD.store(fds[1], SeqCst);
        let read_fd = fds[0];
        std::thread::Builder::new().name("iris-interrupt".to_string()).spawn(move || watch(read_fd)).map(|_| ()).map_err(|e| e.to_string())
    });
    started.clone().map_err(io::Error::other)
}

/// A watch for the operator's interrupt over one stretch of work. While it is alive SIGINT runs the registered [`Cleanup`]s and ends the process by the
/// signal. Dropping it puts the previous disposition back, and parks the dropping thread if an interrupt has been taken (see the module).
pub struct Scope {
    old: libc::sigaction,
    /// False when SIGINT was IGNORED as the scope began: nothing was installed, so nothing is restored and nothing is counted.
    installed: bool,
}

impl Scope {
    /// Install the watch. Fails (and installs nothing) when the pipe or the thread cannot be made: the caller runs on without it, as it did before.
    ///
    /// **A SIGINT the caller ignored stays ignored** (P8-32 round 4): the frozen Python turns SIGINT into a `KeyboardInterrupt` only when its disposition is the
    /// default at startup, so under `nohup` or a shell's background job it ignores the interrupt and finishes. A scope that installed its handler anyway made
    /// this process die BY a signal the caller had said it did not want, after tearing down a browser and a server for it. When SIGINT is ignored as the scope
    /// begins, nothing is installed (no thread, no handler): [`register`] stays inert and the disposition is left alone.
    pub fn install() -> io::Result<Scope> {
        // SAFETY: `sigaction` with a null new action only reads the current disposition into a zeroed struct that has room for it.
        let current = unsafe {
            let mut current: libc::sigaction = std::mem::zeroed();
            if libc::sigaction(libc::SIGINT, std::ptr::null(), &raw mut current) != 0 {
                return Err(io::Error::last_os_error());
            }
            current
        };
        if current.sa_sigaction == libc::SIG_IGN {
            return Ok(Scope { old: current, installed: false });
        }
        start_watcher()?;
        // SAFETY: a zeroed `sigaction` is a valid value to fill in; the handler is an `extern "C"` function that does only async-signal-safe work, and `old`
        // receives the previous action so `drop` can restore it.
        unsafe {
            let mut new: libc::sigaction = std::mem::zeroed();
            new.sa_sigaction = on_sigint as *const () as usize;
            libc::sigemptyset(&raw mut new.sa_mask);
            let mut old: libc::sigaction = std::mem::zeroed();
            if libc::sigaction(libc::SIGINT, &raw const new, &raw mut old) != 0 {
                return Err(io::Error::last_os_error());
            }
            DEPTH.fetch_add(1, SeqCst);
            Ok(Scope { old, installed: true })
        }
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        if !self.installed {
            return;
        }
        // SAFETY: restores the action `install` read; the pointer is to a live `sigaction`.
        unsafe {
            libc::sigaction(libc::SIGINT, &raw const self.old, std::ptr::null_mut());
        }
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

// ---------------------------------------------------------------------------------------------------------------------
// the hold loop's interrupt (P8-34)
// ---------------------------------------------------------------------------------------------------------------------

static HOLD_FLAG: AtomicBool = AtomicBool::new(false);

extern "C" fn on_hold_sigint(_sig: libc::c_int) {
    HOLD_FLAG.store(true, SeqCst);
}

/// A SIGINT that only SETS A FLAG, for a loop that closes what it holds and ENDS NORMALLY (`session open --hold`, `cli._hold_session`).
///
/// The frozen Python's hold loop catches `KeyboardInterrupt`, closes the session in its `finally`, prints the close result and exits with the CLOSE verdict
/// (0 for a clean close): an interrupt ends the HOLD, not the process by the signal. A [`Scope`] cannot say that (it ends the process BY the interrupt, with
/// no verdict printed), so the hold has its own: the loop reads [`Flag::taken`] between its one-second steps, as the Python's `sleep(min(1.0, remaining))`
/// is what lets the interrupt land promptly. A SIGINT the caller IGNORED stays ignored, as for [`Scope`]: the Python only turns SIGINT into an interrupt when its
/// disposition is the default at startup. Restored on drop.
pub struct Flag {
    old: libc::sigaction,
    installed: bool,
}

impl Flag {
    /// Install the flag. `Err` installs nothing and the caller holds without it.
    ///
    /// # Errors
    /// The disposition could not be read or set.
    pub fn install() -> io::Result<Flag> {
        // SAFETY: `sigaction` with a null new action only reads the current disposition into a zeroed struct that has room for it.
        let current = unsafe {
            let mut current: libc::sigaction = std::mem::zeroed();
            if libc::sigaction(libc::SIGINT, std::ptr::null(), &raw mut current) != 0 {
                return Err(io::Error::last_os_error());
            }
            current
        };
        if current.sa_sigaction == libc::SIG_IGN {
            return Ok(Flag { old: current, installed: false });
        }
        HOLD_FLAG.store(false, SeqCst);
        // SAFETY: a zeroed `sigaction` filled in with an `extern "C"` handler that does one atomic store; `old` receives the previous action for `drop`.
        unsafe {
            let mut new: libc::sigaction = std::mem::zeroed();
            new.sa_sigaction = on_hold_sigint as *const () as usize;
            libc::sigemptyset(&raw mut new.sa_mask);
            let mut old: libc::sigaction = std::mem::zeroed();
            if libc::sigaction(libc::SIGINT, &raw const new, &raw mut old) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Flag { old, installed: true })
        }
    }

    /// Has an interrupt been taken since this flag was installed?
    #[must_use]
    pub fn taken(&self) -> bool {
        self.installed && HOLD_FLAG.load(SeqCst)
    }

}

impl Drop for Flag {
    fn drop(&mut self) {
        if self.installed {
            // SAFETY: restores the action `install` read; the pointer is to a live `sigaction`.
            unsafe {
                libc::sigaction(libc::SIGINT, &raw const self.old, std::ptr::null_mut());
            }
        }
    }
}
