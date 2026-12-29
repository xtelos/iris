//! The system calls under the operator's interrupt (SIGINT, ctrl-C): the handlers, the pipe that wakes the cleanup thread and
//! what is done to stdio before a teardown. What runs on an interrupt, in what order, and which thread parks meanwhile is
//! `iris-proc`'s `interrupt` module.

use std::io;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering::SeqCst};

/// The write end of the pipe the handler uses. `-1` until [`wake_pipe`] has been called once.
static WRITE_FD: AtomicI32 = AtomicI32::new(-1);
/// Set by the handler on the first interrupt, never cleared: from then on the process is on its way to ending by the signal.
static IN_PROGRESS: AtomicBool = AtomicBool::new(false);
/// The signal that was taken first (SIGINT, or SIGTERM or SIGHUP under [`Termination`]): what the process ends by.
static TAKEN: AtomicI32 = AtomicI32::new(libc::SIGINT);

/// Has an interrupt been taken since this process started? Once true, the process is being ended by it.
#[must_use]
pub fn in_progress() -> bool {
    IN_PROGRESS.load(SeqCst)
}

extern "C" fn on_sigint(sig: libc::c_int) {
    // SAFETY: `__errno_location` is async-signal-safe; the value is put back so the code this interrupted never sees the `write` below change it.
    let saved = unsafe { *libc::__errno_location() };
    let repeated = IN_PROGRESS.swap(true, SeqCst);
    if repeated && sig == libc::SIGINT {
        // A SIGINT AFTER the first signal is the operator insisting: no more cleanup. Default action back, and the signal again (both async-signal-safe).
        // SAFETY: a zeroed `sigaction` with the default handler; `raise` takes one integer.
        unsafe {
            let mut dfl: libc::sigaction = std::mem::zeroed();
            dfl.sa_sigaction = libc::SIG_DFL;
            libc::sigemptyset(&raw mut dfl.sa_mask);
            libc::sigaction(sig, &raw const dfl, std::ptr::null_mut());
            libc::raise(sig);
        }
    } else if !repeated {
        // (a repeated SIGTERM or SIGHUP is ignored: one closed terminal or one `timeout` sends them in pairs, and the teardown is already running)
        TAKEN.store(sig, SeqCst);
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
pub fn silence_stdio() {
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

/// The read end of the pipe the handler writes one byte to.
pub struct Wake {
    read_fd: RawFd,
}

/// Make the pipe the handler writes to. Call it once, before [`Handler::install`], and keep the [`Wake`] on the thread that waits.
pub fn wake_pipe() -> io::Result<Wake> {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `pipe2` writes two descriptors into the array, which has room for both.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fcntl` on the write descriptor just created: the handler must never block.
    unsafe {
        let flags = libc::fcntl(fds[1], libc::F_GETFL);
        libc::fcntl(fds[1], libc::F_SETFL, flags | libc::O_NONBLOCK);
    }
    WRITE_FD.store(fds[1], SeqCst);
    Ok(Wake { read_fd: fds[0] })
}

impl Wake {
    /// Block until an interrupt is taken (`true`), or until the pipe closed or failed, so that nothing can ever wake the caller (`false`).
    #[must_use]
    pub fn wait(&self) -> bool {
        let mut byte = [0u8; 1];
        loop {
            // SAFETY: a one-byte read into a live local from a descriptor this module owns for the life of the process.
            let n = unsafe { libc::read(self.read_fd, byte.as_mut_ptr().cast(), 1) };
            if n == 1 {
                return true;
            }
            if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return false;
        }
    }
}

/// Did whoever started this process leave SIGINT ignored?
pub fn is_ignored() -> io::Result<bool> {
    // SAFETY: `sigaction` with a null new action only reads the current disposition into a zeroed struct that has room for it.
    let current = unsafe {
        let mut current: libc::sigaction = std::mem::zeroed();
        if libc::sigaction(libc::SIGINT, std::ptr::null(), &raw mut current) != 0 {
            return Err(io::Error::last_os_error());
        }
        current
    };
    Ok(current.sa_sigaction == libc::SIG_IGN)
}

/// The installed SIGINT handler of a [`Wake`]: the first interrupt wakes the waiter, a second ends the process at once.
/// Dropping it puts the previous disposition back.
pub struct Handler {
    old: libc::sigaction,
}

impl Handler {
    /// Install the handler. `Err` installs nothing.
    pub fn install() -> io::Result<Handler> {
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
            Ok(Handler { old })
        }
    }
}

impl Drop for Handler {
    fn drop(&mut self) {
        // SAFETY: restores the action `install` read; the pointer is to a live `sigaction`.
        unsafe {
            libc::sigaction(libc::SIGINT, &raw const self.old, std::ptr::null_mut());
        }
    }
}

/// The same handler on SIGTERM and SIGHUP, for a run whose teardown cannot be left to a later sweep (an app iris launched leaves a daemon of its own
/// running). Only a signal still at its DEFAULT action is taken: one that is ignored stays ignored, and one somebody else handles (the MCP server's own stop,
/// which lets the call in flight finish) is left to them. Dropping it puts each previous disposition back.
pub struct Termination {
    old: Vec<(libc::c_int, libc::sigaction)>,
}

impl Termination {
    /// Take whichever of the two are at their default action. Call [`wake_pipe`] first.
    #[must_use]
    pub fn install() -> Termination {
        let mut taken = Vec::new();
        for sig in [libc::SIGTERM, libc::SIGHUP] {
            // SAFETY: as in `Handler::install`: a read of the current action, then a handler that does only async-signal-safe work, with the old action kept
            // for `drop`.
            unsafe {
                let mut current: libc::sigaction = std::mem::zeroed();
                if libc::sigaction(sig, std::ptr::null(), &raw mut current) != 0 || current.sa_sigaction != libc::SIG_DFL {
                    continue;
                }
                let mut new: libc::sigaction = std::mem::zeroed();
                new.sa_sigaction = on_sigint as *const () as usize;
                libc::sigemptyset(&raw mut new.sa_mask);
                if libc::sigaction(sig, &raw const new, std::ptr::null_mut()) == 0 {
                    taken.push((sig, current));
                }
            }
        }
        Termination { old: taken }
    }

    /// Was neither signal taken?
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.old.is_empty()
    }
}

impl Drop for Termination {
    fn drop(&mut self) {
        for (sig, old) in &self.old {
            // SAFETY: restores the action `install` read; the pointer is to a live `sigaction`.
            unsafe {
                libc::sigaction(*sig, old, std::ptr::null_mut());
            }
        }
    }
}

/// End this process BY the signal that was taken, so the caller reads the signal and never an exit code.
pub fn die_as_taken() -> ! {
    let sig = TAKEN.load(SeqCst);
    if sig == libc::SIGINT {
        super::sys::die_by_interrupt()
    }
    // SAFETY: the default action back for the signal that was taken, and the same signal again.
    unsafe {
        let mut dfl: libc::sigaction = std::mem::zeroed();
        dfl.sa_sigaction = libc::SIG_DFL;
        libc::sigemptyset(&raw mut dfl.sa_mask);
        libc::sigaction(sig, &raw const dfl, std::ptr::null_mut());
        libc::raise(sig);
    }
    std::thread::sleep(std::time::Duration::from_secs(1));
    std::process::exit(128 + sig)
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
/// (0 for a clean close): an interrupt ends the HOLD, not the process by the signal. `iris-proc`'s interrupt `Scope` cannot say that (it ends the process BY the interrupt, with
/// no verdict printed), so the hold has its own: the loop reads [`Flag::taken`] between its one-second steps, as the Python's `sleep(min(1.0, remaining))`
/// is what lets the interrupt land promptly. A SIGINT the caller IGNORED stays ignored, as for `Scope`: the Python only turns SIGINT into an interrupt when its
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
