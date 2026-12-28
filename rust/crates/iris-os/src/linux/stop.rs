//! A request to stop serving (`mcp_server.Stop`): a flag and a self-pipe, and the server's wait for its input.
//!
//! The signal handler only sets the flag and writes one byte; [`Stop::read_input`] polls the pipe's read end beside stdin, so a signal that lands while it waits wakes
//! it at once. Nothing here closes a session: that happens on the server's own thread, never in a handler.
//!
//! NEVER descriptors 3 or 4: `--remote-debugging-pipe` hardcodes them, and a pipe that took them would make every `iris_open` fail. Each end is duplicated
//! to 10 or above while the originals are open and the originals are closed after, exactly as the Python's `Stop.__init__` does.

use std::os::fd::RawFd;
use std::sync::atomic::{AtomicI32, Ordering};

/// What the server reads its requests from.
pub type Input = RawFd;

/// This process's stdin as the server's [`Input`].
#[must_use]
pub fn input_of(stdin: &std::io::Stdin) -> Input {
    std::os::fd::AsRawFd::as_raw_fd(stdin)
}

pub const SIGINT: i32 = libc::SIGINT;
pub const SIGTERM: i32 = libc::SIGTERM;
pub const SIGHUP: i32 = libc::SIGHUP;

/// What one [`Stop::read_input`] came to.
pub enum Turn {
    /// This many bytes were read.
    Bytes(usize),
    /// The input is at its end.
    Closed,
    /// Nothing was read: the stop was woken, or the call was interrupted or would have blocked. Look at the stop and wait again.
    Again,
}

/// Take SIGINT with the default disposition, on this thread.
pub fn die_by_sigint() {
    // SAFETY: the default disposition for SIGINT, then the signal to this thread; if it somehow survives, the exit code the caller goes on to is the shell's own reading of it.
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_DFL);
        libc::raise(libc::SIGINT);
    }
}

/// The lowest descriptor the pipe may take.
const FD_FLOOR: RawFd = 10;

/// What the installed handler writes through (a handler can reach nothing but statics).
static HANDLER_W: AtomicI32 = AtomicI32::new(-1);
static HANDLER_SIG: AtomicI32 = AtomicI32::new(0);

extern "C" fn on_signal(sig: libc::c_int) {
    // async-signal-safe only: an atomic and a `write`
    let _ = HANDLER_SIG.compare_exchange(0, sig, Ordering::SeqCst, Ordering::SeqCst);
    let w = HANDLER_W.load(Ordering::SeqCst);
    if w >= 0 {
        let byte = b'x';
        // SAFETY: `write` on a descriptor this process owns, one byte from a local, in a signal handler (`write` is async-signal-safe).
        unsafe {
            let _ = libc::write(w, std::ptr::addr_of!(byte).cast(), 1);
        }
    }
}

pub struct Stop {
    r: RawFd,
    w: RawFd,
    local: AtomicI32,
    installed: std::sync::atomic::AtomicBool,
}

/// Restores the handlers it replaced.
pub struct Installed {
    previous: Vec<(libc::c_int, libc::sigaction)>,
}

impl Drop for Installed {
    fn drop(&mut self) {
        for (sig, old) in &self.previous {
            // SAFETY: putting back the disposition `sigaction` returned for this signal.
            unsafe {
                libc::sigaction(*sig, old, std::ptr::null_mut());
            }
        }
        HANDLER_W.store(-1, Ordering::SeqCst);
        HANDLER_SIG.store(0, Ordering::SeqCst);
    }
}

impl Stop {
    /// A stop with its pipe.
    ///
    /// # Errors
    /// The pipe could not be made.
    pub fn new() -> std::io::Result<Stop> {
        let mut fds = [0 as RawFd; 2];
        // SAFETY: `pipe` fills two descriptors into a two-element array.
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let dup_high = |fd: RawFd| -> std::io::Result<RawFd> {
            // SAFETY: `fcntl(F_DUPFD_CLOEXEC)` on a descriptor just made.
            let n = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, FD_FLOOR) };
            if n < 0 { Err(std::io::Error::last_os_error()) } else { Ok(n) }
        };
        let moved = dup_high(fds[0]).and_then(|r| dup_high(fds[1]).map(|w| (r, w)));
        // SAFETY: closing the two originals this function made, whatever the duplication did.
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
        let (r, w) = moved?;
        for fd in [r, w] {
            // SAFETY: `fcntl(F_SETFL)` on a descriptor this function owns.
            unsafe {
                let flags = libc::fcntl(fd, libc::F_GETFL);
                libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
        Ok(Stop { r, w, local: AtomicI32::new(0), installed: std::sync::atomic::AtomicBool::new(false) })
    }

    /// Block until `input` has bytes or is at its end, or until this stop is woken.
    ///
    /// # Errors
    /// The input could not be waited on or read.
    pub fn read_input(&self, input: Input, chunk: &mut [u8]) -> std::io::Result<Turn> {
        let mut fds = [libc::pollfd { fd: input, events: libc::POLLIN, revents: 0 }, libc::pollfd { fd: self.r, events: libc::POLLIN, revents: 0 }];
        // SAFETY: `poll` over two descriptors in a local array, no timeout.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            return if err.kind() == std::io::ErrorKind::Interrupted { Ok(Turn::Again) } else { Err(err) };
        }
        if fds[1].revents != 0 {
            self.drain();
            return Ok(Turn::Again);
        }
        if fds[0].revents == 0 {
            return Ok(Turn::Again);
        }
        // SAFETY: reading into a buffer the caller lent.
        let got = unsafe { libc::read(input, chunk.as_mut_ptr().cast(), chunk.len()) };
        if got < 0 {
            let err = std::io::Error::last_os_error();
            return if matches!(err.kind(), std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock) { Ok(Turn::Again) } else { Err(err) };
        }
        if got == 0 {
            return Ok(Turn::Closed);
        }
        Ok(Turn::Bytes(usize::try_from(got).unwrap_or(0)))
    }

    /// The signal that asked for the stop (0 when none did).
    #[must_use]
    pub fn signum(&self) -> i32 {
        let local = self.local.load(Ordering::SeqCst);
        if local != 0 {
            return local;
        }
        if self.installed.load(Ordering::SeqCst) { HANDLER_SIG.load(Ordering::SeqCst) } else { 0 }
    }

    #[must_use]
    pub fn requested(&self) -> bool {
        self.signum() != 0
    }

    /// The handler, and how a test asks for a stop.
    pub fn trip(&self, signum: i32) {
        let _ = self.local.compare_exchange(0, signum, Ordering::SeqCst, Ordering::SeqCst);
        let byte = b'x';
        // SAFETY: one byte to this stop's own nonblocking pipe; a full pipe already says "wake up".
        unsafe {
            let _ = libc::write(self.w, std::ptr::addr_of!(byte).cast(), 1);
        }
    }

    /// Wake whoever polls the pipe, asking for nothing (a closed stdout: the server ends, and no signal made it).
    pub fn wake(&self) {
        let byte = b'x';
        // SAFETY: one byte to this stop's own nonblocking pipe.
        unsafe {
            let _ = libc::write(self.w, std::ptr::addr_of!(byte).cast(), 1);
        }
    }

    /// Empty the pipe.
    fn drain(&self) {
        let mut buf = [0u8; 64];
        loop {
            // SAFETY: reading into a local buffer from this stop's own nonblocking pipe.
            let n = unsafe { libc::read(self.r, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
        }
    }

    /// Route SIGTERM, SIGHUP and SIGINT to this stop, for as long as the guard lives.
    ///
    /// SIGINT is the frozen server's `KeyboardInterrupt`: the interpreter installs its handler only over the DEFAULT disposition (a process started with SIGINT ignored, a
    /// background job of a non-interactive shell, never sees one), so a SIGINT that is ignored here stays ignored. SIGTERM and SIGHUP are taken whatever they were
    /// (`run` installs `stop.trip` over them unconditionally).
    pub fn install(&self) -> Installed {
        HANDLER_SIG.store(0, Ordering::SeqCst);
        HANDLER_W.store(self.w, Ordering::SeqCst);
        self.installed.store(true, Ordering::SeqCst);
        let mut previous = Vec::new();
        for sig in [libc::SIGTERM, libc::SIGHUP, libc::SIGINT] {
            // SAFETY: a zeroed `sigaction` with our handler and an empty mask; the old one is kept to put back.
            unsafe {
                if sig == libc::SIGINT {
                    let mut current: libc::sigaction = std::mem::zeroed();
                    if libc::sigaction(sig, std::ptr::null(), &mut current) == 0 && current.sa_sigaction == libc::SIG_IGN {
                        continue;
                    }
                }
                let mut act: libc::sigaction = std::mem::zeroed();
                act.sa_sigaction = on_signal as *const () as usize;
                libc::sigemptyset(&mut act.sa_mask);
                act.sa_flags = libc::SA_RESTART;
                let mut old: libc::sigaction = std::mem::zeroed();
                if libc::sigaction(sig, &act, &mut old) == 0 {
                    previous.push((sig, old));
                }
            }
        }
        Installed { previous }
    }
}

impl Drop for Stop {
    fn drop(&mut self) {
        // SAFETY: closing the two descriptors this stop made.
        unsafe {
            libc::close(self.r);
            libc::close(self.w);
        }
    }
}
