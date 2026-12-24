//! The two pipes of `--remote-debugging-pipe`, and the reads and writes on them with a deadline. The pipes are placed on the child's descriptors 3 (Chrome reads) and 4 (Chrome writes).
//!
//! Chrome hardcodes 3 and 4. The frozen Python lost days to four traps here (`iris/browser.py`'s module docstring), and this is
//! how each is closed in Rust:
//!
//! 1. *`dup2` in a pre-exec hook is lost to a later close of every descriptor not named.* `iris-proc`'s spawn marks every
//!    descriptor above 2 close-on-exec LAST, after the hooks, except the ones the spec names: `Spec::keeping(&[3, 4])` names them.
//! 2. *The parent's own ends can land ON 3 and 4 and be clobbered by the placement.* [`Pipes::make`] first RESERVES descriptors 3
//!    and 4 (it opens `/dev/null` until it is handed one above 4, and holds the lower ones), so `pipe2` can only hand out 5 and up.
//!    The reservation is held until the spawn returns, and one launch at a time holds it (`PLACEMENT`), so a second launch can
//!    neither be handed the numbers the first is relying on nor release them under it. A descriptor some OTHER thread freed in
//!    between can still be handed to `pipe2`: any end that lands below 5 is moved up (`high`), the loop the Python's
//!    `registry.open_relocated` is. (Probed on this toolchain, and NOT a hazard: `std`'s own exec-status pipe does not make a
//!    `dup2` onto 3 or 4 hold the spawn until the child exits, even with 3 and 4 free at the spawn. The reservation is for the parent's
//!    ends, not for that pipe.)
//! 3. *A fixed parking number cross-wires two browsers.* There is none: every number is whatever the kernel handed out.
//! 4. *A blocking read with the deadline checked only before it never fires on a quiet pipe.* The reader polls, and the writer
//!    is non-blocking and polls for room, each against its deadline: [`Receiver::read_within`] and [`Sender::write_within`].
//!    What the deadlines are, and what is framed on the pipe, is `iris-cdp`'s.
//!
//! The browser's ends are closed in this process as soon as the spawn returns, so Chrome's exit is the reader's EOF.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use crate::spawn::Command;

/// What a pipe write is atomic up to (POSIX `PIPE_BUF`, 4096 on Linux): a control message is kept under it.
pub const PIPE_BUF: usize = 4096;

/// One launch at a time places its pipes in this process: a second launch's reservation or pipe creation, interleaved with the
/// first's, could be handed (or release) the very numbers the first is relying on.
static PLACEMENT: Mutex<()> = Mutex::new(());

/// The parent's ends: write commands to Chrome (its fd 3), read Chrome's answers (its fd 4).
#[derive(Debug)]
pub struct ParentEnds {
    pub write: Sender,
    pub read: Receiver,
}

/// The parent's write end, non-blocking. Dropping it closes it.
#[derive(Debug)]
pub struct Sender(OwnedFd);

/// The parent's read end. Dropping it closes it.
#[derive(Debug)]
pub struct Receiver(OwnedFd);

/// What one [`Sender::write_within`] came to.
#[derive(Debug)]
pub enum Wrote {
    /// This many bytes were taken, which may be fewer than were offered.
    Bytes(usize),
    /// Nothing was taken: the write was interrupted, or there was no room and it has been waited for. Try again.
    Again,
    /// Nothing was taken: there is no room and no time was left to wait for it.
    Expired,
    /// The other end is gone.
    Gone,
    /// The write failed.
    Failed(io::Error),
}

/// What one [`Receiver::read_within`] came to.
#[derive(Debug)]
pub enum Got {
    /// This many bytes were read.
    Bytes(usize),
    /// Nothing yet: the time ran out, or the call was interrupted.
    Nothing,
    /// The other end closed the pipe.
    Closed,
    /// Waiting for the pipe failed.
    WaitFailed(io::Error),
    /// Reading the pipe failed.
    ReadFailed(io::Error),
}

impl Sender {
    /// Write what there is room for now. With no room, `left` says how long remains: nothing is [`Wrote::Expired`], else room
    /// is waited for, at most `slice` (and at least a millisecond) of it.
    pub fn write_within(&self, buf: &[u8], left: impl FnOnce() -> Duration, slice: Duration) -> Wrote {
        let fd = self.0.as_raw_fd();
        // SAFETY: `fd` is open (`self` owns it) and the slice is in bounds.
        let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
        if n >= 0 {
            return Wrote::Bytes(n as usize);
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) => Wrote::Again,
            Some(libc::EAGAIN) => {
                let left = left();
                if left.is_zero() {
                    return Wrote::Expired;
                }
                let slice = left.min(slice).as_millis().max(1) as i32;
                let mut p = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
                // SAFETY: one valid `pollfd`.
                unsafe { libc::poll(&raw mut p, 1, slice) };
                Wrote::Again
            }
            Some(libc::EPIPE) => Wrote::Gone,
            _ => Wrote::Failed(err),
        }
    }
}

impl Receiver {
    /// Wait up to `wait` for bytes, or for the other end to close, and read them.
    pub fn read_within(&mut self, chunk: &mut [u8], wait: Duration) -> Got {
        let fd = self.0.as_raw_fd();
        let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid `pollfd`.
        let r = unsafe { libc::poll(&raw mut p, 1, wait.as_millis() as i32) };
        if r == 0 {
            return Got::Nothing;
        }
        if r < 0 {
            if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                return Got::Nothing;
            }
            return Got::WaitFailed(io::Error::last_os_error());
        }
        // SAFETY: `fd` is open and `chunk` is a valid writable buffer of its length.
        let n = unsafe { libc::read(fd, chunk.as_mut_ptr().cast(), chunk.len()) };
        if n == 0 {
            return Got::Closed;
        }
        if n < 0 {
            return match io::Error::last_os_error().raw_os_error() {
                Some(libc::EINTR | libc::EAGAIN) => Got::Nothing,
                _ => Got::ReadFailed(io::Error::last_os_error()),
            };
        }
        Got::Bytes(n as usize)
    }
}

/// The browser's ends, placed at 3 and 4 by [`ChildGrant::add_to`]'s hook between fork and exec.
#[derive(Debug)]
pub struct ChildEnds {
    read: OwnedFd,
    write: OwnedFd,
}

/// Descriptors held open so nothing else can be handed 3 or 4 while the pipes are made and the child is spawned, and the lock that
/// keeps another launch out of that window. Dropped after the spawn has returned.
#[derive(Debug)]
pub struct Reservation {
    held: Vec<OwnedFd>,
    _placement: MutexGuard<'static, ()>,
}

impl Reservation {
    /// The numbers held (all below 5).
    #[must_use]
    pub fn held(&self) -> Vec<RawFd> {
        self.held.iter().map(AsRawFd::as_raw_fd).collect()
    }
}

/// A reservation, the browser's ends and the parent's ends, made together.
#[derive(Debug)]
pub struct Pipes {
    pub reservation: Reservation,
    pub child: ChildEnds,
    pub parent: ParentEnds,
}

fn cvt(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) }
}

fn open_null() -> io::Result<OwnedFd> {
    // SAFETY: a NUL-terminated literal path; the returned descriptor is owned by the `OwnedFd`.
    let fd = cvt(unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) })?;
    // SAFETY: `fd` was just returned by `open` and is owned by nothing else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `fds` is two ints, as `pipe2` needs.
    cvt(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) })?;
    // SAFETY: both descriptors were just made by `pipe2` and nothing else owns them.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// `fd` itself when it is 5 or above, else a close-on-exec duplicate at 5 or above (and the low one closed).
fn high(fd: OwnedFd) -> io::Result<OwnedFd> {
    if fd.as_raw_fd() >= 5 {
        return Ok(fd);
    }
    // SAFETY: `F_DUPFD_CLOEXEC` on a descriptor this function owns; the result is a new descriptor nothing else owns.
    let moved = cvt(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 5) })?;
    // SAFETY: `moved` was just returned by `fcntl` and is owned by nothing else.
    Ok(unsafe { OwnedFd::from_raw_fd(moved) })
}

impl Pipes {
    /// Reserve 3 and 4, make both pipes (every end above 4), and make the parent's write end non-blocking.
    pub fn make() -> io::Result<Pipes> {
        let guard = PLACEMENT.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut held = Vec::new();
        for _ in 0..8 {
            let fd = open_null()?;
            if fd.as_raw_fd() >= 5 {
                break; // dropped here: only the numbers below 5 are held
            }
            held.push(fd);
        }
        let (a, b) = pipe()?; // the parent writes, Chrome reads (its fd 3)
        let (c, d) = pipe()?; // Chrome writes (its fd 4), the parent reads
        // The reservation holds 3 and 4 against the kernel's lowest-free rule, but a descriptor some OTHER thread freed in between
        // can still be handed out: any end that landed below 5 is moved up (the loop the Python's `open_relocated` is), so the
        // placement `dup2` can never clobber a parent end.
        let (to_chrome_read, to_chrome_write, from_chrome_read, from_chrome_write) = (high(a)?, high(b)?, high(c)?, high(d)?);
        // SAFETY: `F_SETFL` with `O_NONBLOCK` on a descriptor this function owns.
        cvt(unsafe { libc::fcntl(to_chrome_write.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) })?;
        Ok(Pipes {
            reservation: Reservation { held, _placement: guard },
            child: ChildEnds { read: to_chrome_read, write: from_chrome_write },
            parent: ParentEnds { write: Sender(to_chrome_write), read: Receiver(from_chrome_read) },
        })
    }
}

impl ChildEnds {
    /// The two numbers a pre-exec hook `dup2`s onto 3 and 4. Valid only while this value and the [`Pipes`] it came from live,
    /// which the caller guarantees by holding them until the spawn has returned.
    #[must_use]
    pub fn raw(&self) -> (RawFd, RawFd) {
        (self.read.as_raw_fd(), self.write.as_raw_fd())
    }

    /// What the spawn of the browser needs to be handed these ends.
    #[must_use]
    pub fn grant(&self) -> ChildGrant {
        let (read, write) = self.raw();
        ChildGrant { read, write }
    }
}

/// The browser's ends as the spawn's `'static` closure can carry them.
#[derive(Clone, Copy, Debug)]
pub struct ChildGrant {
    read: RawFd,
    write: RawFd,
}

impl ChildGrant {
    /// The descriptors the spawn must leave open in the child (`Spec::keeping`).
    #[must_use]
    pub fn keep_fds(self) -> &'static [i32] {
        &[3, 4]
    }

    /// Make the child of `cmd` receive the browser's ends.
    ///
    /// # Safety
    /// The [`Pipes`] this came from must live until the spawn of `cmd` has returned.
    pub unsafe fn add_to(self, cmd: &mut Command) {
        let ChildGrant { read, write } = self;
        // SAFETY: the hook runs between fork and exec and calls only `dup2` (async-signal-safe); the two descriptors stay open
        // because the caller holds `pipes` until `spawn` has returned, and neither is 3 or 4 (`Pipes::make` reserved those).
        unsafe {
            cmd.pre_exec(move || place(read, write));
        }
    }
}

/// The hook body: `dup2` the browser's ends onto 3 and 4. Async-signal-safe (two `dup2` calls), allocation-free.
///
/// # Safety
/// Call only between fork and exec, with `read` and `write` open and not 3 or 4.
unsafe fn place(read: RawFd, write: RawFd) -> io::Result<()> {
    // SAFETY: `dup2` is async-signal-safe; the descriptors are the caller's to place.
    unsafe {
        if libc::dup2(read, 3) < 0 || libc::dup2(write, 4) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_end_is_above_four_even_when_three_and_four_are_free() {
        // this test process has 0 to 2 and possibly nothing on 3 and 4: the reservation is what keeps the ends off them
        let p = Pipes::make().unwrap();
        let (cr, cw) = p.child.raw();
        for n in [cr, cw, p.parent.write.0.as_raw_fd(), p.parent.read.0.as_raw_fd()] {
            assert!(n >= 5, "{n}");
        }
        assert!(p.reservation.held().iter().all(|fd| *fd < 5));
    }
}
