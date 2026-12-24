//! A held pidfd for a process iris did NOT spawn in this process (a persisted record's pid): the kernel handle that makes a
//! signal go to the process that was confirmed and to nothing that later has its number (SPEC I-3, supervisor table).
//!
//! The order is the whole safety argument, and [`Pinned::snapshot`] is where it is kept:
//!
//! 1. `pidfd_open(pid)`: from here on the descriptor refers to ONE process. If the pid was already reused, it refers to the
//!    stranger, and step 2 reads the stranger (an identity mismatch, so a refusal).
//! 2. read the identity of `/proc/<pid>` (one [`crate::snapshot`] observation).
//! 3. read `/proc/self/fdinfo/<pidfd>`: `Pid:` is the number the descriptor's process still has, `-1` once it was reaped. If it is
//!    still `pid`, the process was never reaped between steps 1 and 3, so the number was never freed and step 2 read THAT process.
//!
//! A signal then goes through the descriptor ([`Pinned::signal`]), which answers `ESRCH` for a process that is gone whatever has
//! its number now. A process GROUP is signalled with `PIDFD_SIGNAL_PROCESS_GROUP` (Linux 6.9), and on an older kernel with
//! `kill(-pgid)` right after the descriptor is shown to still pin an unreaped process; that fallback leaves a window of
//! microseconds in which the whole group has gone and a stranger took the number as its group (it needs a pid wrap in that
//! window), recorded in `docs/gotchas/sessions-processes-state.md`.

use std::fs;
use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::time::Duration;

use crate::snapshot::{self, Snapshot};
use crate::sys::{self, Sig};

/// Why a process could not be pinned.
#[derive(Debug)]
pub enum PinError {
    /// `ESRCH`: no process has that number.
    Gone,
    /// Anything else (a kernel without `pidfd_open`, a descriptor limit, a sandbox that forbids it): iris cannot pin, so it cannot
    /// signal safely, and says so.
    Unavailable(io::Error),
}

/// How a signal failed.
#[derive(Debug)]
pub enum SignalFailure {
    /// The pinned process is gone (`ESRCH`), or no longer pinned.
    Gone,
    /// The signal was refused (`EPERM`, a bad group number) or could not be sent.
    Failed(io::Error),
}

/// A process held by a pidfd.
#[derive(Debug)]
pub struct Pinned {
    fd: OwnedFd,
    pid: u32,
}

impl Pinned {
    /// Hold a descriptor that already refers to `pid`: a clone of the one a supervised child's guard keeps, taken while the child was unreaped, so it names
    /// that process whatever has its number later.
    pub(crate) fn from_fd(fd: OwnedFd, pid: u32) -> Pinned {
        Pinned { fd, pid }
    }
}

/// `pidfd_open` as a [`PinError`].
pub fn pin(pid: u32) -> Result<Pinned, PinError> {
    match sys::pidfd_open(pid) {
        Ok(fd) => Ok(Pinned { fd, pid }),
        Err(e) if e.raw_os_error() == Some(libc::ESRCH) => Err(PinError::Gone),
        Err(e) => Err(PinError::Unavailable(e)),
    }
}

/// `Pid:` of a pidfd's fdinfo text: the number its process has, or `None` for `-1` (reaped) and for text with no such line.
fn fdinfo_pid(text: &str) -> Option<u32> {
    let value = text.lines().find_map(|l| l.strip_prefix("Pid:"))?.trim();
    value.parse::<i64>().ok().and_then(|n| u32::try_from(n).ok())
}

impl Pinned {
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Does the descriptor still refer to an unreaped process with this number? Read from the kernel's own table.
    #[must_use]
    pub fn still_pins(&self) -> bool {
        fs::read_to_string(format!("/proc/self/fdinfo/{}", self.fd.as_raw_fd())).ok().as_deref().and_then(fdinfo_pid) == Some(self.pid)
    }

    /// Steps 2 and 3 of the module's order: one identity observation of the pid, kept only if the descriptor still pins the
    /// process it was read from. `None` when the process is gone, unreadable, changed, or the descriptor cannot say.
    #[must_use]
    pub fn snapshot(&self) -> Option<Snapshot> {
        let snap = snapshot::read(self.pid)?;
        self.still_pins().then_some(snap)
    }

    /// Has the pinned process exited (zombie or reaped)? A read of the descriptor, not a signal.
    pub fn has_exited(&self) -> io::Result<bool> {
        sys::pidfd_wait_exit(self.fd.as_fd(), Duration::ZERO)
    }

    /// Send `sig` to the pinned process, or to its group when `group` is given (the caller has already confirmed the group is the
    /// pinned leader's own).
    pub fn signal(&self, sig: Sig, group: Option<u32>) -> Result<(), SignalFailure> {
        self.signal_with(sig, group, true)
    }

    /// [`Pinned::signal`] with the group flag switchable, so the fallback for a kernel older than 6.9 can be exercised.
    pub fn signal_with(&self, sig: Sig, group: Option<u32>, group_flag: bool) -> Result<(), SignalFailure> {
        let outcome = match group {
            None => sys::pidfd_send_signal(self.fd.as_fd(), sig, 0),
            Some(g) => {
                let flagged = if group_flag { sys::pidfd_send_signal(self.fd.as_fd(), sig, sys::PIDFD_SIGNAL_PROCESS_GROUP) } else { Err(io::Error::from_raw_os_error(libc::EINVAL)) };
                match flagged {
                    Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
                        // a kernel without the group flag: signal the group by number, only while the descriptor shows the
                        // leader that pins that number is still there
                        if !self.still_pins() {
                            return Err(SignalFailure::Gone);
                        }
                        sys::kill_group(g, sig)
                    }
                    other => other,
                }
            }
        };
        match outcome {
            Ok(()) => Ok(()),
            // ESRCH is "gone" ONLY when the pinned process has exited. The group form answers ESRCH for a pinned process that does not
            // LEAD the group the kernel resolves (measured, 6.18: a member's pidfd), and that must never read as a process that is
            // gone: it is a signal that could not be sent.
            Err(e) if e.raw_os_error() == Some(libc::ESRCH) => {
                if self.has_exited().unwrap_or(false) { Err(SignalFailure::Gone) } else { Err(SignalFailure::Failed(e)) }
            }
            Err(e) => Err(SignalFailure::Failed(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fdinfo_is_read_for_the_pid_and_minus_one_is_no_pid() {
        assert_eq!(fdinfo_pid("pos:\t0\nflags:\t02000002\nmnt_id:\t17\nino:\t1\nPid:\t1234\nNSpid:\t1234\n"), Some(1234));
        assert_eq!(fdinfo_pid("Pid:\t-1\nNSpid:\n"), None, "a reaped process pins nothing");
        assert_eq!(fdinfo_pid("pos:\t0\n"), None, "a kernel that does not say cannot be trusted to have said yes");
    }
}
