//! The real signaller of the reaper (P8-18): a signal goes to a confirmed identity through a held pidfd, and to nothing else.
//!
//! [`crate::teardown::teardown`] decides. It reads the recorded process once, confirms `(exe, start time)` and that the recorded
//! group is the live leader's own, and hands this module a [`Target`] carrying that identity. Between that read and the signal the
//! process can exit and its number be reused, so this does not trust the decision's read: it
//!
//! 1. refuses a target that is this process or this process's own group (a forged record must never make iris signal itself), and a
//!    target whose group is not the pid itself (iris starts every browser and server as the leader of its own session, so every record
//!    it writes has `pgid == pid`, and the group form of the pidfd signal addresses the group the PINNED pid leads: asked for another
//!    group it would answer `ESRCH`, which is not "gone");
//! 2. pins the pid with `pidfd_open` ([`iris_proc::pin`]);
//! 3. reads the identity again THROUGH the pin (an observation kept only while the descriptor still refers to the process it was
//!    read from) and compares `(exe, start time)` and the group with the target's;
//! 4. sends through the descriptor (`pidfd_send_signal`), the group form for a group.
//!
//! **The pin is KEPT between the SIGTERM and the SIGKILL.** A leader that dies on SIGTERM while a member ignores it is reaped by whoever
//! holds it, and a pidfd opened for the SIGKILL then finds no process; the pidfd opened for the SIGTERM still names the group (the
//! struct pid lives while any member holds it; measured on 6.18 by the P8-18 security audit), so the escalation goes through it
//! ([`ProcSignals::kill_confirmed`]). `teardown` calls [`Signals::release`] when it is done and the pin is dropped.
//!
//! A process that is gone, or is not the confirmed one any more, is [`SignalError::Gone`]: what was decided on no longer exists and
//! the stranger that has its number is untouched. `ESRCH` is gone only when the pinned process has exited. A process iris could not pin,
//! read or signal is [`SignalError::Unavailable`] (`signal-unavailable`, never a gone state), which keeps the record. There is no
//! signal-0 probe and no bare `kill(pid)`: the provided [`Signals::term`] and [`Signals::kill`] of an identity-less call answer
//! `Unavailable` and send nothing.

use std::sync::{Mutex, MutexGuard, PoisonError};

use iris_proc::pin::{pin, PinError, Pinned, SignalFailure};
use iris_proc::snapshot;
use iris_proc::sys::Sig;
use iris_proc::tree::{self, Escaped};
use std::time::Duration;

use crate::teardown::{SignalError, Signals, Target};

/// How long [`Signals::release`] gives a child that left the group to exit on its SIGTERM before it is killed (a dev server's
/// escaped worker, [`ProcSignals::sweeping`]).
pub const ESCAPEE_GRACE: Duration = Duration::from_secs(2);

/// The signaller of the reaper. It holds the pidfd of each process it has sent a SIGTERM to until [`Signals::release`].
#[derive(Debug, Default)]
pub struct ProcSignals {
    held: Mutex<Vec<(u32, u64, Pinned)>>,
    /// Sweep the children a target moved out of its group (P8-32, [`iris_proc::tree`]): off for a browser, on for a dev server.
    sweep: bool,
    escaped: Mutex<Vec<(u32, u64, Vec<Escaped>)>>,
}

impl ProcSignals {
    #[must_use]
    pub fn new() -> ProcSignals {
        ProcSignals::default()
    }

    /// A signaller that also ends the descendants of a target that left its group (`setsid`), found by parent link from the confirmed
    /// leader BEFORE the first signal, pinned, and signalled through the pin. For a dev server (`iris down <repo>`): it is the tree
    /// `npx` starts, and the one whose worker may detach. The decision to signal the leader is unchanged and still the teardown's.
    #[must_use]
    pub fn sweeping() -> ProcSignals {
        ProcSignals { sweep: true, ..ProcSignals::default() }
    }
}

/// The pins a signaller holds, behind a lock so one signaller is `Sync` (a host that several threads share, P8-34). A thread that panicked while holding it left a
/// list that is still a list, so a poisoned lock is read as it stands: the pins must still be released.
fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What may never be signalled whatever the record says: this process, its own group, and a group that is not the pinned pid itself.
fn refused(target: &Target) -> bool {
    let me = std::process::id();
    let my_group = snapshot::read(me).map(|s| s.pgid);
    target.pid == me || target.group.is_some_and(|g| Some(g) == my_group || g == me || g != target.pid)
}

/// Steps 2 and 3: pin the pid and re-read its identity through the pin.
fn pin_confirmed(target: &Target) -> Result<Pinned, SignalError> {
    let pinned = match pin(target.pid) {
        Ok(p) => p,
        Err(PinError::Gone) => return Err(SignalError::Gone),
        Err(PinError::Unavailable(_)) => return Err(SignalError::Unavailable),
    };
    let Some(seen) = pinned.snapshot() else {
        // not readable through the pin: if the descriptor no longer pins a process it is gone, otherwise iris cannot say
        return Err(if pinned.still_pins() { SignalError::Unavailable } else { SignalError::Gone });
    };
    if seen.exe.as_deref() != Some(target.exe.as_str()) || seen.starttime != target.starttime {
        return Err(SignalError::Gone);
    }
    if target.group.is_some_and(|g| g != seen.pgid) {
        return Err(SignalError::Unavailable);
    }
    Ok(pinned)
}

fn send(pinned: &Pinned, target: &Target, sig: Sig) -> Result<(), SignalError> {
    match pinned.signal(sig, target.group) {
        Ok(()) => Ok(()),
        Err(SignalFailure::Gone) => Err(SignalError::Gone),
        Err(SignalFailure::Failed(_)) => Err(SignalError::Unavailable),
    }
}

impl ProcSignals {
    fn take_escaped(&self, target: &Target) -> Vec<Escaped> {
        let mut held = locked(&self.escaped);
        match held.iter().position(|(pid, start, _)| *pid == target.pid && *start == target.starttime) {
            Some(at) => held.remove(at).2,
            None => Vec::new(),
        }
    }

    fn take(&self, target: &Target) -> Option<Pinned> {
        let mut held = locked(&self.held);
        let at = held.iter().position(|(pid, start, _)| *pid == target.pid && *start == target.starttime)?;
        Some(held.remove(at).2)
    }
}

impl Signals for ProcSignals {
    fn term(&self, _pid: u32, _group: Option<u32>) -> Result<(), SignalError> {
        Err(SignalError::Unavailable)
    }

    fn kill(&self, _pid: u32, _group: Option<u32>) -> Result<(), SignalError> {
        Err(SignalError::Unavailable)
    }

    fn term_confirmed(&self, target: &Target) -> Result<(), SignalError> {
        if refused(target) {
            return Err(SignalError::Unavailable);
        }
        let pinned = pin_confirmed(target)?;
        // BEFORE the first signal: once the leader dies its children are children of init and the parent link that proves them is gone
        let escaped = if self.sweep { tree::escaped_from(target.pid, target.group.unwrap_or(0)) } else { Vec::new() };
        send(&pinned, target, Sig::Term)?;
        tree::term_all(&escaped);
        // keep the pin that carried the SIGTERM: the SIGKILL goes through it
        drop(self.take(target));
        locked(&self.held).push((target.pid, target.starttime, pinned));
        if !escaped.is_empty() {
            locked(&self.escaped).push((target.pid, target.starttime, escaped));
        }
        Ok(())
    }

    fn kill_confirmed(&self, target: &Target) -> Result<(), SignalError> {
        if refused(target) {
            return Err(SignalError::Unavailable);
        }
        // the pin of the SIGTERM if there was one (its identity was confirmed then, and it names the group whether or not the leader
        // has been reaped since); else a fresh one, confirmed now
        let pinned = match self.take(target) {
            Some(p) => p,
            None => pin_confirmed(target)?,
        };
        let sent = send(&pinned, target, Sig::Kill);
        locked(&self.held).push((target.pid, target.starttime, pinned));
        if let Some((_, _, escaped)) = locked(&self.escaped).iter().find(|(pid, start, _)| *pid == target.pid && *start == target.starttime) {
            for e in escaped.iter().filter(|e| !e.has_exited()) {
                e.signal(Sig::Kill);
            }
        }
        sent
    }

    fn release(&self, target: &Target) {
        drop(self.take(target));
        // a child that left the group and ignored its SIGTERM gets a bounded grace, then the SIGKILL, through its own pin
        let escaped = self.take_escaped(target);
        if !escaped.is_empty() {
            tree::finish(&escaped, ESCAPEE_GRACE);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(pid: u32, group: Option<u32>) -> Target {
        Target { pid, group, exe: "/x/chrome-headless-shell".to_string(), starttime: 1 }
    }

    #[test]
    fn a_recorded_group_that_is_not_the_pid_is_refused_before_anything_is_pinned_or_sent() {
        // pure: nothing here is signalled. iris writes `pgid == pid` for everything it starts; a member named with another group would,
        // below Linux 6.9 (the `kill(-pgid)` fallback), signal a group the pinned pid does not lead
        assert!(refused(&target(50_001, Some(50_002))), "pid != pgid");
        assert!(refused(&target(50_001, Some(1))));
        assert!(!refused(&target(50_001, Some(50_001))), "the leader of its own group is the legitimate record");
        assert!(!refused(&target(50_001, None)));
        assert!(refused(&target(std::process::id(), None)), "this process");
        let me = snapshot::read(std::process::id()).unwrap();
        assert!(refused(&target(50_001, Some(me.pgid))), "this process's own group");
    }
}
