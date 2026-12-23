//! The teardown DECISION of `procs.Registry.teardown`: may iris signal this recorded process, and which signal, from a record
//! and what `/proc` says now.
//!
//! This is the half of the Python's `_kill` that protects a stranger. Every refusal it makes keeps the record (`GONE_STATES`
//! is the only list that forgets one): a leader that is gone while its group lives, an exe or start time that cannot be read
//! on either side, a pid that is somebody else now, and a recorded group that is not the live leader's own (a forged `pgid`
//! would otherwise make iris `killpg` a group it never spawned and report success). Only after all of them does it ask a
//! [`Signals`] to send anything.
//!
//! Sending is NOT done here: a [`Signals`] does it. The real one is `crate::signals::ProcSignals` (P8-18), which receives the
//! identity this decision confirmed ([`Target`]), pins the process with a pidfd, reads its identity AGAIN through the pin and
//! signals only if it is still that process. A signaller that cannot (a kernel with no pidfd, an identity that no longer matches,
//! [`NoSignals`]) answers [`SignalError::Unavailable`], which becomes the state [`TeardownState::SignalUnavailable`] and is NEVER
//! reported as gone (the Python maps every `OSError` to `already-gone`, and a record forgotten over a process that still runs is
//! the orphan this module exists to stop).
//!
//! The decision reads the process ONCE: one [`Procs::observe`] gives alive, exe, start time and group together (P8-18; the
//! decision used to ask `/proc` four separate questions, each answerable by a different process if the pid was reused between
//! them).

use std::time::{Duration, Instant};

use iris_verdict::numeric::py_repr;
use iris_verdict::Value;

use crate::identity::{Procs, PID_MAX};
use crate::session::{pid_of, starttime_equals};

/// The state a teardown reports. The words are `procs.py`'s, plus one this port adds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TeardownState {
    /// The pid was already dead.
    AlreadyGone,
    /// Alive, but iris cannot positively confirm it is the process it recorded: NOT signalled.
    IdentityUnconfirmed,
    /// Alive, and its exe or start time positively disagrees with the record: somebody else's now, NOT signalled.
    PidReused,
    /// SIGTERM was enough.
    Terminated,
    /// SIGTERM was not enough within the timeout, so SIGKILL followed.
    Killed,
    /// Rust only: the decision was to signal and the signaller cannot, or would not (a kernel with no pidfd, a process whose identity
    /// could not be re-read through the pin: see the module docs). Never a gone state.
    SignalUnavailable,
    /// Rust only: SIGTERM and then SIGKILL were sent and the process (or its group) was still there when the wait ended. Never a gone
    /// state: the record stays, because it is the only thing that still knows the survivor exists.
    StillRunning,
}

impl TeardownState {
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            TeardownState::AlreadyGone => "already-gone",
            TeardownState::IdentityUnconfirmed => "identity-unconfirmed",
            TeardownState::PidReused => "pid-reused",
            TeardownState::Terminated => "terminated",
            TeardownState::Killed => "killed",
            TeardownState::SignalUnavailable => "signal-unavailable",
            TeardownState::StillRunning => "still-running",
        }
    }

    /// `session.GONE_STATES`: the states that mean "nothing of that process is running any more". Anything else is a refusal,
    /// and a refusal keeps its record.
    #[must_use]
    pub fn is_gone(self) -> bool {
        matches!(self, TeardownState::AlreadyGone | TeardownState::Terminated | TeardownState::Killed)
    }
}

/// What a signal could not do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignalError {
    /// The target is already gone.
    Gone,
    /// This build cannot signal (see the module docs).
    Unavailable,
}

/// The process a teardown decided to signal, with the identity it confirmed it by.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub pid: u32,
    /// The recorded group, already shown to be the live leader's own.
    pub group: Option<u32>,
    pub exe: String,
    pub starttime: u64,
}

/// Sends the two signals a teardown may send, to the recorded GROUP when there is one and else to the bare pid.
///
/// A teardown calls [`Signals::term_confirmed`] and [`Signals::kill_confirmed`], which hand the signaller the identity that was
/// confirmed so it can verify it again at the moment of sending. The provided forms forward to the bare-pid [`Signals::term`] and
/// [`Signals::kill`], which is all a recording fake needs; the real signaller sends nothing without an identity.
pub trait Signals {
    fn term(&self, pid: u32, group: Option<u32>) -> Result<(), SignalError>;
    fn kill(&self, pid: u32, group: Option<u32>) -> Result<(), SignalError>;

    fn term_confirmed(&self, target: &Target) -> Result<(), SignalError> {
        self.term(target.pid, target.group)
    }

    fn kill_confirmed(&self, target: &Target) -> Result<(), SignalError> {
        self.kill(target.pid, target.group)
    }

    /// The teardown of `target` is over: drop whatever was held for it (the real signaller keeps the pidfd of the SIGTERM for the
    /// SIGKILL).
    fn release(&self, _target: &Target) {}
}

/// A signaller that sends nothing: what a test of a refusal uses.
pub struct NoSignals;

impl Signals for NoSignals {
    fn term(&self, _pid: u32, _group: Option<u32>) -> Result<(), SignalError> {
        Err(SignalError::Unavailable)
    }

    fn kill(&self, _pid: u32, _group: Option<u32>) -> Result<(), SignalError> {
        Err(SignalError::Unavailable)
    }
}

/// What one teardown decided and said.
#[derive(Clone, Debug, PartialEq)]
pub struct Outcome {
    pub state: TeardownState,
    /// The sentence a refusal carries (`out["note"]`).
    pub note: Option<String>,
    /// The recorded group, when the answer names it.
    pub pgid: Option<Value>,
    /// What `procs._kill` adds to a result that read the process NOW (`exe`, and for the unreadable case `starttime` as well), in its
    /// key order: `pid-reused` carries the exe the process has, `identity-unconfirmed` for an unreadable half both. Null where unread.
    pub seen: Vec<(String, Value)>,
}

impl Outcome {
    fn plain(state: TeardownState) -> Outcome {
        Outcome { state, note: None, pgid: None, seen: Vec::new() }
    }
}

/// How long to wait for a group to wind down after SIGTERM, and how often to look (`Registry.teardown(timeout=5.0)`).
#[derive(Clone, Copy, Debug)]
pub struct Waits {
    pub timeout: Duration,
    pub poll: Duration,
}

impl Default for Waits {
    fn default() -> Self {
        Waits { timeout: Duration::from_secs(5), poll: Duration::from_millis(50) }
    }
}

fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Int(n)) => *n != 0,
        Some(Value::Float(f)) => *f != 0.0,
        Some(Value::Str(s)) => !s.is_empty(),
        Some(Value::List(l)) => !l.is_empty(),
        Some(Value::Dict(d)) => !d.is_empty(),
        Some(Value::BigInt(_)) => true,
    }
}

/// A recorded group as a number a group call may take, or `None` (a bool, a float, a string, out of range).
fn group_of(v: &Value) -> Option<u32> {
    match v {
        Value::Int(n) if (1..=PID_MAX).contains(n) => u32::try_from(*n).ok(),
        _ => None,
    }
}

/// `procs.Registry._kill` for one adopted record (`entry` as the registry holds it: the identity in the FILE is the only
/// trustworthy one, never a re-snapshot, which would compare the process against itself and always confirm).
pub fn teardown(entry: &Value, procs: &dyn Procs, signals: &dyn Signals, waits: Waits) -> Outcome {
    let Some(pid) = pid_of(entry.get("pid")) else {
        return Outcome { state: TeardownState::IdentityUnconfirmed, note: Some("the record names no usable pid".to_string()), pgid: None, seen: Vec::new() };
    };
    let pgid = entry.get("pgid").filter(|v| !matches!(v, Value::Null));
    // ONE observation of the process that has this number: alive, exe, start time and group, as one process or nothing
    let Some(seen) = procs.observe(pid).filter(|o| o.running) else {
        if truthy(pgid) {
            // The leader is gone but its group may still have members: iris cannot confirm the group is still ITS group (a
            // reused pgid is a stranger's tree) and the leader that would have proven it is what died. Refuse, name it, leak.
            let leaked = match pgid.and_then(group_of) {
                Some(g) => procs.group_alive(g),
                None => true, // a group iris cannot read is one it cannot say is empty
            };
            if leaked {
                let shown = pgid.and_then(py_repr).unwrap_or_default();
                return Outcome {
                    state: TeardownState::IdentityUnconfirmed,
                    note: Some(format!(
                        "group {shown} still has members but its leader is gone; iris cannot confirm the group is its own and will not signal it"
                    )),
                    pgid: pgid.cloned(),
                    seen: Vec::new(),
                };
            }
        }
        return Outcome::plain(TeardownState::AlreadyGone);
    };
    let (now_exe, now_start) = (seen.exe.clone(), seen.starttime);
    let recorded_exe = entry.get("exe").filter(|v| !matches!(v, Value::Null));
    let recorded_start = entry.get("starttime").filter(|v| !matches!(v, Value::Null));
    let (Some(rec_exe), Some(rec_start), Some(now_exe), Some(now_start)) = (recorded_exe, recorded_start, now_exe, now_start) else {
        // Identity cannot be positively confirmed either way, on BOTH halves, symmetrically: an unreadable start time treated as
        // "skip that check" would fall back to the exe alone, which a reused pid running the same binary passes.
        let opt = |v: Option<String>| v.map_or(Value::Null, Value::Str);
        return Outcome {
            seen: vec![("exe".to_string(), opt(seen.exe.clone())), ("starttime".to_string(), seen.starttime.map_or(Value::Null, |t| Value::Int(t as i64)))],
            ..Outcome::plain(TeardownState::IdentityUnconfirmed)
        };
    };
    if rec_exe.as_str() != Some(now_exe.as_str()) || !starttime_equals(rec_start, now_start) {
        return Outcome { seen: vec![("exe".to_string(), Value::Str(now_exe))], ..Outcome::plain(TeardownState::PidReused) };
    }
    if let Some(recorded) = pgid {
        // The pid's identity is confirmed, but the RECORDED pgid is a separate number from a user-writable file. The confirmed
        // live leader's real group is authoritative: if the file disagrees, it is lying, so refuse.
        let actual = seen.pgid;
        if actual.map(i64::from).map(Value::Int).as_ref() != Some(recorded) {
            let shown_actual = actual.map_or_else(|| "None".to_string(), |g| g.to_string());
            let shown = py_repr(recorded).unwrap_or_default();
            return Outcome {
                state: TeardownState::IdentityUnconfirmed,
                note: Some(format!(
                    "recorded pgid {shown} does not match pid {pid}'s actual group {shown_actual}; refusing to signal a group iris cannot confirm"
                )),
                pgid: Some(recorded.clone()),
                seen: Vec::new(),
            };
        }
    }
    let group = pgid.and_then(group_of);
    let target = Target { pid, group, exe: now_exe, starttime: now_start };
    match signals.term_confirmed(&target) {
        Ok(()) => {}
        Err(SignalError::Gone) => return Outcome::plain(TeardownState::AlreadyGone),
        Err(SignalError::Unavailable) => return Outcome::plain(TeardownState::SignalUnavailable),
    }
    let is_gone = || match group {
        Some(g) => !procs.group_alive(g),
        None => !procs.is_alive(pid),
    };
    let wait_gone = || {
        let end = Instant::now() + waits.timeout;
        while Instant::now() < end {
            if is_gone() {
                return true;
            }
            std::thread::sleep(waits.poll);
        }
        false
    };
    if wait_gone() {
        signals.release(&target);
        return Outcome::plain(TeardownState::Terminated);
    }
    // SIGTERM was not enough. iris does not reap: whoever holds the child owns its exit status. The SIGKILL goes through the same pin
    // as the SIGTERM (a leader that died on SIGTERM may be reaped by now, and a member that ignored it is what is left).
    let sent = signals.kill_confirmed(&target);
    // "killed" is claimed only for a group (or process) OBSERVED empty, never for a signal that was sent: a member that survives
    // SIGKILL for the whole wait, or a SIGKILL that could not be sent, is a refusal and the record stays (review MED-1, audit MED-2)
    let outcome = match sent {
        Err(SignalError::Unavailable) => TeardownState::SignalUnavailable,
        Ok(()) | Err(SignalError::Gone) if wait_gone() => TeardownState::Killed,
        Ok(()) | Err(SignalError::Gone) => TeardownState::StillRunning,
    };
    signals.release(&target);
    Outcome::plain(outcome)
}
