//! The reaper and the three doors that reach it: what `iris sessions`, `iris session close`, `iris down --sessions` and
//! `iris down <repo>` do to the registries, with the Python's answers, over the Rust registry.
//!
//! These are the behaviours the forged-record setups of P8-09 attack. A forged record must be dropped without a signal and
//! without a delete outside iris's own directories, and a record with a TRUE identity and a forged process group must be
//! refused and kept. Each door here is the Python function it is named for (`session.reap_expired`, `session.close_session`,
//! `session.close_all`, `servers.stop`) minus what is not this row's: no live handle (a process that holds a browser is the
//! supervisor's, P8-18), no in-process download tracker (the unadopted GUIDs a closing session hands the reap are `partials`; the staged upload copies go with the record, `SessionKind::release`, P8-38), no remote-profile refusal (it comes off the profile and the shipped names,
//! `iris_ritual::servers::stop`, P8-32). `servers_stop` answers without a listener check and says so (`port-check-unavailable`);
//! `servers_stop_with` is the whole of `servers.stop` after the remote refusal, with the check after a clean stop (P8-32), and is what
//! `iris down` runs. A door says so where it leaves one out.

use std::path::PathBuf;

use iris_verdict::numeric::is_finite_number;
use iris_verdict::pystr::str_repr;
use iris_verdict::Value;

use crate::contain::{self, ArtifactsRoot, TempRoot};
use crate::identity::Procs;
use crate::orphans;
use crate::registry::{Fallback, Store, View};
use crate::servers::{self, ServerKind};
use crate::session::{self, holder_is_live, holder_label, py_eq, truthy, SessionKind};
use crate::teardown::{teardown, Outcome, SignalError, Signals, Waits};

/// How long a call lease may protect a session (`session.CALL_LEASE`), and the slack a lease is honoured past it.
pub const CALL_LEASE: f64 = 900.0;
pub const LEASE_SLACK: f64 = 5.0;

/// What a process knows of a live handle it holds on one session: the in-memory idle deadline, and whether the file's is behind it (a `touch` that could
/// not be written).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HandleDeadline {
    pub deadline: f64,
    pub unsaved: bool,
}

/// The live handles of a process, as far as the reaper reads them. A process with none (a one-shot `iris` CLI) passes [`NoHandles`].
pub trait Handles {
    fn deadline(&self, sid: &str) -> Option<HandleDeadline>;
}

/// A process that holds no handle.
pub struct NoHandles;

impl Handles for NoHandles {
    fn deadline(&self, _sid: &str) -> Option<HandleDeadline> {
        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Verdict {
    Repair(f64),
    Claim,
    Leave,
}

/// What one claim pass decided: the sessions now marked as being reaped, and the records repaired from a handle's own deadline.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Claimed {
    pub claimed: Vec<String>,
    pub repaired: Vec<(String, f64)>,
}

/// What `reap_expired_with` did.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Reaped {
    pub closed: Vec<Answer>,
    pub repaired: Vec<(String, f64)>,
}

/// What a close or a stop says.
#[derive(Clone, Debug, PartialEq)]
pub struct Answer {
    pub state: String,
    pub reason: String,
    /// The refusal sentence of a teardown, when it has one (`note`).
    pub note: Option<String>,
    pub session: Option<String>,
    pub holder: Option<String>,
}

impl Answer {
    pub(crate) fn of(state: &str, reason: String) -> Answer {
        Answer { state: state.to_string(), reason, note: None, session: None, holder: None }
    }

    /// `session.GONE_STATES`: nothing of the process is running any more. Anything else is a refusal.
    #[must_use]
    pub fn is_gone(&self) -> bool {
        matches!(self.state.as_str(), "closed" | "terminated" | "killed" | "already-gone")
    }
}

/// What one look at a recorded port after a stop came back with (`servers_stop_with`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortLook {
    /// `lsof` ran and these pids listen on the port (none, and no listener in the kernel's table: nobody does).
    Read(Vec<u32>),
    /// `lsof` could not run (absent, failed, out of its bound): nothing is known of the port.
    Unreadable,
    /// `lsof` ran and named nobody, and the kernel lists a listener on the port: something holds it that iris cannot name.
    HeldUnseen,
}

/// The registries and what they need: where they are, who answers about a process, and the clock.
pub struct Doors<'a> {
    pub sessions_file: PathBuf,
    pub servers_file: PathBuf,
    pub procs: &'a dyn Procs,
    pub signals: &'a dyn Signals,
    pub now: &'a dyn Fn() -> f64,
    pub waits: Waits,
    kind: SessionKind<'a>,
    sweep_note: std::cell::RefCell<Option<String>>,
    /// THIS process's pid, which is who `holder_is_me` compares a record's holder against (P8-34: a test makes a Doors that speaks for a pid that is not
    /// the test binary's, to be a "peer"). The default is the process.
    pub(crate) own_pid: u32,
}

/// What a held server record answers (see [`Doors::held_server_outcome`]).
struct HeldServer {
    state: String,
    reason: String,
    note: Option<String>,
    pgid: Option<Value>,
    seen: Vec<(String, Value)>,
}

/// The signaller of a held record: it only notes that a signal was asked for, and sends nothing.
struct HeldGuard {
    asked: std::cell::Cell<bool>,
}

impl Signals for HeldGuard {
    fn term(&self, _pid: u32, _group: Option<u32>) -> Result<(), SignalError> {
        self.asked.set(true);
        Err(SignalError::Unavailable)
    }

    fn kill(&self, _pid: u32, _group: Option<u32>) -> Result<(), SignalError> {
        self.asked.set(true);
        Err(SignalError::Unavailable)
    }
}

pub(crate) fn unreadable(fallback: Option<Fallback>) -> bool {
    matches!(fallback, Some(Fallback::Unreadable | Fallback::Corrupt | Fallback::UnsupportedVersion))
}

pub(crate) fn as_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Int(n) => Some(*n as f64),
        Value::Float(f) => Some(*f),
        Value::BigInt(d) => d.parse().ok(),
        _ => None,
    }
}

impl<'a> Doors<'a> {
    #[must_use]
    pub fn new(
        sessions_file: impl Into<PathBuf>,
        servers_file: impl Into<PathBuf>,
        tmp: TempRoot,
        procs: &'a dyn Procs,
        signals: &'a dyn Signals,
        now: &'a dyn Fn() -> f64,
    ) -> Doors<'a> {
        let sessions_file = sessions_file.into();
        let artifacts = ArtifactsRoot::beside(&sessions_file.to_string_lossy());
        Doors {
            kind: SessionKind::new(procs, tmp, artifacts),
            sessions_file,
            servers_file: servers_file.into(),
            procs,
            signals,
            now,
            waits: Waits::default(),
            sweep_note: std::cell::RefCell::new(None),
            own_pid: std::process::id(),
        }
    }

    /// Speak for another pid (a test's stand-in for a peer process).
    #[must_use]
    pub fn as_pid(mut self, pid: u32) -> Doors<'a> {
        self.own_pid = pid;
        self
    }

    /// The sessions store.
    #[must_use]
    pub fn sessions(&self) -> Store<'_> {
        Store::new(&self.sessions_file, &self.kind, self.procs)
    }

    /// What the reaper released so far (profile and artifact directories).
    #[must_use]
    pub fn released(&self) -> Vec<session::Released> {
        self.kind.released()
    }

    fn server_kind(&self) -> ServerKind<'_> {
        ServerKind { procs: self.procs }
    }

    /// Remove the profile directories a killed open left behind (`orphans::sweep`): ones whose creator is gone and that no record in
    /// the sessions registry stands on. Acts only when the registry says what is in use: a readable one, a missing one (nothing is
    /// recorded) or a previous boot's (nothing it names survived the reboot). An unreadable, corrupt or newer-format file could be
    /// naming the very directory, so it sweeps nothing.
    ///
    /// The run is bounded (`orphans::Caps`); when it did not look at everything the sentence that says so is kept for
    /// [`Doors::sweep_note`], and is never silently dropped.
    pub fn sweep_orphans(&self) -> orphans::Sweep {
        let view = self.sessions().read();
        if !(view.persisted || matches!(view.fallback, Some(Fallback::Missing | Fallback::StaleBoot))) {
            return orphans::Sweep::default();
        }
        let in_use: Vec<String> = view
            .registry
            .records()
            .iter()
            .chain(view.registry.held().iter())
            .filter_map(|(_, rec)| rec.get("user_data_dir").and_then(Value::as_str).map(str::to_string))
            .collect();
        let done = orphans::sweep(&self.kind.tmp, self.procs, &in_use);
        *self.sweep_note.borrow_mut() = done.note.clone();
        done
    }

    /// What the last orphan sweep did not get to (`None` when it looked at everything).
    #[must_use]
    pub fn sweep_note(&self) -> Option<String> {
        self.sweep_note.borrow().clone()
    }

    // -------------------------------------------------------------------------------------------------------------
    // expiry
    // -------------------------------------------------------------------------------------------------------------

    /// `session._leased`: is this record under a LIVE call lease? All four must hold: the lease names a finite expiry in the
    /// future, no further out than a lease can legitimately be (so a forged far-future value protects nothing), the lease's
    /// holder is the record's own, and that holder is still running.
    pub(crate) fn leased(&self, rec: &Value, now: f64) -> bool {
        let Some(lease @ Value::Dict(_)) = rec.get("lease") else { return false };
        let Some(until) = lease.get("until").filter(|u| is_finite_number(u)).and_then(as_f64) else { return false };
        if until <= now || until > now + CALL_LEASE + LEASE_SLACK {
            return false;
        }
        let Some(holder @ Value::Dict(_)) = lease.get("holder") else { return false };
        let Some(recorded) = rec.get("holder") else { return false };
        py_eq(holder, recorded) && holder_is_live(Some(holder), self.procs)
    }

    /// `session._judge` for a record this process holds no handle on: `true` when the record is past its idle deadline and no
    /// live call lease protects it. (The "repair" verdict is for a handle held HERE, which this reaper never has.)
    pub(crate) fn due(&self, rec: &Value, now: f64) -> bool {
        // No `or 0` fallback: a record whose deadline is not a finite number never gets here, because confirmation dropped it.
        match rec.get("deadline").filter(|d| is_finite_number(d)).and_then(as_f64) {
            Some(deadline) if deadline <= now => !self.leased(rec, now),
            _ => false,
        }
    }

    /// `session._judge`: what the reaper owes this record, for a process that may hold a handle on it. A handle THIS process holds whose last `touch` never
    /// reached the file has the real deadline in memory, so the record is REPAIRED from it and never claimed on the stale one (only for a handle held here and
    /// only while the flag says the file is behind: another process's view of the file stays conservative, and a record already claimed stays claimed).
    fn judge(&self, sid: &str, rec: &Value, now: f64, handles: &dyn Handles) -> Verdict {
        if let Some(h) = handles.deadline(sid) {
            let recorded = rec.get("deadline").filter(|d| is_finite_number(d)).and_then(as_f64);
            if h.unsaved
                && !rec.get("reaping").is_some_and(truthy)
                && h.deadline.is_finite()
                && h.deadline > now
                && recorded.is_some_and(|r| h.deadline > r)
            {
                return Verdict::Repair(h.deadline);
            }
        }
        if self.due(rec, now) { Verdict::Claim } else { Verdict::Leave }
    }

    /// `session._claim_expired`: mark every expired session as being reaped, under ONE lock, and return them. Expiry is
    /// compare-and-act: the claim and the deadline test happen together while the lock is held. WRITES NOTHING when there is
    /// nothing to do: a writer is due only for a record to claim or repair, or one the registry would drop.
    pub fn claim_expired_with(&self, store: &Store<'_>, handles: &dyn Handles) -> Claimed {
        let view = store.read();
        let now = (self.now)();
        // The record's CHECK is made at the signal and nowhere else (C-10): one whose process does not name its directory is claimed like any other, and
        // the close that follows refuses the signal and keeps it
        if !(view.registry.listed().iter().any(|(sid, r)| self.judge(sid, r, now, handles) != Verdict::Leave) || store.has_stale()) {
            return Claimed::default();
        }
        let mut claimed = Vec::new();
        let mut repaired = Vec::new();
        let result = store.update(|data| {
            let now = (self.now)();
            for (sid, rec) in data.listed_mut() {
                match self.judge(&sid, rec, now, handles) {
                    Verdict::Repair(deadline) => {
                        rec.insert("deadline", Value::Float(deadline));
                        repaired.push((sid.clone(), deadline));
                    }
                    Verdict::Claim => {
                        rec.insert("reaping", Value::Bool(true));
                        claimed.push(sid.clone());
                    }
                    Verdict::Leave => {}
                }
            }
        });
        // A claim that never reached disk is not a claim: killing on a stale file is the L-01 kill.
        if result.persisted { Claimed { claimed, repaired } } else { Claimed::default() }
    }

    fn claim_expired(&self, store: &Store<'_>) -> Vec<String> {
        self.claim_expired_with(store, &NoHandles).claimed
    }

    /// `session.reap_expired` for a process that holds live handles: the box-wide reaper, holder-blind, with the repair of a handle's own deadline, and each claimed
    /// session closed through `closer` (which closes a handle this process holds through its own browser, and any other through the record). The caller reconciles
    /// the handles that are no longer recorded (`session._reconcile_live`).
    pub fn reap_expired_with(&self, handles: &dyn Handles, closer: &dyn Fn(&str) -> Answer) -> Reaped {
        let _ = self.sweep_orphans();
        let store = self.sessions();
        if !store.read().persisted {
            return Reaped::default();
        }
        let claim = self.claim_expired_with(&store, handles);
        let closed = claim.claimed.iter().map(|sid| closer(sid)).collect();
        Reaped { closed, repaired: claim.repaired }
    }

    /// `session.reap_expired`: what every entrypoint does on the way past. NEVER ACTS ON A FALLBACK VIEW (a missing,
    /// unreadable, corrupt, newer-format or previous-boot file reads as empty, and empty is "could not tell").
    pub fn reap_expired(&self) -> Vec<Answer> {
        // first the directories a killed open left (a Rust-only class: see `orphans`), then the expired sessions
        let _ = self.sweep_orphans();
        let store = self.sessions();
        if !store.read().persisted {
            return Vec::new();
        }
        self.claim_expired(&store).iter().map(|sid| self.close_session(sid)).collect()
    }

    // -------------------------------------------------------------------------------------------------------------
    // close
    // -------------------------------------------------------------------------------------------------------------

    pub fn unreadable_answer(&self, sid: Option<&str>) -> Answer {
        let named = sid.map_or_else(|| "None".to_string(), str_repr);
        Answer::of(
            "state-unreadable",
            format!(
                "the session state file {} could not be read, so iris cannot say whether a session {named} is recorded and will not guess. Run `iris doctor`.",
                self.sessions_file.display()
            ),
        )
    }

    /// `session.close_session` for a session no live handle here holds: read the VIEW (a record iris cannot stand behind is
    /// not in it), refuse to signal what cannot be confirmed, and forget the record only when its process is gone.
    pub fn close_session(&self, sid: &str) -> Answer {
        let store = self.sessions();
        let view: View = store.read();
        let held = view.registry.held().iter().find(|(k, _)| k == sid).map(|(_, v)| v.clone());
        if let Some(entry) = held {
            return self.refuse_held(sid, &entry);
        }
        let Some(entry) = view.registry.get(sid).cloned() else {
            if unreadable(view.fallback) {
                // NOT `not-recorded`: the file that would say so cannot be read.
                return self.unreadable_answer(Some(sid));
            }
            return Answer::of(
                "not-recorded",
                format!("iris has no record of a session {}; it will not go hunting for a browser to kill", str_repr(sid)),
            );
        };
        let holder_value = entry.get("holder");
        let holder = holder_label(holder_value);
        // adopt(): the identity in the FILE is the only trustworthy one.
        let outcome: Outcome = teardown(&entry, self.procs, self.signals, self.waits);
        let mut answer = Answer::of(outcome.state.word(), outcome.note.clone().unwrap_or_else(|| format!("teardown reported {}", outcome.state.word())));
        answer.note = outcome.note;
        answer.session = Some(sid.to_string());
        answer.holder = Some(holder);
        if !outcome.state.is_gone() {
            // A REFUSAL KEEPS ITS RECORD: the record is the only thing that still knows the process exists.
            return answer;
        }
        // `_forget`: the writer's reap runs first, the process this killed no longer confirms, and the drop releases its profile
        // directory through the containment tokens.
        store.update(|data| {
            data.remove(sid);
        });
        answer
    }

    /// A HELD record (see `session::Confirmation::Held`) is an UNCONFIRMED IDENTITY, so the door says so by the contract's own word,
    /// `identity-unconfirmed`, counts it as not gone and keeps the record: it must never read as "no record" or as a success.
    /// The teardown decision still runs against a signaller that sends nothing, so a refusal the Python would make for the same record
    /// (a forged group) keeps the Python's own wording; only when the decision would have been to signal does the reason name the
    /// profile directory.
    fn refuse_held(&self, sid: &str, entry: &Value) -> Answer {
        let guard = HeldGuard { asked: std::cell::Cell::new(false) };
        let outcome = teardown(entry, self.procs, &guard, self.waits);
        let (state, reason) = if guard.asked.get() {
            let dir = entry.get("user_data_dir").and_then(Value::as_str).unwrap_or("");
            // which of the two reasons a record is held for: the directory (a fact about the disk, not about any process), else the
            // process's own command line, which did not name it
            let real = contain::contain_profile_dir(dir, &self.kind.tmp).is_ok_and(|t| contain::is_real_dir_owned_by_us(&t));
            let why = if real {
                format!("the process's own command line does not carry --user-data-dir={dir}")
            } else {
                format!("the recorded profile directory {dir} is not a real directory this user owns")
            };
            ("identity-unconfirmed".to_string(), format!("{why}, so iris cannot confirm this process is a browser it started and will not signal it"))
        } else {
            (outcome.state.word().to_string(), outcome.note.clone().unwrap_or_else(|| format!("teardown reported {}", outcome.state.word())))
        };
        let mut answer = Answer::of(&state, reason.clone());
        answer.note = Some(reason);
        answer.session = Some(sid.to_string());
        answer.holder = Some(holder_label(entry.get("holder")));
        // a gone state here would mean the process died since the read; the writer's own reap drops the record then, not this door
        answer
    }

    /// A HELD server record (see `servers::confirmation`): the teardown decision still runs against a signaller that sends nothing, so a
    /// refusal the Python would make for the same record (a forged group) keeps the Python's own wording; where the decision would have
    /// been to signal, the answer is `identity-unconfirmed` and says the process's own command line is not the recorded command.
    fn refuse_held_server(&self, entry: &Value) -> Answer {
        let held = self.held_server_outcome(entry);
        let mut answer = Answer::of(&held.state, held.reason);
        answer.note = held.note;
        answer
    }

    /// What a held server record answers, with everything the Python's own refusal of the same record carries (`pgid`, `exe`).
    fn held_server_outcome(&self, entry: &Value) -> HeldServer {
        let guard = HeldGuard { asked: std::cell::Cell::new(false) };
        let outcome = teardown(entry, self.procs, &guard, self.waits);
        if guard.asked.get() {
            let cmd = entry.get("cmd").and_then(Value::as_str).unwrap_or("");
            let why = format!(
                "the process's own command line is not `-c {cmd}`, the command iris recorded starting, so iris cannot confirm this process is a server it started and will not signal it"
            );
            return HeldServer { state: "identity-unconfirmed".to_string(), note: Some(why.clone()), reason: why, pgid: None, seen: Vec::new() };
        }
        // a refusal the Python makes for the same record anyway (a forged group): its own answer, in the shape `servers_stop` gives one
        HeldServer {
            state: outcome.state.word().to_string(),
            reason: format!("teardown reported {}", outcome.state.word()),
            note: outcome.note,
            pgid: outcome.pgid,
            seen: outcome.seen,
        }
    }

    /// `session.close_all(everyone=True)`: every recorded session, through `close_session`, so a refusal stays a refusal.
    pub fn close_all_everyone(&self) -> Vec<Answer> {
        let view = self.sessions().read();
        if unreadable(view.fallback) {
            return vec![self.unreadable_answer(None)];
        }
        // held records are recorded sessions too: `down` must see them, or it answers `closed` over a browser it refused to touch
        view.registry.listed().iter().map(|(sid, _)| self.close_session(sid)).collect()
    }

    /// `cli.cmd_down`'s aggregate for `--sessions`: the worst state seen, so "all gone" never hides one refusal among ten
    /// successes. Returns `(state, reason, sessions_closed)`.
    #[must_use]
    pub fn down_sessions_summary(results: &[Answer]) -> (String, String, usize) {
        let bad: Vec<&str> = results.iter().filter(|a| !a.is_gone()).map(|a| a.state.as_str()).collect();
        let state = bad.first().copied().unwrap_or("closed").to_string();
        let reason = if bad.is_empty() {
            format!("closed {} session(s)", results.len())
        } else {
            let mut distinct: Vec<&str> = bad.clone();
            distinct.sort_unstable();
            distinct.dedup();
            format!("{} of {} session(s) did not go down: {}", bad.len(), results.len(), distinct.join(", "))
        };
        (state, reason, results.len() - bad.len())
    }

    // -------------------------------------------------------------------------------------------------------------
    // servers
    // -------------------------------------------------------------------------------------------------------------

    /// `servers.stop(repo)` for a repo that is not remote: tear down EVERY record of the repo (the plain key and every side
    /// key), forget the ones that are gone, and let a refusal outrank a clean stop, because a refusal keeps its record.
    ///
    /// Not here: the remote-profile refusal (it comes off the profile, P8-32) and the check that the port is free after a
    /// clean stop (`survivors`, which asks the listeners, P8-32). A clean stop is therefore returned as it is, with
    /// `port-check-unavailable` in the reason, never as a claim about the port.
    pub fn servers_stop(&self, repo: &str) -> Answer {
        let kind = self.server_kind();
        let store = Store::new(&self.servers_file, &kind, self.procs);
        let view = store.read();
        let mut keys = servers::keys_of(&view.registry, repo);
        let mut held_keys = servers::held_keys_of(&view.registry, repo);
        if keys.is_empty() && held_keys.is_empty() && unreadable(view.fallback) {
            return Answer::of(
                "state-unreadable",
                format!(
                    "the server state file {} could not be read, so iris cannot say whether it started {} and will not guess. Run `iris doctor`.",
                    self.servers_file.display(),
                    str_repr(repo)
                ),
            );
        }
        if keys.is_empty() && held_keys.is_empty() {
            return Answer::of(
                "not-recorded",
                format!("iris has no record of starting {}; it will not go hunting for a process to kill", str_repr(repo)),
            );
        }
        keys.sort_by(|a, b| (a != repo, a).cmp(&(b != repo, b)));
        held_keys.sort_by(|a, b| (a != repo, a).cmp(&(b != repo, b)));
        let mut results: Vec<Answer> = Vec::new();
        for key in &keys {
            let Some(entry) = view.registry.get(key).cloned() else { continue };
            let out = teardown(&entry, self.procs, self.signals, self.waits);
            let mut answer =
                Answer::of(out.state.word(), format!("teardown reported {}", out.state.word()));
            answer.note = out.note.clone();
            if out.state.is_gone() {
                store.update(|data| servers::forget_key(data, key, &entry));
            }
            results.push(answer);
        }
        // A HELD server record names a live process by its true exe and start time that is not running the recorded command: never
        // signalled, never forgotten, answered `identity-unconfirmed` (see `servers::confirmation`)
        for key in &held_keys {
            let Some((_, entry)) = view.registry.held().iter().find(|(k, _)| k == key).cloned() else { continue };
            results.push(self.refuse_held_server(&entry));
        }
        if let Some(refused) = results.iter().find(|a| !a.is_gone()) {
            // A REFUSAL KEEPS ITS RECORD, and outranks a clean stop.
            return refused.clone();
        }
        let mut first = results.swap_remove(0);
        first.reason = format!("{} (port-check-unavailable: the listeners are not read in this build)", first.reason);
        first
    }

    /// Is any server of `repo` RECORDED (a record under its name or a side key of it, held or not)? A read only: nothing is signalled, dropped or rewritten. The
    /// remote-profile refusal asks it, so that it can say a server iris started is being left alone and not that "iris never started it".
    #[must_use]
    pub fn servers_recorded(&self, repo: &str) -> bool {
        let kind = self.server_kind();
        let store = Store::new(&self.servers_file, &kind, self.procs);
        let view = store.read();
        !servers::keys_of(&view.registry, repo).is_empty() || !servers::held_keys_of(&view.registry, repo).is_empty()
    }

    /// `servers.stop(repo)` in full, for a repo that is not remote: the SAME decision as [`Doors::servers_stop`] (every record of the repo,
    /// a refusal outranks a clean stop and keeps its record, a held record is never signalled), answered in the Python's own dict
    /// (`pid`, `kind`, `label`, `state`, then what a refusal adds, `repo`, `port`, `reason`) and ending, as the Python's does, in the
    /// listener check: after a clean stop `left_on(port)` names the pids still LISTENING on each recorded port, and any makes the answer
    /// `port-still-held` with `survivors`. `left_on` is only asked for a port that is a whole number in `1..=65535` (the state file is
    /// user-writable and this is the first code to do arithmetic with the port: `survivors` answers `[]` for anything else).
    ///
    /// `left_on` answers [`PortLook::Unreadable`] for a port whose listeners could not be READ (`lsof` absent, failed or killed at its bound): that is
    /// not "nobody holds it". The answer then keeps the state the teardown reached and adds `port_check: "unavailable"` and a `port-check-unavailable`
    /// sentence in the reason (the token [`Doors::servers_stop`] already used), and a clean stop is never worded as a claim about the port. It answers
    /// [`PortLook::HeldUnseen`] for a port `lsof` named nobody on while the kernel lists a listener (another user's process, a service, a container's):
    /// the same shape with `port_check: "held-unseen"` and a `port-check-held-unseen` sentence, because the port is held by something iris cannot name.
    ///
    /// The remote-profile refusal is the caller's: it comes off the profile and the shipped names, which this crate does not read.
    pub fn servers_stop_with(&self, repo: &str, left_on: &dyn Fn(i64) -> PortLook) -> Value {
        let kind = self.server_kind();
        let store = Store::new(&self.servers_file, &kind, self.procs);
        let view = store.read();
        let mut keys = servers::keys_of(&view.registry, repo);
        let mut held_keys = servers::held_keys_of(&view.registry, repo);
        let text = |s: &str| Value::Str(s.to_string());
        if keys.is_empty() && held_keys.is_empty() && unreadable(view.fallback) {
            return Value::Dict(vec![
                ("state".to_string(), text("state-unreadable")),
                ("repo".to_string(), text(repo)),
                ("port".to_string(), Value::Null),
                (
                    "reason".to_string(),
                    Value::Str(format!(
                        "the server state file {} could not be read, so iris cannot say whether it started {} and will not guess. Run `iris doctor`.",
                        self.servers_file.display(),
                        str_repr(repo)
                    )),
                ),
            ]);
        }
        if keys.is_empty() && held_keys.is_empty() {
            return Value::Dict(vec![
                ("state".to_string(), text("not-recorded")),
                ("repo".to_string(), text(repo)),
                ("port".to_string(), Value::Null),
                ("reason".to_string(), Value::Str(format!("iris has no record of starting {}; it will not go hunting for a process to kill", str_repr(repo)))),
            ]);
        }
        keys.sort_by(|a, b| (a != repo, a).cmp(&(b != repo, b)));
        held_keys.sort_by(|a, b| (a != repo, a).cmp(&(b != repo, b)));
        // (answer, gone, entry)
        let mut results: Vec<(Vec<(String, Value)>, bool, Value)> = Vec::new();
        let finish = |mut fields: Vec<(String, Value)>, entry: &Value| {
            fields.push(("repo".to_string(), Value::Str(repo.to_string())));
            fields.push(("port".to_string(), entry.get("port").cloned().unwrap_or(Value::Null)));
            fields
        };
        let head = |entry: &Value| {
            vec![
                ("pid".to_string(), entry.get("pid").cloned().unwrap_or(Value::Null)),
                ("kind".to_string(), text("server")),
                ("label".to_string(), entry.get("cmd").cloned().unwrap_or_else(|| Value::Str(String::new()))),
            ]
        };
        for key in &keys {
            let Some(entry) = view.registry.get(key).cloned() else { continue };
            let out = teardown(&entry, self.procs, self.signals, self.waits);
            let mut fields = head(&entry);
            fields.push(("state".to_string(), text(out.state.word())));
            if let Some(g) = &out.pgid {
                fields.push(("pgid".to_string(), g.clone()));
            }
            if let Some(n) = &out.note {
                fields.push(("note".to_string(), Value::Str(n.clone())));
            }
            fields.extend(out.seen.iter().cloned());
            let mut fields = finish(fields, &entry);
            fields.push(("reason".to_string(), Value::Str(format!("teardown reported {}", out.state.word()))));
            if out.state.is_gone() {
                store.update(|data| servers::forget_key(data, key, &entry));
            }
            results.push((fields, out.state.is_gone(), entry));
        }
        // A HELD server record names a live process by its true exe and start time that is not running the recorded command: never
        // signalled, never forgotten, answered `identity-unconfirmed` (see `servers::confirmation`)
        for key in &held_keys {
            let Some((_, entry)) = view.registry.held().iter().find(|(k, _)| k == key).cloned() else { continue };
            let a = self.held_server_outcome(&entry);
            let mut fields = head(&entry);
            fields.push(("state".to_string(), text(&a.state)));
            if let Some(g) = &a.pgid {
                fields.push(("pgid".to_string(), g.clone()));
            }
            if let Some(n) = &a.note {
                fields.push(("note".to_string(), Value::Str(n.clone())));
            }
            fields.extend(a.seen.iter().cloned());
            let mut fields = finish(fields, &entry);
            fields.push(("reason".to_string(), Value::Str(a.reason.clone())));
            let gone = matches!(a.state.as_str(), "terminated" | "killed" | "already-gone");
            results.push((fields, gone, entry));
        }
        if let Some((refused, _, _)) = results.iter().find(|(_, gone, _)| !gone) {
            // A REFUSAL KEEPS ITS RECORD, and outranks a clean stop.
            return Value::Dict(refused.clone());
        }
        let count = results.len();
        let mut ports: Vec<Value> = Vec::new();
        for (_, _, entry) in &results {
            if let Some(p) = entry.get("port").filter(|p| !matches!(p, Value::Null | Value::Bool(false) | Value::Int(0))) {
                if !ports.contains(p) {
                    ports.push(p.clone());
                }
            }
        }
        let mut first = results.swap_remove(0).0;
        let set = |fields: &mut Vec<(String, Value)>, k: &str, v: Value| match fields.iter_mut().find(|(name, _)| name == k) {
            Some(slot) => slot.1 = v,
            None => fields.push((k.to_string(), v)),
        };
        let reason_of = |fields: &[(String, Value)]| fields.iter().find(|(k, _)| k == "reason").and_then(|(_, v)| v.as_str()).unwrap_or("").to_string();
        if count > 1 {
            let reason = format!("{} (and stopped {} other recorded start(s) of {})", reason_of(&first), count - 1, repo);
            set(&mut first, "reason", Value::Str(reason));
        }
        let mut left: Vec<u32> = Vec::new();
        // the ports whose listeners could not be read: a port nobody looked at is not a port nobody holds
        let mut unread: Vec<i64> = Vec::new();
        // the ports `lsof` named nobody on and the kernel lists a listener on
        let mut unseen: Vec<i64> = Vec::new();
        for port in &ports {
            // `survivors(port)`: anything but a plain int in range is `[]`
            let Value::Int(n) = port else { continue };
            if !(1..65536).contains(n) {
                continue;
            }
            let pids = match left_on(*n) {
                PortLook::Read(pids) => pids,
                PortLook::Unreadable => {
                    unread.push(*n);
                    continue;
                }
                PortLook::HeldUnseen => {
                    unseen.push(*n);
                    continue;
                }
            };
            for pid in pids {
                if !left.contains(&pid) {
                    left.push(pid);
                }
            }
        }
        if !left.is_empty() {
            let gone_as = first.iter().find(|(k, _)| k == "state").and_then(|(_, v)| v.as_str()).unwrap_or("").to_string();
            let port_text = first.iter().find(|(k, _)| k == "port").and_then(|(_, v)| iris_verdict::numeric::py_repr(v)).unwrap_or_default();
            let pids = left.iter().map(u32::to_string).collect::<Vec<_>>().join(", ");
            set(&mut first, "state", text("port-still-held"));
            set(&mut first, "survivors", Value::List(left.iter().map(|p| Value::Int(i64::from(*p))).collect()));
            set(
                &mut first,
                "reason",
                Value::Str(format!(
                    "the recorded process group is gone ({gone_as}), and :{port_text} is STILL held by pid(s) {pids}. A child that leaves its process group outlives the signal AND the check, so `iris down` reporting success would be a claim about the group rather than about the port. iris never recorded these pids and will not hunt them: kill them yourself."
                )),
            );
        }
        // `unavailable` (a port nobody read) outranks `held-unseen` (a port read as held by something unnamed) in the field, and each says its own sentence
        if !unread.is_empty() || !unseen.is_empty() {
            set(&mut first, "port_check", text(if unread.is_empty() { "held-unseen" } else { "unavailable" }));
        }
        if left.is_empty() {
            if !unread.is_empty() {
                let shown = unread.iter().map(|p| format!(":{p}")).collect::<Vec<_>>().join(", ");
                let was = reason_of(&first);
                set(
                    &mut first,
                    "reason",
                    Value::Str(format!("{was} (port-check-unavailable: `lsof` could not be read, so whether anything still holds {shown} is not known; a child that left the recorded process group is not ruled out)")),
                );
            }
            if !unseen.is_empty() {
                let shown = unseen.iter().map(|p| format!(":{p}")).collect::<Vec<_>>().join(", ");
                let was = reason_of(&first);
                set(
                    &mut first,
                    "reason",
                    Value::Str(format!("{was} (port-check-held-unseen: {shown} is held by a process `lsof` could not name (another user's, a service or a container's), so iris cannot say it is clear; a child that left the recorded process group is not ruled out)")),
                );
            }
        }
        Value::Dict(first)
    }

    /// How many sessions the reaped view lists (what `iris sessions` counts): a held record is listed too, as the Python lists it.
    #[must_use]
    pub fn count(&self) -> usize {
        self.sessions().read().registry.listed().len()
    }
}
