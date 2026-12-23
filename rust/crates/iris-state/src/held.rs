//! What a process that HOLDS a session does to its record, and what a process that holds none does to a peer's: the rest of `iris/session.py` over
//! the registry (P8-34). Records, `touch`, the call lease, `end_call`, the hold loop's `seconds_left`, and the scope of a bulk close (`mine`, `_takeable`,
//! `close_scoped`).
//!
//! **A session is real only inside the process that holds its browser pipe (T-25).** Nothing here drives a browser: a record is cross-process visibility and
//! control, never a handle, and every function that needs to know about the HANDLE a process holds takes what it needs as a plain value (a deadline, a flag),
//! so the registry code stays independent of the browser code and a test can speak for a peer process (`Doors::as_pid`).
//!
//! The scope rules are the frozen Python's and the shared file's (C-5, I-12): `all` means MINE (this process's records, under the caller's `owner` tag), plus the
//! records whose holder was RECORDED and is gone; `--everyone` is estate-wide; a record with NO holder is a third state and is nobody's to collect; a named sid
//! is explicit and owner-blind. A Rust process and a Python process on one box read the same holder (`kind`, `pid`, `starttime`) and so each sees the other's
//! live session as a live peer's, which neither closes under `all` nor reaps before its deadline.

use iris_verdict::numeric::is_finite_number;
use iris_verdict::Value;

use crate::doors::{as_f64, unreadable, Answer, Doors};
use crate::identity::Procs;
use crate::session::{holder_is_dead, holder_is_me, recorded_owner, RecordedOwner};

/// `session.DEFAULT_TTL`: the idle TTL of the CLI.
pub const DEFAULT_TTL: f64 = 600.0;

/// `session.CALL_LEASE`: how long ONE tool call may hold a session's lease.
pub const CALL_LEASE: f64 = crate::doors::CALL_LEASE;

/// What `touch`, `end_call` and the lease tell a process to do to the handle it holds: the new in-memory deadline and whether the file is behind it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Moved {
    pub deadline: f64,
    pub unsaved: bool,
}

/// What a `touch` answered.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Touched {
    /// The new deadline, or `None`: the record is gone or another process's reaper has claimed it, and a verb must not drive that browser.
    pub deadline: Option<f64>,
    /// What to do to the handle this process holds (`None`: nothing, or no handle).
    pub handle: Option<Moved>,
}

/// What a bulk close did and what it left.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Scoped {
    pub results: Vec<Answer>,
    /// The records THIS process holds that an `all` by this owner left alone, as `(sid, holder)`: another process's session is not "left because of its tag", it
    /// was never in scope. Uncut; the caller bounds the list and keeps the count.
    pub skipped: Vec<(String, Option<Value>)>,
}

impl Doors<'_> {
    /// `session._takeable`: whether an `--all` from THIS process, as caller `owner`, may close a record with this holder. A holder that was RECORDED and is
    /// DEAD (nothing can drive that session from anywhere, so taking it interrupts nobody), or a holder that is THIS process whose recorded owner equals the
    /// caller's (`None == None`: an untagged `all` takes untagged sessions). No holder recorded is neither.
    #[must_use]
    pub fn takeable(&self, holder: Option<&Value>, owner: Option<&str>) -> bool {
        if holder_is_dead(holder, self.procs) {
            return true;
        }
        holder_is_me(holder, self.own_pid, self.procs)
            && match (recorded_owner(holder), owner) {
                (RecordedOwner::Untagged, None) => true,
                (RecordedOwner::Tag(t), Some(o)) => t == o,
                _ => false,
            }
    }

    /// `session.mine`: the sids this process may close without asking, in the listing's order.
    #[must_use]
    pub fn mine(&self, owner: Option<&str>) -> Vec<String> {
        self.sessions().read().registry.listed().into_iter().filter(|(_, rec)| self.takeable(rec.get("holder"), owner)).map(|(sid, _)| sid).collect()
    }

    /// `session.close_scoped`: tear down recorded sessions through `closer` (the one close path: a refusal stays a refusal) and say what was left.
    /// `everyone` takes every record and ignores the tag; otherwise the scope is [`Doors::mine`]. A view iris cannot believe is ONE `state-unreadable` row,
    /// never a clean empty list.
    #[must_use]
    pub fn close_scoped(&self, everyone: bool, owner: Option<&str>, closer: &dyn Fn(&str) -> Answer) -> Scoped {
        let view = self.sessions().read();
        if unreadable(view.fallback) {
            return Scoped { results: vec![self.unreadable_answer(None)], skipped: Vec::new() };
        }
        let listed = view.registry.listed();
        if everyone {
            return Scoped { results: listed.iter().map(|(sid, _)| closer(sid)).collect(), skipped: Vec::new() };
        }
        let sids: Vec<&String> = listed.iter().filter(|(_, rec)| self.takeable(rec.get("holder"), owner)).map(|(sid, _)| sid).collect();
        let skipped = listed
            .iter()
            .filter(|(_, rec)| {
                let holder = rec.get("holder");
                holder_is_me(holder, self.own_pid, self.procs)
                    && match (recorded_owner(holder), owner) {
                        (RecordedOwner::Untagged, None) => false,
                        (RecordedOwner::Tag(t), Some(o)) => t != o,
                        _ => true,
                    }
            })
            .map(|(sid, rec)| (sid.clone(), rec.get("holder").cloned()))
            .collect();
        Scoped { results: sids.iter().map(|sid| closer(sid)).collect(), skipped }
    }

    /// `session._record`: persist a session record. `true` only when the write actually landed.
    pub fn record(&self, sid: &str, entry: Value) -> bool {
        self.sessions().update(|data| data.insert(sid, entry)).persisted
    }

    /// `session._forget`: drop a record (the writer's reap runs first and releases what a dead one held).
    pub fn forget(&self, sid: &str) {
        self.sessions().update(|data| {
            data.remove(sid);
        });
    }

    /// `session.touch`: push a session's idle deadline out. Wall clock, because the deadline is compared across processes. `handle_ttl` is the idle TTL of the
    /// handle this process holds on `sid` (`None`: it holds none).
    ///
    /// `None` for the deadline means the record is gone or claimed for reaping. It is NOT said for a touch that could not be WRITTEN, nor for a fallback view
    /// with a live handle: the in-memory deadline moves instead and the flag says the file is behind (P6-15), and the handle is never dropped here.
    pub fn touch(&self, sid: &str, ttl: Option<f64>, handle_ttl: Option<f64>) -> Touched {
        let store = self.sessions();
        let view = store.read();
        if ttl.is_some_and(|t| !t.is_finite()) {
            // a NaN deadline compares False against everything, so one bad --ttl would make a session unreapable for the life of its holder
            return Touched { deadline: None, handle: None };
        }
        let Some(entry) = view.registry.get_listed(sid) else {
            if let (Some(live_ttl), false) = (handle_ttl, view.persisted) {
                // A FALLBACK VIEW'S SILENCE IS "COULD NOT TELL", NOT "GONE" (P6-15): the in-memory deadline moves and the flag says the file is behind
                let span = ttl.unwrap_or(live_ttl);
                let span = if span.is_finite() { span } else { DEFAULT_TTL };
                let deadline = (self.now)() + span;
                return Touched { deadline: Some(deadline), handle: Some(Moved { deadline, unsaved: true }) };
            }
            return Touched { deadline: None, handle: None };
        };
        let span = ttl.unwrap_or_else(|| entry.get("ttl").filter(|t| is_finite_number(t)).and_then(as_f64).unwrap_or(DEFAULT_TTL));
        let new_deadline = (self.now)() + span;
        let mut found = false;
        let res = store.update(|data| {
            if let Some(rec) = data.get_listed_mut(sid) {
                // never bump a session the reaper has already claimed: that claim was made under this same lock
                if !rec.get("reaping").is_some_and(crate::session::truthy) {
                    rec.insert("deadline", Value::Float(new_deadline));
                    if let Some(t) = ttl {
                        rec.insert("ttl", Value::Float(t));
                    }
                    found = true;
                }
            }
        });
        if !res.persisted {
            // NOT "reaped": `found` is empty for a reason that says nothing about this session. The in-memory deadline moves, the file's does not, and the holder's
            // own reaper repairs the file from it when the directory recovers
            return Touched { deadline: Some(new_deadline), handle: handle_ttl.map(|_| Moved { deadline: new_deadline, unsaved: true }) };
        }
        if !found {
            // reaped between the read and the update, or claimed right now: reporting a shiny new deadline would tell the caller it has time on a browser that is dying
            return Touched { deadline: None, handle: None };
        }
        Touched { deadline: Some(new_deadline), handle: handle_ttl.map(|_| Moved { deadline: new_deadline, unsaved: false }) }
    }

    /// `session.lease`: take the CALL LEASE on a session THIS process holds. `true` only when it landed. Only the opener may take it (the holder must be this
    /// process), never on a record already claimed for reaping. A `false` leaves the call to run unprotected.
    #[must_use]
    pub fn lease(&self, sid: &str) -> bool {
        let mut won = false;
        let res = self.sessions().update(|data| {
            let until = (self.now)() + CALL_LEASE;
            if let Some(rec) = data.get_listed_mut(sid) {
                if !rec.get("reaping").is_some_and(crate::session::truthy) && holder_is_me(rec.get("holder"), self.own_pid, self.procs) {
                    let holder = rec.get("holder").cloned().unwrap_or(Value::Null);
                    rec.insert("lease", Value::dict(vec![("until".to_string(), Value::Float(until)), ("holder".to_string(), holder)]));
                    won = true;
                }
            }
        });
        res.persisted && won
    }

    /// `session.end_call`: a call on `sid` is over, so drop its lease and start the idle window from NOW, in one write. Never shortens a deadline, never
    /// touches the deadline of a record already claimed. Returns the new deadline (`None`: there is none to report) and what to do to this process's handle.
    #[must_use]
    pub fn end_call(&self, sid: &str, holds_handle: bool) -> (Option<f64>, Option<Moved>) {
        let now = (self.now)();
        let mut out: Option<f64> = None;
        let res = self.sessions().update(|data| {
            let Some(rec) = data.get_listed_mut(sid) else { return };
            rec.remove("lease");
            let ttl = rec.get("ttl").filter(|t| is_finite_number(t)).and_then(as_f64);
            let Some(ttl) = ttl else { return };
            if rec.get("reaping").is_some_and(crate::session::truthy) {
                return;
            }
            let current = rec.get("deadline").filter(|d| is_finite_number(d)).and_then(as_f64).unwrap_or(0.0);
            let next = (now + ttl).max(current);
            rec.insert("deadline", Value::Float(next));
            out = Some(next);
        });
        // A write that never landed leaves the file behind this process's own handle: the same state `touch` records, repaired the same way by the holder's reaper
        let moved = if holds_handle { out.map(|deadline| Moved { deadline, unsaved: !res.persisted }) } else { None };
        (out, moved)
    }

    /// `session.seconds_left`: seconds until a session this process holds is due, or `None` if it is really gone. The hold loop's question. A fallback view
    /// cannot say the session is gone, so the answer then is this process's own handle and its in-memory deadline, and `None` only when there is neither.
    #[must_use]
    pub fn seconds_left(&self, sid: &str, handle_deadline: Option<f64>) -> Option<f64> {
        let view = self.sessions().read();
        if let Some(entry) = view.registry.get_listed(sid) {
            let deadline = entry.get("deadline").filter(|d| is_finite_number(d)).and_then(as_f64).unwrap_or(0.0);
            return Some(deadline - (self.now)());
        }
        match (view.persisted, handle_deadline) {
            (false, Some(d)) => Some(d - (self.now)()),
            _ => None,
        }
    }

    /// Does this process hold a record of this sid, as a HOLDER (`procs.holder_is_me`)? The count the per-holder cap reads.
    #[must_use]
    pub fn held_here(&self) -> Vec<(String, Value)> {
        self.sessions().read().registry.listed().into_iter().filter(|(_, rec)| holder_is_me(rec.get("holder"), self.own_pid, self.procs)).collect()
    }

    /// Whether a view could be believed at all, for the cap and the record step: `Ok(())`, or the fallback word of a file that exists and cannot be read.
    #[must_use]
    pub fn unreadable_view(&self) -> Option<crate::registry::Fallback> {
        let view = self.sessions().read();
        if unreadable(view.fallback) { view.fallback } else { None }
    }

    /// The procs this Doors reads.
    #[must_use]
    pub fn procs(&self) -> &dyn Procs {
        self.procs
    }
}
