//! The record half of `iris/session.py` and the holder half of `iris/procs.py`: what a session record is, when it is still
//! positively the browser iris spawned, who holds it, and what a drop releases.
//!
//! A state file is user-writable by anything running as this user, so without these rules a hand-edited record could point iris
//! at any pid on the box and any directory on the disk. [`confirmed`] is the Python's `session._confirmed`, claim for claim,
//! and the drop it feeds releases a profile directory only through the containment tokens of [`crate::contain`].

use std::cell::RefCell;

use iris_verdict::numeric::is_finite_number;
use iris_verdict::Value;

use crate::contain::{self, ArtifactsRoot, ContainedProfileDir, Refusal, Removal, TempRoot};
use crate::identity::{Procs, PID_MAX};
use crate::partials;
pub use crate::registry::Confirmation;
use crate::registry::Kind;

/// The key set every recorded session carries (`session.ENTRY_KEYS`).
pub const ENTRY_KEYS: [&str; 11] =
    ["pid", "pgid", "exe", "starttime", "url", "user_data_dir", "artifact_dir", "opened_at", "deadline", "ttl", "holder"];

/// The only binary iris will ever signal on a session record's say-so (`session._SHELL_BASENAME`).
pub const SHELL_BASENAME: &str = "chrome-headless-shell";

/// A recorded pid as a number iris may read further: a whole number in `1..=PID_MAX`. A bool, a float, a string, a number out of
/// the C `pid_t` range and `null` are not pids (a `true` would be pid 1 to the Python's `isinstance(True, int)`).
#[must_use]
pub fn pid_of(value: Option<&Value>) -> Option<u32> {
    match value? {
        Value::Int(n) if (1..=PID_MAX).contains(n) => u32::try_from(*n).ok(),
        _ => None,
    }
}

/// Python's `recorded == actual` for a recorded start time against the number read from `/proc`: an int equals an int, and a
/// float equals the int it is exactly (`123.0 == 123`). Anything else (a string, a bool, a list, a number too big) never does.
#[must_use]
pub fn starttime_equals(recorded: &Value, actual: u64) -> bool {
    match recorded {
        Value::Int(n) => i128::from(*n) == i128::from(actual),
        Value::Float(f) => f.is_finite() && f.fract() == 0.0 && f.abs() < 9.0e18 && *f as i128 == i128::from(actual),
        _ => false,
    }
}

/// `session._contained_profile_dir` for a record's field: a string that [`contain::contain_profile_dir`] accepts.
#[must_use]
pub fn contained_profile_dir(field: Option<&Value>, tmp: &TempRoot) -> Option<ContainedProfileDir> {
    contain::contain_profile_dir(field?.as_str()?, tmp).ok()
}

/// `session._confirmed`: is this recorded pid still positively the browser iris spawned?
///
/// 1. the pid is a positive whole number inside the C range, before any check that touches the process;
/// 2. the RECORDED exe is the chrome shell by basename (not by the installed path: a new build must not stop confirming every
///    live session, and a record that stops confirming is dropped, which orphans its browser);
/// 3. the recorded `user_data_dir` is one IRIS made (the containment a delete applies), because other tooling on this box runs
///    `chrome-headless-shell` too and the profile directory is what tells them apart;
/// 4. `deadline` and `ttl` are finite numbers (the only fields anything does arithmetic on);
/// 5. the start time is recorded;
/// 6. the process is alive, and its exe AND start time both equal the recorded ones.
#[must_use]
pub fn confirmed(record: &Value, tmp: &TempRoot, procs: &dyn Procs) -> bool {
    confirmation(record, tmp, procs) == Confirmation::Ours
}

/// `session._confirmed` in three answers, decided from ONE observation of the process (P8-18):
///
/// * [`Confirmation::NotOurs`] when a claim the Python also makes fails (it drops the record);
/// * [`Confirmation::Held`] when every one of those holds (the Python CONFIRMS and signals) but iris cannot prove the process is a
///   browser it started: the contained profile directory is not a real directory this uid owns (a forged text record, or a stale one
///   whose directory was removed), or the process's OWN command line does not carry `--user-data-dir=<that directory>`;
/// * [`Confirmation::Ours`] otherwise.
///
/// **The command line is the answer to the same-uid forger who also makes the directory** (P8-17 security audit, MED-1): the
/// directory check stops a forged text record, but a record naming a stranger's `chrome-headless-shell` (true exe, true start time)
/// plus a directory the forger made passed it. The stranger's own command line names ITS profile directory, not that one. This is a
/// check of the ONE recorded pid, read in the same bracketed observation as its exe and start time, never a search by command line.
/// Measured with the real browser: its command line is rewritten into one space-joined string ending in a NUL, so the match is a
/// delimited substring ([`iris_proc::snapshot::cmdline_names_user_data_dir`]); the decision and its limits are
/// `docs/gotchas/sessions-processes-state.md#51`.
/// Does `pid`, or a member of the process group it leads, carry the app instance's folder? The app's own main process may not: Electron writes its process
/// title over its environment block. Its renderers do, in its group. No stranger's group can, the folder's name being this run's own, and neither can the
/// group of a shell or a server the app descends from, since iris starts the app in a group of its own.
fn leads_a_carrier(pid: u32, dir: &str, procs: &dyn Procs) -> bool {
    iris_proc::marked::names(pid, dir) || iris_proc::marked::naming(dir).into_iter().any(|c| procs.getpgid(c) == Some(pid))
}

#[must_use]
pub fn confirmation(record: &Value, tmp: &TempRoot, procs: &dyn Procs) -> Confirmation {
    let Some(pid) = pid_of(record.get("pid")) else { return Confirmation::NotOurs };
    let Some(exe) = record.get("exe").and_then(Value::as_str) else { return Confirmation::NotOurs };
    // AN APP iris launched (an app profile's session) runs whatever binary the profile names: its directory is the throwaway instance's folder, and the
    // process must CARRY that folder, whose name is random and this run's own. `release` never removes such a folder (it is not a profile directory): the
    // instance's own teardown does, after it ended every process of it
    let app = record.get("user_data_dir").and_then(Value::as_str).filter(|dir| contain::is_app_instance_dir(dir, tmp));
    if app.is_none() && iris_os::path::file_name(exe) != SHELL_BASENAME {
        return Confirmation::NotOurs;
    }
    let profile = contained_profile_dir(record.get("user_data_dir"), tmp);
    if app.is_none() && profile.is_none() {
        return Confirmation::NotOurs;
    }
    let finite = |key: &str| record.get(key).is_some_and(is_finite_number);
    if !finite("deadline") || !finite("ttl") {
        return Confirmation::NotOurs;
    }
    let Some(recorded_start) = record.get("starttime").filter(|v| !matches!(v, Value::Null)) else { return Confirmation::NotOurs };
    // ONE observation: alive, exe, start time and command line of the process that has this number now, as one process or nothing
    let Some(seen) = procs.observe(pid).filter(|o| o.running) else { return Confirmation::NotOurs };
    let same_process = seen.exe.as_deref() == Some(exe) && seen.starttime.is_some_and(|actual| starttime_equals(recorded_start, actual));
    if !same_process {
        return Confirmation::NotOurs;
    }
    // what the process was LAUNCHED with is the string iris recorded: the record's own text, not its normalisation
    if let Some(dir) = app {
        return if contain::is_real_app_dir_owned_by_us(dir) && leads_a_carrier(pid, dir, procs) { Confirmation::Ours } else { Confirmation::Held };
    }
    let named_by_the_process = record.get("user_data_dir").and_then(Value::as_str).is_some_and(|dir| seen.names_user_data_dir(dir));
    if profile.is_some_and(|p| contain::is_real_dir_owned_by_us(&p)) && named_by_the_process { Confirmation::Ours } else { Confirmation::Held }
}

/// What a reap released for one dropped record, for a caller that reports (and a test that checks).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Released {
    pub key: String,
    /// The profile directory: removed or kept, or why it was not contained and so never touched.
    pub profile: Result<Removal, Refusal>,
    /// The artifact directory: whether an EMPTY one was removed, or why it was not contained.
    pub artifact: Result<bool, Refusal>,
}

/// The sessions registry's kind: confirmation by [`confirmed`], and a drop that releases the profile directory and an empty
/// artifact directory (`session._on_reap`; the staged upload copies go too, P8-38).
pub struct SessionKind<'a> {
    pub procs: &'a dyn Procs,
    pub tmp: TempRoot,
    pub artifacts: ArtifactsRoot,
    released: RefCell<Vec<Released>>,
}

impl<'a> SessionKind<'a> {
    #[must_use]
    pub fn new(procs: &'a dyn Procs, tmp: TempRoot, artifacts: ArtifactsRoot) -> SessionKind<'a> {
        SessionKind { procs, tmp, artifacts, released: RefCell::new(Vec::new()) }
    }

    /// Everything released so far, in order.
    #[must_use]
    pub fn released(&self) -> Vec<Released> {
        self.released.borrow().clone()
    }
}

impl Kind for SessionKind<'_> {
    fn name(&self) -> &'static str {
        "sessions"
    }

    fn judge(&self, record: &Value) -> Confirmation {
        confirmation(record, &self.tmp, self.procs)
    }

    fn confirm(&self, record: &Value) -> bool {
        self.judge(record) == Confirmation::Ours
    }

    fn hold(&self, record: &Value) -> bool {
        self.judge(record) == Confirmation::Held
    }

    fn release(&self, key: &str, record: &Value, live: &[&Value]) {
        let profile = match record.get("user_data_dir").and_then(Value::as_str) {
            None => Err(Refusal::NotAPath),
            Some(raw) => contain::contain_profile_dir(raw, &self.tmp).and_then(|token| {
                // A dropped record may not delete a directory a record that STAYS stands on (audit LOW-4: a forged dead record
                // naming a live session's profile directory emptied it on a listing). The Python deletes it.
                let in_use = live.iter().any(|r| contained_profile_dir(r.get("user_data_dir"), &self.tmp).is_some_and(|t| t.as_str() == token.as_str()));
                if in_use { Err(Refusal::InUse) } else { Ok(contain::remove_profile_dir(&token)) }
            }),
        };
        let artifact = match record.get("artifact_dir").and_then(Value::as_str) {
            None => Err(Refusal::NotAPath),
            Some(raw) => contain::contain_artifact_dir(key, raw, &self.artifacts).map(|token| {
                // `_discard_partial_downloads`: what Chrome was writing into a downloads session's directory and nobody adopted, by the exact GUIDs a close in this
                // process handed over or, with no tracker to ask, by Chrome's temp shape; then the directory when it is empty, so the one above it can go
                let guids = partials::take_unadopted(key);
                let _ = partials::discard_unadopted(token.as_str(), guids.as_deref());
                let _ = partials::remove_empty_downloads_dir(token.as_str());
                // `_discard_staged_uploads`: a session that is gone leaves no staged copy of an uploaded file behind, whatever else its artifact directory keeps (P8-38)
                let _ = partials::discard_staging(token.as_str());
                contain::remove_empty_artifact_dir(&token)
            }),
        };
        self.released.borrow_mut().push(Released { key: key.to_string(), profile, artifact });
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// session ids
// ---------------------------------------------------------------------------------------------------------------------

/// The longest session id a caller may NAME (`session.SID_MAX`).
pub const SID_MAX: usize = 24;

/// `session.validate_sid`: `None` when `sid` is shaped like one iris mints (`s` and digits, at most [`SID_MAX`] long).
#[must_use]
pub fn sid_is_valid(sid: &str) -> bool {
    sid.chars().count() <= SID_MAX && contain::is_minted_sid(sid)
}

// ---------------------------------------------------------------------------------------------------------------------
// holders and owners
// ---------------------------------------------------------------------------------------------------------------------

/// The most characters an owner tag may have (`session.OWNER_MAX`).
pub const OWNER_MAX: usize = 64;

/// `session._OWNER_RE`: a leading letter, digit or `_`, then up to 63 of those or `.` or `-`, the whole string.
#[must_use]
pub fn owner_is_valid(owner: &str) -> bool {
    let mut chars = owner.chars();
    let lead = |c: char| c.is_ascii_alphanumeric() || c == '_';
    chars.next().is_some_and(lead) && {
        let rest: Vec<char> = chars.collect();
        rest.len() < OWNER_MAX && rest.iter().all(|&c| lead(c) || c == '.' || c == '-')
    }
}

/// What a record's holder says about whose it is (`session.recorded_owner`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordedOwner {
    /// No tag.
    Untagged,
    /// A valid tag.
    Tag(String),
    /// A tag that is not valid: equal to NOTHING, itself included, so no caller may take it (a wrong "leave it" costs a
    /// browser the TTL still collects, a wrong "take it" closes a sibling's).
    Unreadable,
}

#[must_use]
pub fn recorded_owner(holder: Option<&Value>) -> RecordedOwner {
    let Some(h @ Value::Dict(_)) = holder else { return RecordedOwner::Untagged };
    match h.get("owner") {
        None => RecordedOwner::Untagged,
        Some(Value::Str(s)) if owner_is_valid(s) => RecordedOwner::Tag(s.clone()),
        Some(_) => RecordedOwner::Unreadable,
    }
}

/// Python truthiness of a JSON value, for `holder.get("kind") or "process"`.
pub(crate) fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Int(n) => *n != 0,
        Value::BigInt(_) => true,
        Value::Float(f) => *f != 0.0,
        Value::Str(s) => !s.is_empty(),
        Value::List(l) => !l.is_empty(),
        Value::Dict(d) => !d.is_empty(),
    }
}

/// `str(value)` of a JSON value, as a `%s` formats it.
fn py_str(v: &Value) -> String {
    match v {
        Value::Str(s) => s.clone(),
        other => iris_verdict::numeric::py_repr(other).unwrap_or_default(),
    }
}

/// Python's `a == b` for two JSON values: dicts compare without regard to order, and an int, a float and a bool compare as the
/// numbers they are (`1 == 1.0 == True`). A number too big for an `i64` equals only the same digits.
#[must_use]
pub fn py_eq(a: &Value, b: &Value) -> bool {
    fn num(v: &Value) -> Option<f64> {
        match v {
            Value::Int(n) => Some(*n as f64),
            Value::Float(f) => Some(*f),
            Value::Bool(b) => Some(f64::from(u8::from(*b))),
            _ => None,
        }
    }
    match (a, b) {
        (Value::Dict(x), Value::Dict(y)) => x.len() == y.len() && x.iter().all(|(k, v)| y.iter().any(|(k2, v2)| k == k2 && py_eq(v, v2))),
        (Value::List(x), Value::List(y)) => x.len() == y.len() && x.iter().zip(y).all(|(p, q)| py_eq(p, q)),
        (Value::Int(x), Value::Int(y)) => x == y,
        (Value::Int(x), Value::Float(y)) | (Value::Float(y), Value::Int(x)) => y.fract() == 0.0 && y.abs() < 9.0e18 && *y as i64 == *x,
        _ => match (num(a), num(b)) {
            (Some(x), Some(y)) => x == y,
            _ => a == b,
        },
    }
}

/// `procs._holder_pid`: the pid a holder record names, or `None` when it does not name a usable one.
#[must_use]
pub fn holder_pid(holder: Option<&Value>) -> Option<u32> {
    match holder? {
        h @ Value::Dict(_) => pid_of(h.get("pid")),
        _ => None,
    }
}

/// `procs.holder_is_me`: is this record held by THIS process (`own_pid`)? False for anything unreadable or malformed: a wrong
/// True hands someone else's live browser to a caller who asked only for its own.
#[must_use]
pub fn holder_is_me(holder: Option<&Value>, own_pid: u32, procs: &dyn Procs) -> bool {
    let Some(pid) = holder_pid(holder) else { return false };
    if pid != own_pid {
        return false;
    }
    let Some(mine) = procs.starttime_of(pid) else { return false };
    holder.and_then(|h| h.get("starttime")).is_some_and(|rec| starttime_equals(rec, mine))
}

/// `procs.holder_is_live`: is the process that opened this record still running? A record with NO holder is not live and not
/// dead (see [`holder_is_dead`]). An alive pid whose start time cannot be compared is called LIVE, so a bulk close leaves it.
#[must_use]
pub fn holder_is_live(holder: Option<&Value>, procs: &dyn Procs) -> bool {
    let Some(pid) = holder_pid(holder) else { return false };
    if !procs.is_alive(pid) {
        return false;
    }
    let recorded = holder.and_then(|h| h.get("starttime")).filter(|v| !matches!(v, Value::Null));
    match (procs.starttime_of(pid), recorded) {
        (Some(now), Some(rec)) => starttime_equals(rec, now),
        _ => true,
    }
}

/// `procs.holder_is_dead`: was a holder RECORDED, and is that process gone? Deliberately not `!holder_is_live`: "no holder
/// recorded" says nothing about whether a live process is driving the record, so it is a THIRD state and nobody's to collect.
#[must_use]
pub fn holder_is_dead(holder: Option<&Value>, procs: &dyn Procs) -> bool {
    holder_pid(holder).is_some() && !holder_is_live(holder, procs)
}

/// `procs.holder_label`: a holder in one phrase.
#[must_use]
pub fn holder_label(holder: Option<&Value>) -> String {
    let Some(pid) = holder_pid(holder) else { return "no recorded holder".to_string() };
    let kind = holder.and_then(|h| h.get("kind")).filter(|k| truthy(k)).map_or_else(|| "process".to_string(), py_str);
    format!("{kind} pid {pid}")
}

/// `procs.self_holder`: who THIS process is, in the shape that goes into a record.
#[must_use]
pub fn self_holder(kind: &str, own_pid: u32, procs: &dyn Procs) -> Value {
    Value::dict(vec![
        ("kind".to_string(), Value::Str(kind.to_string())),
        ("pid".to_string(), Value::Int(i64::from(own_pid))),
        ("starttime".to_string(), procs.starttime_of(own_pid).and_then(|s| i64::try_from(s).ok()).map_or(Value::Null, Value::Int)),
    ])
}

// ---------------------------------------------------------------------------------------------------------------------
// the record an open writes
// ---------------------------------------------------------------------------------------------------------------------

/// What an open knows about a session it is about to record (`session._entry_for`'s arguments).
#[derive(Clone, Debug)]
pub struct NewEntry<'a> {
    /// The browser's pid; the session id is `s<pid>` and the group is the pid (iris starts every browser as the leader of its own session).
    pub pid: u32,
    pub url: &'a str,
    pub user_data_dir: &'a str,
    pub artifact_dir: &'a str,
    pub opened_at: f64,
    pub ttl: f64,
    pub blackhole: bool,
    /// The caller's cooperation tag. Only a TAGGED record carries the key, so an untagged one is byte-identical to the old shape.
    pub owner: Option<&'a str>,
    /// The per-call allowlist plus a profile file's (reporting only), and which of them a file declared.
    pub allow_hosts: &'a [String],
    pub file_hosts: &'a [String],
    pub device: Option<&'a str>,
    /// What this process IS (`procs.declare_holder_kind`): `cli`, or `iris mcp` for the server (`iris_ritual::sessions::HOLDER_MCP`).
    pub holder_kind: &'a str,
}

/// `session._entry_for`: the record of a session, with the Python's keys in the Python's order so the two implementations' files read alike. The exe and the
/// start time are read from `/proc` at the moment of the write, because the identity cannot be reconstructed later; either unreadable is a `null` that the
/// record's own `confirmed` refuses (the opener answers `refused:unconfirmable` and closes the browser).
#[must_use]
pub fn new_entry(e: &NewEntry<'_>, own_pid: u32, procs: &dyn Procs) -> Value {
    let mut holder = self_holder(e.holder_kind, own_pid, procs);
    if let Some(owner) = e.owner {
        holder.insert("owner", Value::Str(owner.to_string()));
    }
    let mut entry = Value::dict(vec![
        ("pid".to_string(), Value::Int(i64::from(e.pid))),
        ("pgid".to_string(), Value::Int(i64::from(e.pid))),
        ("exe".to_string(), procs.exe_of(e.pid).map_or(Value::Null, Value::Str)),
        ("starttime".to_string(), procs.starttime_of(e.pid).and_then(|s| i64::try_from(s).ok()).map_or(Value::Null, Value::Int)),
        // the registry is a file: a password in the url is masked out of it (nothing navigates from the record)
        ("url".to_string(), Value::Str(iris_verdict::userinfo::mask_url(e.url))),
        ("user_data_dir".to_string(), Value::Str(e.user_data_dir.to_string())),
        ("artifact_dir".to_string(), Value::Str(e.artifact_dir.to_string())),
        ("opened_at".to_string(), Value::Float(e.opened_at)),
        ("deadline".to_string(), Value::Float(e.opened_at + e.ttl)),
        ("ttl".to_string(), Value::Float(e.ttl)),
        ("blackhole".to_string(), Value::Bool(e.blackhole)),
        ("holder".to_string(), holder),
    ]);
    if !e.allow_hosts.is_empty() {
        // only when there is one, so a default record stays byte-identical to before the key existed
        entry.insert("allow_hosts", Value::List(e.allow_hosts.iter().cloned().map(Value::Str).collect()));
        if !e.file_hosts.is_empty() {
            entry.insert("file_allow_hosts", Value::List(e.file_hosts.iter().cloned().map(Value::Str).collect()));
        }
    }
    if let Some(d) = e.device {
        entry.insert("device", Value::Str(d.to_string()));
    }
    entry
}
