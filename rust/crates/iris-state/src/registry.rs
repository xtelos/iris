//! The persisted registry: one JSON file of records of ONE kind under a boot id, shared with the frozen Python (C-5).
//!
//! This is `iris/registry.py`'s `Store`, rule for rule. Nothing here trusts what it reads: a state file outlives reboots and
//! can be hand-edited or truncated, so a record whose identity cannot be positively re-confirmed is DROPPED and never acted
//! on, and a file that cannot be taken as the truth is never reaped from, written over or deleted from.
//!
//! The version field (P8-13, C-5, C-29). A file carries a top-level whole number `version` beside `boot_id`. One with no
//! field is the format before it and reads exactly as it always did; a NEW file (blank, missing or a previous boot's) is
//! written with [`VERSION`], and a file that has one KEEPS its own number through every write. A whole number above
//! [`VERSION`] is `unsupported-version`: refused by name, never written over, reaped from or deleted from. A field that is
//! not a whole number of one or more is `corrupt`. The version is judged BEFORE `boot_id`, because a newer format may have
//! moved it. **A write rebuilds the file from `boot_id`, `version` and the records alone, as `Store.reap` does, so any other
//! top-level key is dropped by both implementations** (an older Python also drops `version`, which is why a Rust writer needs
//! the box's Python to be post-P8-13: the tests run both).

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use iris_verdict::Value;

use crate::identity::Procs;
use crate::json::{self, ParseError};
use crate::lock::{Lock, LockError};

/// The format version this implementation writes and understands (`registry.VERSION`).
pub const VERSION: i64 = 1;

/// Why a file is not a registry this boot can use. The words are the Python's, and a door's answer names them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fallback {
    /// Nothing at that path (or a file where a directory belongs).
    Missing,
    /// It exists and could not be opened or read.
    Unreadable,
    /// Not JSON, not an object, the wrong shape, or a version field that is not a whole number of one or more.
    Corrupt,
    /// A format newer than [`VERSION`]: never written over, reaped from or deleted from.
    UnsupportedVersion,
    /// A previous boot's file, discarded whole (a start time is ticks since boot, so across a reboot it means nothing).
    StaleBoot,
    /// Rust only: the lock sidecar is a symlink, so nothing may be locked or written (the Python truncates through the link).
    /// Never produced by a read.
    UnsafeLock,
}

impl Fallback {
    /// The word as `registry.py` spells it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Fallback::Missing => "missing",
            Fallback::Unreadable => "unreadable",
            Fallback::Corrupt => "corrupt",
            Fallback::UnsupportedVersion => "unsupported-version",
            Fallback::StaleBoot => "stale-boot",
            Fallback::UnsafeLock => "unsafe-lock",
        }
    }

    /// A file iris cannot take as the truth and will never write over (`update`'s `refused`). `Missing` is seeded and
    /// `StaleBoot` replaced; these three are left exactly as they are.
    #[must_use]
    pub fn refuses_writes(self) -> bool {
        matches!(self, Fallback::Corrupt | Fallback::Unreadable | Fallback::UnsupportedVersion | Fallback::UnsafeLock)
    }
}

/// What iris makes of a record, decided ONCE from one reading of the process it names (P8-18: `confirm` and `hold` used to be two
/// questions that each read `/proc`, so a profile directory that appeared between them changed the answer mid-decision).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confirmation {
    /// Positively the process iris recorded: in the view, claimable, signalled by a teardown.
    Ours,
    /// Not provably iris's: dropped by a writer, exactly as the Python drops it.
    NotOurs,
    /// Every claim the Python makes holds (so the Python CONFIRMS it, and signals the process) but iris cannot prove the process is
    /// the browser it started: its profile directory is not a real directory this uid owns, or the process's own command line does
    /// not name that directory (`session::confirmation`). It is HELD: never in a view anything signals from, never signalled, never
    /// released, and NOT dropped from the file; every door that reaches it answers `identity-unconfirmed` (not gone, non-zero exit).
    /// The Rust is stricter than the Python here, in the safe direction: it declines to signal where the Python would.
    Held,
}

/// What a kind of record needs from the store: how to judge one, and what to release when one is dropped.
pub trait Kind {
    /// The key the records sit under: `"sessions"` or `"servers"`.
    fn name(&self) -> &'static str;
    /// Is this record still positively the process iris recorded?
    fn confirm(&self, record: &Value) -> bool;
    /// A record that does NOT confirm but must not be dropped either: it stays in the file, out of every view, and is never
    /// released (see [`Confirmation::Held`]).
    fn hold(&self, _record: &Value) -> bool {
        false
    }
    /// What this record is. THE STORE ASKS ONLY THIS, once per record, so the process behind it is read once per decision. A kind
    /// that reads a process or a directory overrides it (and implements `confirm` and `hold` as this answer asked yes or no); the
    /// default is for a kind whose two questions read nothing a second look could change.
    fn judge(&self, record: &Value) -> Confirmation {
        if self.confirm(record) {
            Confirmation::Ours
        } else if self.hold(record) {
            Confirmation::Held
        } else {
            Confirmation::NotOurs
        }
    }
    /// A record was dropped by a writer: release what it held (a profile directory). `live` is every record that STAYS in the
    /// file (confirmed or held), so a release can refuse to take from under one. Not called for a file discarded whole (a
    /// previous boot's, a newer format): that file was declared untrustworthy, and handing paths out of it to something that
    /// deletes directories would trust it one field at a time.
    fn release(&self, _key: &str, _record: &Value, _live: &[&Value]) {}
}

/// The registry as data: this boot's id, the version, and the records in file order.
#[derive(Clone, Debug, PartialEq)]
pub struct Registry {
    pub boot_id: Option<String>,
    /// Kept as read (a whole number of one or more), or [`VERSION`] for a file that had none.
    pub version: Value,
    kind: &'static str,
    records: Vec<(String, Value)>,
    /// Records the Kind HOLDS: written back as they were, never in `records()`.
    held: Vec<(String, Value)>,
    /// The keys of `records` and `held` in the order the file had them, so a listing that includes a held record, and a rewrite, keep the
    /// order the Python's dict does (P8-34).
    order: Vec<String>,
}

impl Registry {
    /// `Store.blank()`.
    #[must_use]
    pub fn blank(kind: &'static str, boot_id: Option<String>) -> Registry {
        Registry { boot_id, version: Value::Int(VERSION), kind, records: Vec::new(), held: Vec::new(), order: Vec::new() }
    }

    #[must_use]
    pub fn kind(&self) -> &'static str {
        self.kind
    }

    #[must_use]
    pub fn records(&self) -> &[(String, Value)] {
        &self.records
    }

    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.records.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    pub fn get_mut(&mut self, key: &str) -> Option<&mut Value> {
        self.records.iter_mut().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = (&String, &mut Value)> {
        self.records.iter_mut().map(|(k, v)| (&*k, v))
    }

    /// `d[key] = record`: replaces in place (keeping its position) or appends.
    pub fn insert(&mut self, key: &str, record: Value) {
        self.held.retain(|(k, _)| k != key); // a record set here replaces a held one of the same key
        match self.records.iter_mut().find(|(k, _)| k == key) {
            Some(slot) => slot.1 = record,
            None => self.records.push((key.to_string(), record)),
        }
        if !self.order.iter().any(|k| k == key) {
            self.order.push(key.to_string());
        }
    }

    pub fn remove(&mut self, key: &str) -> Option<Value> {
        self.held.retain(|(k, _)| k != key);
        self.order.retain(|k| k != key);
        let at = self.records.iter().position(|(k, _)| k == key)?;
        Some(self.records.remove(at).1)
    }

    /// The records a Kind holds: in the file, in no view.
    #[must_use]
    pub fn held(&self) -> &[(String, Value)] {
        &self.held
    }

    /// Every record iris lists, confirmed or HELD, in the file's order: what `session.list_sessions` lists, because the frozen Python confirms a
    /// held record (it cannot read a command line) and so shows it. A held record is listed and never acted on (P8-34).
    #[must_use]
    pub fn listed(&self) -> Vec<(String, Value)> {
        let mut out = Vec::with_capacity(self.records.len() + self.held.len());
        for key in &self.order {
            if let Some(found) = self.records.iter().chain(self.held.iter()).find(|(k, _)| k == key) {
                out.push(found.clone());
            }
        }
        out
    }

    /// `d.get(key)` as the Python's dict has it: a confirmed record OR a held one. The Python has no held state (C-10: its check is made at the signal
    /// and nowhere else), so everything that is not a signal (the listing, the cap, `touch`, the lease, the TTL, the reaper's claim) reads a record
    /// that fails the check as it reads any other; those doors use this and [`Registry::listed_mut`], and the signalling ones keep to [`Registry::get`].
    #[must_use]
    pub fn get_listed(&self, key: &str) -> Option<&Value> {
        self.records.iter().chain(self.held.iter()).find(|(k, _)| k == key).map(|(_, v)| v)
    }

    /// `d[key]` for a write, over the same set as [`Registry::get_listed`]. A held record stays held: it is judged afresh at the next read.
    pub fn get_listed_mut(&mut self, key: &str) -> Option<&mut Value> {
        self.records.iter_mut().chain(self.held.iter_mut()).find(|(k, _)| k == key).map(|(_, v)| v)
    }

    /// `d.items()` for a write, over the same set, in the file's order (the order a claim names its sessions in).
    pub fn listed_mut(&mut self) -> Vec<(String, &mut Value)> {
        let mut all: Vec<(String, &mut Value)> = self.records.iter_mut().chain(self.held.iter_mut()).map(|(k, v)| (k.clone(), v)).collect();
        all.sort_by_key(|(k, _)| self.order.iter().position(|o| o == k).unwrap_or(usize::MAX));
        all
    }

    /// The file's content as a tree: `boot_id`, `version`, then the records and the held ones, in the order the file had them, under their kind.
    #[must_use]
    pub fn to_value(&self) -> Value {
        let mut all: Vec<(String, Value)> = Vec::with_capacity(self.records.len() + self.held.len());
        for key in &self.order {
            if let Some(found) = self.records.iter().chain(self.held.iter()).find(|(k, _)| k == key) {
                all.push(found.clone());
            }
        }
        for rec in self.records.iter().chain(self.held.iter()) {
            if !all.iter().any(|(k, _)| *k == rec.0) {
                all.push(rec.clone());
            }
        }
        Value::Dict(vec![
            ("boot_id".to_string(), self.boot_id.clone().map_or(Value::Null, Value::Str)),
            ("version".to_string(), self.version.clone()),
            (self.kind.to_string(), Value::Dict(all)),
        ])
    }
}

/// What `Store.read()` returns: the reaped VIEW, and whether the view stands for a file that was the truth.
/// `persisted` false means EMPTY HERE MEANS "I COULD NOT TELL", never "nothing is held": a caller that acts on the registry's
/// silence (closing a handle it does not list) must check it first (L-01).
#[derive(Clone, Debug, PartialEq)]
pub struct View {
    pub registry: Registry,
    pub persisted: bool,
    pub fallback: Option<Fallback>,
}

/// What `Store.update()` returns. `persisted` is false when the mutation ran but could not be written; `fallback` is set only
/// when the write was REFUSED because the file on disk could not be taken as the truth.
#[derive(Clone, Debug, PartialEq)]
pub struct UpdateResult {
    pub registry: Registry,
    pub persisted: bool,
    pub fallback: Option<Fallback>,
}

/// `registry._version_problem` for a parsed registry object.
#[must_use]
pub fn version_problem(raw: &Value) -> Option<Fallback> {
    match raw.get("version")? {
        Value::Int(n) if *n < 1 => Some(Fallback::Corrupt),
        Value::Int(n) if *n > VERSION => Some(Fallback::UnsupportedVersion),
        Value::Int(_) => None,
        Value::BigInt(digits) if digits.starts_with('-') => Some(Fallback::Corrupt),
        Value::BigInt(_) => Some(Fallback::UnsupportedVersion),
        // a bool, a float, a string, null, a list, a dict: nothing iris or the Rust port ever wrote
        _ => Some(Fallback::Corrupt),
    }
}

/// `data.get("boot_id") == procs.boot_id()`, where null and absent are both "no id".
fn boot_matches(raw: &Value, current: &Option<String>) -> bool {
    match (raw.get("boot_id"), current) {
        (None | Some(Value::Null), None) => true,
        (Some(Value::Str(s)), Some(c)) => s == c,
        _ => false,
    }
}

/// A persisted, reaped registry of records of one kind, at one path.
pub struct Store<'a> {
    path: PathBuf,
    kind: &'a dyn Kind,
    procs: &'a dyn Procs,
}

impl<'a> Store<'a> {
    #[must_use]
    pub fn new(path: impl Into<PathBuf>, kind: &'a dyn Kind, procs: &'a dyn Procs) -> Store<'a> {
        Store { path: path.into(), kind, procs }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn blank(&self) -> Registry {
        Registry::blank(self.kind.name(), self.procs.boot_id())
    }

    /// `Store.reap`: drop everything iris can no longer stand behind. `raw` is the parsed file (or `None`). A file that is not
    /// an object, is a previous boot's, or has a version this iris does not understand is discarded WHOLE and releases nothing.
    /// `release` is false on the READ path: a read deletes nothing and does not persist the drop.
    #[must_use]
    pub fn reap(&self, raw: Option<&Value>, release: bool) -> Registry {
        let current = self.procs.boot_id();
        let usable = raw.filter(|r| {
            matches!(r, Value::Dict(_)) && boot_matches(r, &current) && version_problem(r).is_none()
        });
        let Some(raw) = usable else { return Registry::blank(self.kind.name(), current) };
        let mut kept = Vec::new();
        let mut held = Vec::new();
        let mut dropped = Vec::new();
        let mut order = Vec::new();
        if let Some(Value::Dict(records)) = raw.get(self.kind.name()) {
            for (k, v) in records {
                if matches!(v, Value::Dict(_)) {
                    match self.kind.judge(v) {
                        Confirmation::Ours => {
                            order.push(k.clone());
                            kept.push((k.clone(), v.clone()));
                        }
                        Confirmation::Held => {
                            order.push(k.clone());
                            held.push((k.clone(), v.clone()));
                        }
                        Confirmation::NotOurs => dropped.push((k.clone(), v.clone())),
                    }
                }
            }
        }
        if release {
            let live: Vec<&Value> = kept.iter().chain(held.iter()).map(|(_, v)| v).collect();
            for (k, v) in &dropped {
                self.kind.release(k, v, &live);
            }
        }
        // The version is carried through: a file that has one keeps it, and one that has none is stamped by its next write.
        let version = raw.get("version").cloned().unwrap_or(Value::Int(VERSION));
        Registry { boot_id: current, version, kind: self.kind.name(), records: kept, held, order }
    }

    /// What the file holds and, when it cannot be taken as the truth, why not.
    fn load(&self) -> (Option<Value>, Option<Fallback>) {
        let bytes = match fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => {
                return (None, Some(Fallback::Missing));
            }
            Err(_) => return (None, Some(Fallback::Unreadable)),
        };
        match json::loads(&bytes) {
            Ok(v) => (Some(v), None),
            Err(ParseError::Utf8 | ParseError::Syntax | ParseError::IntegerTooLong | ParseError::Depth | ParseError::LoneSurrogate) => {
                (None, Some(Fallback::Corrupt))
            }
        }
    }

    /// `_judged`: `load`, then whether the parsed file is a registry of THIS kind and THIS boot. One judgement for the reader
    /// and the writer, so a file the view calls corrupt is a file `update` will not write over.
    fn judged(&self) -> (Option<Value>, Option<Fallback>) {
        let (raw, mut fallback) = self.load();
        if fallback.is_none() {
            let r = raw.as_ref().expect("a loaded file has a value");
            if !matches!(r, Value::Dict(_)) {
                fallback = Some(Fallback::Corrupt);
            } else if let Some(problem) = version_problem(r) {
                // Before boot_id: a newer format may have moved it, so a mismatch proves nothing there.
                fallback = Some(problem);
            } else if !boot_matches(r, &self.procs.boot_id()) {
                fallback = Some(Fallback::StaleBoot);
            } else if !matches!(r.get(self.kind.name()), Some(Value::Dict(_))) {
                fallback = Some(Fallback::Corrupt);
            }
        }
        (raw, fallback)
    }

    /// `Store.read()`: the reaped VIEW. Never fails and WRITES NOTHING (no lock, nothing created, nothing released).
    #[must_use]
    pub fn read(&self) -> View {
        let (raw, fallback) = self.judged();
        let registry = self.reap(if fallback.is_none() { raw.as_ref() } else { None }, false);
        View { registry, persisted: fallback.is_none(), fallback }
    }

    /// Would the next writer DROP something? Reads, writes nothing. A file that cannot be taken as the truth answers false:
    /// there is nothing it is safe to drop from it.
    #[must_use]
    pub fn has_stale(&self) -> bool {
        let (raw, fallback) = self.judged();
        if fallback.is_some() {
            return false;
        }
        match raw.as_ref().and_then(|r| r.get(self.kind.name())) {
            Some(Value::Dict(records)) => {
                // a HELD record is not stale: the writer keeps it, so it is no reason for a writer to be due
                records.iter().any(|(_, v)| !(matches!(v, Value::Dict(_)) && self.kind.judge(v) != Confirmation::NotOurs))
            }
            _ => false,
        }
    }

    /// Why a write here would be refused, as a sentence that names the file and the fix, or `None` when nothing says no
    /// (`Store.blocked_reason`; the writability measurement ends it, as the Python's does, since P8-32 round 2).
    #[must_use]
    pub fn blocked_reason(&self) -> Option<String> {
        let (raw, fallback) = self.judged();
        let path = self.path.display();
        match fallback {
            Some(Fallback::UnsupportedVersion) => {
                let shown = raw.as_ref().and_then(|r| r.get("version")).and_then(iris_verdict::numeric::py_repr).unwrap_or_default();
                Some(format!(
                    "the state file {path} is format version {shown}, newer than the {VERSION} this iris understands, and iris will \
                     not write over, reap from or delete from a file it cannot read as its writer meant (that would forget or \
                     mis-handle every record in it). Use an iris that reads that version, or move the file aside yourself (iris \
                     never deletes it); moving it forgets the records it held, so close those browsers or servers first if you can"
                ))
            }
            Some(f @ (Fallback::Corrupt | Fallback::Unreadable)) => Some(format!(
                "the state file {path} is {}, and iris will not write over a file it cannot read (that would forget every record \
                 in it). Fix its contents or permissions, or move it aside yourself (iris never deletes it); moving it forgets the \
                 records it held, so close those browsers or servers first if you can",
                f.word()
            )),
            // `return writability(path)[1]`: the directory, the filesystem and the lock are MEASURED here as the Python does (a symlinked sidecar is the Rust's
            // own refusal, said first)
            _ => crate::lock::sidecar_problem(&self.path).or_else(|| crate::writability::writability(&self.path.to_string_lossy()).1),
        }
    }

    /// `Store._write_unlocked`: a temp file beside the state file, then a rename over it, so a reader sees the old file or the
    /// new one and never half of one. A stale temp file (a writer that died) is removed first, which also removes a symlink
    /// planted at that name and never writes through it.
    pub fn write_registry(&self, registry: &Registry) -> io::Result<()> {
        let mut tmp = self.path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        match fs::remove_file(&tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(json::dumps_indent2(&registry.to_value()).as_bytes())?;
        f.flush()?;
        drop(f);
        fs::rename(&tmp, &self.path)
    }

    /// `Store.update`: read-modify-write under the exclusive lock. `f` mutates the registry in place and runs EXACTLY ONCE,
    /// whatever fails. Never fails: a broken state path means the mutation cannot persist, so it is returned unpersisted.
    ///
    /// A corrupt, unreadable or newer-format file is NEVER written over: `f` runs once on a blank registry and the result
    /// comes back `persisted: false` with `fallback` naming why (healing it would write a registry that forgot every record in
    /// it). A missing file is seeded and a previous boot's file is replaced.
    pub fn update(&self, f: impl FnOnce(&mut Registry)) -> UpdateResult {
        let lock = match Lock::acquire(&self.path) {
            Ok(l) => l,
            Err(e) => {
                let mut data = self.blank();
                f(&mut data);
                // a symlinked sidecar is a NAMED refusal; any other failure is "could not persist", as before
                let fallback = matches!(e, LockError::Symlink(_)).then_some(Fallback::UnsafeLock);
                return UpdateResult { registry: data, persisted: false, fallback };
            }
        };
        let (raw, fallback) = self.judged();
        let refused = fallback.filter(|fb| fb.refuses_writes());
        let mut data = if refused.is_some() { self.blank() } else { self.reap(raw.as_ref().filter(|_| fallback.is_none()), true) };
        f(&mut data);
        let result = match refused {
            Some(fb) => UpdateResult { registry: data, persisted: false, fallback: Some(fb) },
            None => {
                let persisted = self.write_registry(&data).is_ok();
                UpdateResult { registry: data, persisted, fallback: None }
            }
        };
        drop(lock);
        result
    }
}
