//! `session.list_sessions`: the rows `iris session list`, `iris sessions` and `iris doctor` print, one per recorded session, newest first (P8-34 moved this
//! out of the front's `doctor.rs` so the host that HOLDS sessions says `live_here` from its own handles).
//!
//! **A HELD record is listed** (`Registry::listed`): the frozen Python confirms a record whose process does not name its `--user-data-dir` (it cannot read a
//! command line) and so lists it, and `count` and the rows must equal its listing. Listing a record is not acting on it: a held record is never in a view
//! anything signals from, never signalled, never closed by `all`, and a close of it answers `identity-unconfirmed` (P8-17, P8-18). It IS claimed at its
//! deadline, touched and leased like any record (C-10: the Python's check is made at the signal and nowhere else), and the signal is what is refused.

use iris_session::hostlist;
use iris_session::shipped;
use iris_state::identity::Procs;
use iris_state::session::{holder_is_dead, holder_is_me, holder_label, recorded_owner, RecordedOwner, OWNER_MAX};
use iris_verdict::numeric::is_finite_number;
use iris_verdict::text;
use iris_verdict::Value;

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Int(n)) => *n != 0,
        Some(Value::BigInt(_)) => true,
        Some(Value::Float(f)) => *f != 0.0,
        Some(Value::Str(x)) => !x.is_empty(),
        Some(Value::List(l)) => !l.is_empty(),
        Some(Value::Dict(d)) => !d.is_empty(),
    }
}

/// `round(x, 1)`: Python rounds the exact binary value half to even, which is what a fixed-precision format of it does.
#[must_use]
pub fn round1(x: f64) -> f64 {
    format!("{x:.1}").parse().unwrap_or(x)
}

fn number(v: Option<&Value>) -> Option<f64> {
    match v? {
        Value::Int(n) => Some(*n as f64),
        Value::Float(f) => Some(*f),
        _ => None,
    }
}

pub fn recorded_allow_hosts(entry: &Value) -> Option<Vec<String>> {
    match entry.get("allow_hosts") {
        None => Some(Vec::new()),
        Some(v) => hostlist::check(v, true, None).ok(),
    }
}

pub fn recorded_blackhole(entry: &Value) -> Option<bool> {
    match entry.get("blackhole") {
        None => Some(true),
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => None,
    }
}

fn recorded_sources(entry: &Value) -> Value {
    let Some(hosts) = recorded_allow_hosts(entry) else { return Value::Null };
    let mut named = Vec::new();
    if entry.get("file_allow_hosts").is_some() {
        match hostlist::check(entry.get("file_allow_hosts").unwrap_or(&Value::Null), true, None) {
            Ok(n) => named = n,
            Err(_) => return Value::Null,
        }
        if !named.iter().all(|h| hosts.contains(h)) {
            return Value::Null;
        }
    }
    Value::Dict(hostlist::sources(&hosts, &named, None).into_iter().map(|(h, w)| (h, s(w))).collect())
}

pub fn owner_label(holder: Option<&Value>) -> Value {
    match recorded_owner(holder) {
        RecordedOwner::Untagged => Value::Null,
        RecordedOwner::Tag(t) => Value::Str(t),
        RecordedOwner::Unreadable => match holder.and_then(|h| h.get("owner")) {
            Some(Value::Str(raw)) => Value::Str(text::printable(raw, Some(OWNER_MAX)).into_string()),
            Some(other) => Value::Str(format!("<{}>", type_name(other))),
            None => Value::Null,
        },
    }
}

fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "NoneType",
        Value::Bool(_) => "bool",
        Value::Int(_) | Value::BigInt(_) => "int",
        Value::Float(_) => "float",
        Value::Str(_) => "str",
        Value::List(_) => "list",
        Value::Dict(_) => "dict",
    }
}

/// `session.list_sessions`, one row per recorded session (confirmed or held), newest first. `own` is this process's pid, and `live_here` says which of them
/// this process holds a handle on.
pub fn listing(records: &[(String, Value)], now: f64, procs: &dyn Procs, own: u32, live_here: &dyn Fn(&str) -> bool) -> Vec<Value> {
    let mut rows: Vec<(f64, Value)> = Vec::new();
    for (sid, entry) in records {
        let get = |k: &str| entry.get(k).cloned().unwrap_or(Value::Null);
        let opened = entry.get("opened_at");
        let deadline = entry.get("deadline");
        let opened_ok = opened.is_some_and(is_finite_number);
        let holder = entry.get("holder");
        let blackhole = recorded_blackhole(entry);
        let hosts = recorded_allow_hosts(entry);
        let isolation = match (&hosts, blackhole) {
            (Some(h), Some(b)) => s(hostlist::isolation(h, b)),
            _ => Value::Null,
        };
        let device = match entry.get("device") {
            Some(Value::Str(n)) if shipped::DEVICES.contains(&n.as_str()) => Value::Str(n.clone()),
            _ => Value::Null,
        };
        let mine = holder_is_dead(holder, procs) || (holder_is_me(holder, own, procs) && recorded_owner(holder) == RecordedOwner::Untagged);
        let row = Value::Dict(vec![
            ("session".to_string(), Value::Str(sid.clone())),
            ("pid".to_string(), get("pid")),
            ("url".to_string(), get("url")),
            ("opened_at".to_string(), if opened_ok { get("opened_at") } else { Value::Null }),
            ("age".to_string(), if opened_ok { number(opened).map_or(Value::Null, |o| Value::Float(round1(now - o))) } else { Value::Null }),
            (
                "expires_in".to_string(),
                if deadline.is_some_and(is_finite_number) { number(deadline).map_or(Value::Null, |d| Value::Float(round1(d - now))) } else { Value::Null },
            ),
            ("artifact_dir".to_string(), get("artifact_dir")),
            ("reaping".to_string(), Value::Bool(truthy(entry.get("reaping")))),
            ("live_here".to_string(), Value::Bool(live_here(sid))),
            ("holder".to_string(), Value::Str(holder_label(holder))),
            ("owner".to_string(), owner_label(holder)),
            ("mine".to_string(), Value::Bool(mine)),
            ("blackhole".to_string(), blackhole.map_or(Value::Null, Value::Bool)),
            ("allow_hosts".to_string(), hosts.map_or(Value::Null, |h| Value::List(h.into_iter().map(Value::Str).collect()))),
            ("isolation".to_string(), isolation),
            ("device".to_string(), device),
            ("allow_host_sources".to_string(), recorded_sources(entry)),
        ]);
        let key = if opened_ok { number(opened).unwrap_or(0.0) } else { 0.0 };
        rows.push((key, row));
    }
    // `sort(key=opened_at or 0, reverse=True)`: stable, so equal keys keep their order
    rows.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    rows.into_iter().map(|(_, r)| r).collect()
}

