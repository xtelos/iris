//! Re-identifying a node: the fingerprint a ref carries beyond its role and name (`iris/identity.py`, P8-35).
//!
//! `resolve` re-reads a ref's backend node and compares its role and name. That catches a node that was removed, replaced or renamed, and it cannot
//! catch a REUSED node whose role and name are unchanged while its surroundings are not: a list rendered without stable keys keeps its
//! `<button>Delete</button>` nodes and rewrites the plain-text label in each row. So `observe` records, for each ref it issues, a small fingerprint of
//! where the node sits (`p` the tag path, `h` how many hops up the context is, `d` a hash per text run of the context, `i` the index among
//! lookalikes), and `resolve` reads the same off the live node and refuses when it differs.
//!
//! The reader is the pinned asset `identity/READER.js`, run in iris's isolated world on nodes resolved INTO it (a node's wrapper in the page's world
//! has whatever the page made of its members). One `Runtime.callFunctionOn` reads a chunk of nodes; CDP rejects a call whose objects come from two
//! JavaScript worlds, so a chunk that fails is read again ONE NODE A CALL. A reading that fails leaves the ref [`Fp::Unfingerprinted`], which
//! `resolve` checks by role and name alone and says so: not being able to read a row is not evidence it changed. Nothing is written to the page.

use std::time::{Duration, Instant};

use iris_cdp::{codec, Browser, Deadline, Page};
use iris_verdict::Value;

use crate::pagejs;

/// `identity.CHUNK`: how many nodes one call reads.
pub const CHUNK: usize = 200;
/// `identity.DEADLINE`: seconds for the whole fingerprint phase of one listing.
pub const DEADLINE: f64 = 3.0;
const GROUP: &str = "iris-fingerprint";

/// What a ref stores of where its node sat.
#[derive(Clone, Debug, PartialEq)]
pub enum Fp {
    /// `identity.UNFINGERPRINTED`: a listed node iris could not read.
    Unfingerprinted,
    /// The reading: a dict with `p`, `h`, `row`, `big`, `t`, `d`, `i`.
    Print(Value),
}

/// The fingerprints, in order, plus whether the phase ran out of time.
#[derive(Debug, Default)]
pub struct Read {
    pub rows: Vec<Option<Value>>,
    pub timed_out: bool,
}

fn secs(s: f64) -> Deadline {
    Deadline::after(Duration::from_secs_f64(s.max(0.0)))
}

/// `worlds.resolve_node(b, backend, t, object_group=GROUP)`: the node's object in the TOP frame's isolated world, or `None` on any failure.
fn resolve_object(b: &Browser, page: &Page, backend: i64, t: f64) -> Option<String> {
    let end = Instant::now() + Duration::from_secs_f64(t.max(0.0));
    let left = || Deadline::after(end.saturating_duration_since(Instant::now()).max(Duration::from_millis(50)));
    let frame = b.top_frame(&page.session, left()).ok()?;
    let world = b.world(&page.session, &frame, left()).ok()?;
    let node = b
        .call(
            Some(&page.session),
            "DOM.resolveNode",
            codec::dict(vec![("backendNodeId", Value::Int(backend)), ("objectGroup", Value::Str(GROUP.to_string())), ("executionContextId", Value::Int(world.context_id()))]),
            left(),
        )
        .ok()?;
    node.get("object").and_then(|o| o.get("objectId")).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string)
}

/// `identity._call_reader`: the reader over these `(index, objectId)` pairs in ONE call; the rows, or `None` on any failure.
fn call_reader(b: &Browser, page: &Page, reader: &str, objs: &[(usize, String)], hops: Option<&[Option<i64>]>, want: Option<&[bool]>, t: f64) -> Option<Vec<Value>> {
    let hop_list: Vec<Value> = objs.iter().map(|(i, _)| hops.and_then(|h| h[*i]).map_or(Value::Null, Value::Int)).collect();
    let want_list: Vec<Value> = objs.iter().map(|(i, _)| Value::Bool(want.is_none_or(|w| w[*i]))).collect();
    let mut arguments = vec![codec::dict(vec![("value", codec::dict(vec![("hops", Value::List(hop_list)), ("want", Value::List(want_list))]))])];
    arguments.extend(objs.iter().map(|(_, o)| codec::dict(vec![("objectId", Value::Str(o.clone()))])));
    let res = b
        .call(
            Some(&page.session),
            "Runtime.callFunctionOn",
            codec::dict(vec![
                ("objectId", Value::Str(objs[0].1.clone())),
                ("functionDeclaration", Value::Str(reader.to_string())),
                ("arguments", Value::List(arguments)),
                ("returnByValue", Value::Bool(true)),
                ("objectGroup", Value::Str(GROUP.to_string())),
            ]),
            secs(t),
        )
        .ok()?;
    if res.get("exceptionDetails").is_some() {
        return None;
    }
    let Some(Value::Str(raw)) = res.get("result").and_then(|r| r.get("value")) else { return None };
    match iris_state::json::loads_probe(raw.as_bytes()) {
        Ok(Value::List(rows)) if rows.len() == objs.len() => Some(rows),
        _ => None,
    }
}

/// `identity.read`: fingerprints for these backend node ids, in order. `None` where one could not be read.
///
/// Never fails on a CDP failure: a node that vanished between the listing and this call has no fingerprint, which `observe` records as unfingerprinted.
/// `hops` pins the context depth per node (resolve), or is `None` to let the page decide (observe). `want` says per node whether to digest the text around
/// it. `deadline` (seconds, for the whole of this call) bounds the phase; the nodes it did not reach read `None` and `timed_out` is set.
#[must_use]
pub fn read(b: &Browser, page: &Page, backend_ids: &[i64], hops: Option<&[Option<i64>]>, want: Option<&[bool]>, timeout: f64, deadline: Option<f64>) -> Read {
    let mut out = Read { rows: vec![None; backend_ids.len()], timed_out: false };
    let end = deadline.map(|d| Instant::now() + Duration::from_secs_f64(d.max(0.0)));
    let reader = pagejs::identity_reader();
    // `tmo()`: what is left of the budget for the next call, or `None` when the phase is out of time
    let tmo = |out: &mut Read| -> Option<f64> {
        let left = match end {
            None => timeout,
            Some(e) => timeout.min(e.saturating_duration_since(Instant::now()).as_secs_f64()),
        };
        if left <= 0.0 {
            out.timed_out = true;
            return None;
        }
        Some(left)
    };
    let mut start = 0;
    while start < backend_ids.len() {
        let ids = &backend_ids[start..(start + CHUNK).min(backend_ids.len())];
        let mut objs: Vec<(usize, String)> = Vec::new();
        for (n, backend) in ids.iter().enumerate() {
            let Some(t) = tmo(&mut out) else { break };
            if let Some(oid) = resolve_object(b, page, *backend, t) {
                objs.push((start + n, oid));
            }
        }
        let t = if objs.is_empty() { None } else { tmo(&mut out) };
        if let Some(t) = t {
            match call_reader(b, page, &reader, &objs, hops, want, t) {
                Some(rows) => {
                    for ((i, _), row) in objs.iter().zip(rows) {
                        out.rows[*i] = matches!(row, Value::Dict(_)).then_some(row);
                    }
                }
                None if objs.len() > 1 => {
                    for pair in &objs {
                        let Some(t) = tmo(&mut out) else { break };
                        if let Some(mut one) = call_reader(b, page, &reader, std::slice::from_ref(pair), hops, want, t) {
                            let row = one.remove(0);
                            out.rows[pair.0] = matches!(row, Value::Dict(_)).then_some(row);
                        }
                    }
                }
                None => {}
            }
        }
        if !objs.is_empty() {
            let _ = b.call(Some(&page.session), "Runtime.releaseObjectGroup", codec::dict(vec![("objectGroup", Value::Str(GROUP.to_string()))]), secs(timeout.min(1.0)));
        }
        if out.timed_out {
            break;
        }
        start += CHUNK;
    }
    out
}

/// `identity.keep`: what a ref stores of a fingerprint read at observe time. The context digest is kept only for a node whose (role, name) the listing
/// repeats, or whose context is a marked row; for a lone control it is dropped. The tag path and the sibling index are always kept.
#[must_use]
pub fn keep(fp: Option<&Value>, repeated: bool) -> Fp {
    let Some(Value::Dict(items)) = fp else { return Fp::Unfingerprinted };
    let mut stored = Value::Dict(items.clone());
    let row = matches!(fp.and_then(|f| f.get("row")), Some(v) if truthy(v));
    if !(repeated || row) {
        stored.insert("d", Value::Null);
    }
    Fp::Print(stored)
}

fn truthy(v: &Value) -> bool {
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

/// `identity._same_runs`: are these two lists of text-run digests the same row? Equal, or one a prefix of the other: a tooltip, a toast or a status appended
/// after the text that identifies the row is the page talking. A run rewritten in place is not a prefix, and neither is a row that gained text where it had
/// none or lost all of it.
fn same_runs(stored: Option<&Value>, live: Option<&Value>) -> bool {
    let (Some(Value::List(stored)), Some(Value::List(live))) = (stored, live) else { return false };
    let n = stored.len().min(live.len());
    if n == 0 {
        return stored.len() == live.len();
    }
    stored[..n] == live[..n]
}

/// `"%s" % value` of an optional field: `None` is the word.
fn show(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => "None".to_string(),
        Some(other) => iris_script::pyrepr::str_of(other),
    }
}

/// `identity.differs`: why the live fingerprint is not the stored one, or `None` when it is. A dropped digest (`None`) is not compared. A stored digest
/// against a live context that is gone or has another tag is a difference.
#[must_use]
pub fn differs(stored: &Value, live: Option<&Value>) -> Option<String> {
    let Some(live) = live.filter(|l| matches!(l, Value::Dict(_))) else { return Some("iris could not re-read where the node sits".to_string()) };
    if stored.get("p") != live.get("p") {
        return Some(format!("the node is now nested differently ({}, was {})", show(live.get("p")), show(stored.get("p"))));
    }
    if !matches!(stored.get("d"), None | Some(Value::Null)) && (stored.get("t") != live.get("t") || !same_runs(stored.get("d"), live.get("d"))) {
        return Some("the text around it changed (its row now reads differently)".to_string());
    }
    if !matches!(stored.get("i"), None | Some(Value::Null)) && stored.get("i") != live.get("i") {
        return Some(format!("it is now number {} among the same-looking elements around it, was number {}", show(live.get("i")), show(stored.get("i"))));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(pairs: Vec<(&str, Value)>) -> Value {
        codec::dict(pairs)
    }

    fn runs(v: &[&str]) -> Value {
        Value::List(v.iter().map(|s| Value::Str((*s).to_string())).collect())
    }

    #[test]
    fn a_reading_that_is_not_a_dict_is_unfingerprinted_and_a_lone_control_drops_its_digest() {
        assert_eq!(keep(None, true), Fp::Unfingerprinted);
        assert_eq!(keep(Some(&Value::Null), true), Fp::Unfingerprinted);
        let fp = d(vec![("p", Value::Str("li>ul".into())), ("row", Value::Bool(false)), ("d", runs(&["a"])), ("i", Value::Int(0))]);
        let Fp::Print(lone) = keep(Some(&fp), false) else { panic!() };
        assert_eq!(lone.get("d"), Some(&Value::Null));
        let Fp::Print(twin) = keep(Some(&fp), true) else { panic!() };
        assert_eq!(twin.get("d"), Some(&runs(&["a"])));
        let marked = d(vec![("p", Value::Str("x".into())), ("row", Value::Bool(true)), ("d", runs(&["a"]))]);
        let Fp::Print(row) = keep(Some(&marked), false) else { panic!() };
        assert_eq!(row.get("d"), Some(&runs(&["a"])));
    }

    #[test]
    fn a_row_is_the_same_when_one_digest_list_is_a_prefix_of_the_other_and_not_when_a_run_was_rewritten() {
        let stored = d(vec![("p", Value::Str("a>b".into())), ("t", Value::Str("li".into())), ("d", runs(&["1", "2"])), ("i", Value::Int(0))]);
        let same = |live: Value| differs(&stored, Some(&live));
        assert_eq!(same(d(vec![("p", Value::Str("a>b".into())), ("t", Value::Str("li".into())), ("d", runs(&["1", "2", "3"])), ("i", Value::Int(0))])), None);
        assert_eq!(same(d(vec![("p", Value::Str("a>b".into())), ("t", Value::Str("li".into())), ("d", runs(&["1"])), ("i", Value::Int(0))])), None);
        assert!(same(d(vec![("p", Value::Str("a>b".into())), ("t", Value::Str("li".into())), ("d", runs(&["1", "X"])), ("i", Value::Int(0))])).unwrap().starts_with("the text around it changed"));
        assert!(same(d(vec![("p", Value::Str("a>c".into())), ("t", Value::Str("li".into())), ("d", runs(&["1", "2"])), ("i", Value::Int(0))])).unwrap().starts_with("the node is now nested differently (a>c, was a>b)"));
        assert_eq!(
            same(d(vec![("p", Value::Str("a>b".into())), ("t", Value::Str("li".into())), ("d", runs(&["1", "2"])), ("i", Value::Int(3))])).as_deref(),
            Some("it is now number 3 among the same-looking elements around it, was number 0")
        );
        assert_eq!(differs(&stored, None).as_deref(), Some("iris could not re-read where the node sits"));
        // a row that lost all of its text is not evidence of the same row (`_same_runs`: an empty side only equals an empty side)
        assert!(same(d(vec![("p", Value::Str("a>b".into())), ("t", Value::Str("li".into())), ("d", runs(&[])), ("i", Value::Int(0))])).unwrap().starts_with("the text around it changed"));
    }
}
