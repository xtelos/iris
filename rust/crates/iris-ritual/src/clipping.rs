//! Controls an ANCESTOR clips away, counted (`iris/clipping.py`, P8-29): a READING THAT FEEDS NO ARM.
//!
//! A control can be in the DOM, "visible" by every style rule, laid out with a real box and still be cut off by an ancestor: a card whose
//! `overflow: hidden` ends before the button does, a scroller whose hidden part holds it. Occlusion cannot see it (nothing is ON TOP of it) and
//! overflow cannot see it (the document does not pan). This reads how many rendered controls an ancestor fully or partly clips, by kind of
//! clipper, and names a few. It is a reading and never a verdict: nothing in the judge names it (`verify.rs` has no arm for it, and
//! `tests/clipping_reading.rs` fails if one appears), and what it could not read it says it did not (`measured: false` with a reason, every count
//! `null`): **unmeasured is never a zero**.
//!
//! It enters the page's CLOSED shadow roots (`closed::discover`, handed to the probe as `irisClosedList`), and a closed root it could not read, or
//! a page it could not tell, is an unmeasured reading: a zero would not mean that none of their controls is clipped. Every count the page sends
//! is range-checked, the examples are re-validated and escaped, and a page whose answer does not add up is `unread`, never a trusted count.

use iris_cdp::{Browser, CdpError, Page};
use iris_verdict::{pystr, text, Value};

use crate::pagejs::{self, CONTROL_SELECTOR};
use crate::{closed, scripts};

pub const SCAN_LIMIT: i64 = 2000;
pub const WALK_LIMIT: i64 = 250_000;
pub const MAX_EXAMPLES: usize = 5;
pub const NAME_LIMIT: usize = 60;
pub const ROLE_LIMIT: usize = 30;
pub const TAG_LIMIT: usize = 40;
const COORD_LIMIT: i64 = 1_000_000;
const COUNT_LIMIT: i64 = 100_000_000;
const KINDS: [&str; 3] = ["non_scrolling", "scroller", "collapsed"];
const KEYS: [&str; 16] = [
    "measured", "reason", "controls_total", "fully_clipped", "partly_clipped", "by_kind", "unknown_clip", "tiny_skipped", "not_rendered", "scanned", "unscanned", "unscanned_at_least", "truncated", "unread_frames", "examples", "document",
];
const INT_FIELDS: [&str; 9] = ["controls_total", "fully_clipped", "partly_clipped", "unknown_clip", "tiny_skipped", "not_rendered", "scanned", "unscanned", "unread_frames"];

/// `clipping.unread(reason, document)`: a reading that was not taken.
#[must_use]
pub fn unread(reason: &str, document: Value) -> Value {
    let mut out: Vec<(String, Value)> = KEYS.iter().map(|k| ((*k).to_string(), Value::Null)).collect();
    let set = |out: &mut Vec<(String, Value)>, k: &str, v: Value| {
        if let Some(slot) = out.iter_mut().find(|(n, _)| n == k) {
            slot.1 = v;
        }
    };
    set(&mut out, "measured", Value::Bool(false));
    set(&mut out, "reason", Value::Str(text::printable(reason, Some(2000)).into_string()));
    set(&mut out, "examples", Value::List(Vec::new()));
    set(&mut out, "document", document);
    Value::Dict(out)
}

fn finite(v: Option<&Value>) -> Option<f64> {
    match v {
        Some(Value::Int(n)) => Some(*n as f64),
        Some(Value::Float(f)) if f.is_finite() => Some(*f),
        _ => None,
    }
}

fn count(v: Option<&Value>, signed: bool) -> Option<i64> {
    let n = finite(v)?.round_ties_even() as i64;
    if n < (if signed { -COUNT_LIMIT } else { 0 }) {
        return None;
    }
    Some(n.min(COUNT_LIMIT))
}

/// `_document(overflow_reading)`: what the overflow reading said of the document, or `null`.
fn document(overflow: Option<&Value>) -> Value {
    let Some(o) = overflow.filter(|o| matches!(o, Value::Dict(_))) else { return Value::Null };
    let over = count(o.get("overflow"), true).map_or(Value::Null, Value::Int);
    let reach = match o.get("reachable") {
        Some(Value::Bool(b)) => Value::Bool(*b),
        _ => Value::Null,
    };
    Value::Dict(vec![("overflow".to_string(), over), ("reachable".to_string(), reach)])
}

fn coord(v: &Value) -> Option<i64> {
    match v {
        Value::Int(n) => Some((*n).clamp(-COORD_LIMIT, COORD_LIMIT)),
        Value::Float(f) if !f.is_finite() => Some(0),
        Value::Float(f) => Some(f.clamp(-(COORD_LIMIT as f64), COORD_LIMIT as f64).round_ties_even() as i64),
        _ => None,
    }
}

/// `_box(value, none_ok)`: `Ok(None)` for an allowed null, `Ok(Some(nums))` for four numbers, `Err(())` for anything else.
fn boxed(v: Option<&Value>, none_ok: bool) -> Result<Option<Vec<i64>>, ()> {
    match v {
        None | Some(Value::Null) => if none_ok { Ok(None) } else { Err(()) },
        Some(Value::List(l)) if l.len() == 4 => l.iter().map(coord).collect::<Option<Vec<_>>>().map(Some).ok_or(()),
        _ => Err(()),
    }
}

fn ptxt(v: Option<&Value>, limit: usize) -> String {
    match v {
        Some(Value::Str(s)) => text::printable(s, Some(limit)).into_string(),
        _ => String::new(),
    }
}

fn example(raw: &Value) -> Option<Value> {
    if !matches!(raw, Value::Dict(_)) {
        return None;
    }
    let clipped = raw.get("clipped").and_then(Value::as_str).filter(|c| *c == "fully" || *c == "partly")?;
    let kind = raw.get("kind").and_then(Value::as_str).filter(|k| KINDS.contains(k))?;
    let by = raw.get("by").filter(|b| matches!(b, Value::Dict(_))).cloned().unwrap_or(Value::Dict(Vec::new()));
    let rect = boxed(raw.get("rect"), false).ok()?;
    let visible = boxed(raw.get("visible"), true).ok()?;
    if (clipped == "partly") != visible.is_some() {
        return None;
    }
    let ints = |b: Option<Vec<i64>>| b.map_or(Value::Null, |v| Value::List(v.into_iter().map(Value::Int).collect()));
    Some(Value::Dict(vec![
        ("clipped".to_string(), Value::Str(clipped.to_string())),
        ("kind".to_string(), Value::Str(kind.to_string())),
        ("role".to_string(), Value::Str(ptxt(raw.get("role"), ROLE_LIMIT))),
        ("name".to_string(), Value::Str(ptxt(raw.get("name"), NAME_LIMIT))),
        ("by".to_string(), Value::Dict(vec![("tag".to_string(), Value::Str(ptxt(by.get("tag"), TAG_LIMIT))), ("role".to_string(), Value::Str(ptxt(by.get("role"), ROLE_LIMIT)))])),
        ("rect".to_string(), ints(rect)),
        ("visible".to_string(), ints(visible)),
    ]))
}

struct Counts {
    ints: Vec<(&'static str, i64)>,
    truncated: bool,
    unscanned_at_least: bool,
    by_kind: [i64; 3],
    examples: Vec<Value>,
}

impl Counts {
    fn get(&self, k: &str) -> i64 {
        self.ints.iter().find(|(n, _)| *n == k).map_or(0, |(_, v)| *v)
    }
}

fn validate(got: &Value) -> Option<Counts> {
    if !matches!(got, Value::Dict(_)) {
        return None;
    }
    let mut ints = Vec::new();
    for k in INT_FIELDS {
        ints.push((k, count(got.get(k), false)?));
    }
    let flag = |k: &str| match got.get(k) {
        Some(Value::Bool(b)) => Some(*b),
        _ => None,
    };
    let (truncated, unscanned_at_least) = (flag("truncated")?, flag("unscanned_at_least")?);
    let kinds = got.get("by_kind").filter(|k| matches!(k, Value::Dict(_)))?;
    let mut by_kind = [0_i64; 3];
    for (i, k) in KINDS.iter().enumerate() {
        by_kind[i] = count(kinds.get(k), false)?;
    }
    let c = Counts { ints, truncated, unscanned_at_least, by_kind, examples: Vec::new() };
    if by_kind.iter().sum::<i64>() != c.get("fully_clipped") {
        return None;
    }
    if c.get("fully_clipped") + c.get("partly_clipped") + c.get("unknown_clip") + c.get("tiny_skipped") > c.get("controls_total") {
        return None;
    }
    if c.get("controls_total") + c.get("not_rendered") != c.get("scanned") {
        return None;
    }
    let Some(Value::List(examples)) = got.get("examples") else { return None };
    let mut kept = Vec::new();
    for raw in examples {
        if let Some(e) = example(raw) {
            kept.push(e);
        }
        if kept.len() >= MAX_EXAMPLES {
            break;
        }
    }
    Some(Counts { examples: kept, ..c })
}

fn sentence(c: &Counts) -> String {
    let mut bits = vec![format!(
        "{} of {} rendered control(s) fully clipped by an ancestor ({} by a non-scrolling one, {} inside a scroller's hidden part, {} in a collapsed box), {} partly clipped",
        c.get("fully_clipped"),
        c.get("controls_total"),
        c.by_kind[0],
        c.by_kind[1],
        c.by_kind[2],
        c.get("partly_clipped")
    )];
    if c.get("unknown_clip") != 0 {
        bits.push(format!("{} control(s) sit under a clip iris could not reduce to a box and were not judged", c.get("unknown_clip")));
    }
    if c.get("tiny_skipped") != 0 {
        bits.push(format!("{} control(s) of 1.5px or less were set aside", c.get("tiny_skipped")));
    }
    if c.get("unread_frames") != 0 {
        bits.push(format!("{} frame(s) were not entered, so their controls are not counted", c.get("unread_frames")));
    }
    if c.truncated && c.unscanned_at_least {
        let known = if c.get("unscanned") != 0 { format!("{} control(s) past the scan cap and ", c.get("unscanned")) } else { String::new() };
        bits.push(format!("the walk stopped at {WALK_LIMIT} elements, so {known}an unknown number of further control(s) were NOT measured, and a zero above does not cover them"));
    } else if c.truncated {
        bits.push(format!("{} control(s) were NOT measured (the scan stops at {SCAN_LIMIT}), so a zero above does not cover them", c.get("unscanned")));
    }
    bits.join("; ")
}

fn closed_reason(roots: &closed::ClosedRoots) -> Option<String> {
    if roots.blind.is_some() {
        return Some("iris could not tell whether this page holds closed shadow roots, and controls inside one would be missed, so it cannot say that none are clipped".to_string());
    }
    (roots.unread > 0).then(|| format!("this page holds {} closed shadow root(s) iris could not read, so a zero would not mean that none of their controls is clipped", (roots.unread as i64).min(COUNT_LIMIT)))
}

/// `clipping.read(b, overflow_reading)`: never raises; a reading that could not be taken is `unread`.
pub fn read(b: &Browser, page: &Page, overflow: Option<&Value>, timeout: f64) -> Value {
    let doc = document(overflow);
    let mut roots = closed::discover(b, page);
    let out = read_through(b, page, &mut roots, doc, timeout);
    roots.release(b, page);
    out
}

fn read_through(b: &Browser, page: &Page, roots: &mut closed::ClosedRoots, doc: Value, timeout: f64) -> Value {
    if let Some(why) = closed_reason(roots) {
        return unread(&why, doc);
    }
    let raw = match closed::evaluate_with(b, page, &pagejs::clipping_read(), Some(roots), timeout) {
        Ok(v) => v,
        Err(CdpError::WorldUnavailable(_)) => return unread("iris could not get its own isolated world for this document, so it did not look", doc),
        Err(CdpError::Timeout { .. }) => return unread("the page did not answer in time", doc),
        Err(_) => return unread("the browser could not be asked", doc),
    };
    let Value::Str(raw) = raw else { return unread("the page's answer was not readable", doc) };
    let Ok(got) = iris_state::json::loads_probe(raw.as_bytes()) else { return unread("the page's answer was not readable", doc) };
    let Some(c) = validate(&got) else { return unread("the page's answer was not what the reading returns, so no count is trusted", doc) };
    let n = roots.object_ids.len();
    let entered = if n > 0 { format!("; entered {} closed shadow root(s)", (n as i64).min(COUNT_LIMIT)) } else { String::new() };
    let reason = text::printable(&format!("{}{entered}", sentence(&c)), Some(2000)).into_string();
    let int = |k: &str| Value::Int(c.get(k));
    Value::Dict(vec![
        ("measured".to_string(), Value::Bool(true)),
        ("reason".to_string(), Value::Str(reason)),
        ("controls_total".to_string(), int("controls_total")),
        ("fully_clipped".to_string(), int("fully_clipped")),
        ("partly_clipped".to_string(), int("partly_clipped")),
        ("by_kind".to_string(), Value::Dict(KINDS.iter().enumerate().map(|(i, k)| ((*k).to_string(), Value::Int(c.by_kind[i]))).collect())),
        ("unknown_clip".to_string(), int("unknown_clip")),
        ("tiny_skipped".to_string(), int("tiny_skipped")),
        ("not_rendered".to_string(), int("not_rendered")),
        ("scanned".to_string(), int("scanned")),
        ("unscanned".to_string(), int("unscanned")),
        ("unscanned_at_least".to_string(), Value::Bool(c.unscanned_at_least)),
        ("truncated".to_string(), Value::Bool(c.truncated)),
        ("unread_frames".to_string(), int("unread_frames")),
        ("examples".to_string(), Value::List(c.examples.clone())),
        ("document".to_string(), doc),
    ])
}

/// The two names the module shares with the rest of the page checks, so a reader finds the selector in one place.
#[must_use]
pub fn selector() -> &'static str {
    let _ = (pystr::len(""), scripts::TOP_ELEMENT_COUNT);
    CONTROL_SELECTOR
}
