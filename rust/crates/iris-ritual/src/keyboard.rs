//! Keyboard reachability, as a READING that feeds no arm and is OPT-IN (`iris/keyboard.py`, P6-31, ported by P8-36): press Tab from the top of the page and see which
//! actionable controls take focus. `--keyboard` on `shoot` and `verify` presses keys into the page AFTER the verdict and the film are decided and adds `keyboard`; a run that
//! did not ask has NO such key, and one that asked and took no walk says `measured: false` ([`keyboard_floor`]).
//!
//! **Nothing in the judge reads it**: `tests/keyboard_reading.rs` fails when `verify`, `judge` or the arm order names this module. A walk that did not finish (the press cap, the
//! 3 s wall, a focus trap, a loop, focus entering a frame iris cannot read, a dialog, an error) has `never_focused_count: null`, NEVER a zero; `clean: true` is a FINISHED walk with
//! a zero that left nothing unread; a page the walk could not put back (focus, every scroller of the document and of each frame, the anchor and iris's state) is `measured: false`.
//!
//! The Tab goes through `act::hold::tap_key` (the hold door with a zero hold): the key is recorded BEFORE it goes down and released in a `finally`, and the walk first frees what an
//! earlier step left down (`released_stuck`) or, when that cannot be released, presses nothing. Every probe runs in iris's isolated world (`closed::evaluate_with` for the top
//! document with its closed roots in scope, `measure::probe_in` for a frame), and every string the page sends is escaped and cut where it is captured.
//!
//! Written over the same two doors the Python uses, one for one, so the sentences, the field order and the stopping rules are the Python's.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use iris_cdp::{Browser, CdpError, Page};
use iris_script::pyrepr;
use iris_verdict::numeric::{self, Cast, Number};
use iris_verdict::{text, Value};

use crate::act::hold::{release_stuck, stuck_input, tap_key};
use crate::act::real::{ActState, RealDrive};
use crate::act::{Drive, Raise};
use crate::{closed, frame_reads, frames, measure, pagejs};

/// The wall budget of the whole reading, in seconds. It starts when [`read`] is called: the survey, the closed-root discovery and the enumeration are charged to it, and presses START
/// until it is spent.
pub const BUDGET: f64 = 3.0;
pub const MIN_BUDGET: f64 = 0.5;
pub const MAX_BUDGET: f64 = 30.0;
/// Past the budget: a press that has started may take this long more, each attempt to release a key whose PRESS timed out waits [`RELEASE_TIMEOUT`] (twice at most), and the restore, shared by
/// every document, gets [`RESTORE_ALLOWANCE`] in all before it gives up (`restored: false`, so `measured: false`).
pub const PRESS_GRACE: f64 = 2.0;
pub const RELEASE_TIMEOUT: f64 = 1.0;
pub const RESTORE_ALLOWANCE: f64 = 3.0;
/// No call is given less than this, so a spent budget still lets a reply that is on its way arrive.
pub const MIN_CALL: f64 = 0.5;
/// At most this many Tab presses, whatever the page holds; the cap for a page is [`cap_for`].
pub const HARD_CAP: i64 = 300;
pub const CAP_EXTRA: i64 = 20;
/// The same control took this many presses in a row: it swallows Tab.
pub const TRAP_RUN: i64 = 6;
/// Elements the enumeration visits per document and controls it registers. Past either the reading is partial, and a partial list is never a clean one.
pub const WALK_LIMIT: i64 = 50_000;
pub const CAND_LIMIT: i64 = 3_000;
pub const MAX_EXAMPLES: usize = 5;
pub const NAME_LIMIT: usize = 60;
pub const ROLE_LIMIT: usize = 30;
pub const TAG_LIMIT: usize = 40;
/// Counts are clamped here (non-finite first).
pub const COUNT_LIMIT: i64 = 100_000_000;
/// One CDP call during the walk, and the calls that enumerate and restore.
pub const CALL_TIMEOUT: f64 = 5.0;
pub const ENUM_TIMEOUT: f64 = 10.0;

/// The keys of a reading, in the order the Python's `RESULT_KEYS` has them.
pub const RESULT_KEYS: [&str; 21] = [
    "measured", "finished", "stopped", "reason", "candidates", "focused", "never_focused", "never_focused_count", "never_focused_by", "clean", "at_least", "dropped", "pointer_only",
    "presses", "cap", "budget_spent", "unread_frames", "unread_roots", "released_stuck", "traps", "restored",
];

/// What a call to [`read`] may be told: the wall budget, the most presses, and (for a test) lower walk limits.
#[derive(Clone, Copy, Debug)]
pub struct Options {
    pub budget: f64,
    pub max_presses: i64,
    pub walk_limit: i64,
    pub cand_limit: i64,
}

impl Default for Options {
    fn default() -> Options {
        Options { budget: BUDGET, max_presses: HARD_CAP, walk_limit: WALK_LIMIT, cand_limit: CAND_LIMIT }
    }
}

/// What ended the walk. `Wrapped` is the only one that finishes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    Wrapped,
    Trap,
    Loop,
    Cap,
    Budget,
    Blind,
    Dialog,
    Error,
    Truncated,
}

impl Stop {
    /// `keyboard.STOPPED`: the closed vocabulary (the page picks none of these words).
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Stop::Wrapped => "cycle",
            Stop::Trap => "trap",
            Stop::Loop => "loop",
            Stop::Cap => "cap",
            Stop::Budget => "budget",
            Stop::Blind => "frame",
            Stop::Dialog => "dialog",
            Stop::Error => "error",
            Stop::Truncated => "truncated",
        }
    }
}

/// Why a step could not go on: the Python's exception classes that the walk tells apart.
#[derive(Clone, Debug, PartialEq)]
pub enum Fault {
    /// `DialogOpen`.
    Dialog,
    /// `WorldUnavailable`.
    World,
    /// `CdpTimeout`.
    Timeout,
    /// `BrowserError` (and `OSError`), with its text.
    Browser(String),
    /// `_Unreadable`: something iris knows exactly.
    Unreadable(String),
    /// Any other exception class (`_UnknownKey`, `KeyboardInterrupt`).
    Other(&'static str),
}

fn of_cdp(e: &CdpError) -> Fault {
    match e {
        CdpError::DialogOpen { .. } => Fault::Dialog,
        CdpError::WorldUnavailable(_) => Fault::World,
        CdpError::Timeout { .. } | CdpError::NotReady { .. } => Fault::Timeout,
        other => Fault::Browser(crate::oneshot::py_message(other)),
    }
}

fn of_raise(r: &Raise) -> Fault {
    match r {
        Raise::Dialog { .. } => Fault::Dialog,
        Raise::Browser { timeout: true, .. } => Fault::Timeout,
        Raise::Browser { message, .. } => Fault::Browser(message.clone()),
        other => Fault::Other(other.class()),
    }
}

fn flat(s: &str, limit: usize) -> String {
    text::flat(s, Some(limit), false).into_string()
}

fn printable(s: &str, limit: usize) -> String {
    text::printable(s, Some(limit)).into_string()
}

/// `str(x)` for a value a record holds.
fn str_of(v: Option<&Value>) -> String {
    pyrepr::str_of(v.unwrap_or(&Value::Null))
}

/// `(status, detail)` for an exception raised while the walk was running (`_status_of`).
fn status_of(f: &Fault) -> (Stop, Option<String>) {
    match f {
        Fault::Dialog => (Stop::Dialog, None),
        Fault::World => (Stop::Error, Some("the isolated world was lost mid-walk".to_string())),
        Fault::Timeout => (Stop::Error, Some("the page did not answer in time".to_string())),
        Fault::Browser(m) => (Stop::Error, Some(format!("the browser could not be asked: {}", flat(m, 120)))),
        Fault::Unreadable(_) => (Stop::Error, Some("iris raised _Unreadable".to_string())),
        Fault::Other(c) => (Stop::Error, Some(format!("iris raised {c}"))),
    }
}

/// The `unread()` reason for an exception that stopped the reading before the walk could start (`_unreadable_reason`).
fn unreadable_reason(f: &Fault) -> String {
    match f {
        Fault::Unreadable(s) => s.clone(),
        Fault::Dialog => "a JavaScript dialog was open, so the page could not be asked".to_string(),
        Fault::World => "iris could not get its own isolated world for this document, so it did not look".to_string(),
        Fault::Timeout => "the page did not answer in time".to_string(),
        Fault::Browser(_) => "the browser could not be asked".to_string(),
        Fault::Other(c) => format!("iris raised {c} while reading the keyboard"),
    }
}

/// `keyboard.cap_for`: `min(300, 2 x n + 20)` presses for a page whose `n` is its tabbable controls PLUS its pointer-only ones, in the top document and every frame iris reads.
#[must_use]
pub fn cap_for(n: i64) -> i64 {
    HARD_CAP.min(2 * n.clamp(0, COUNT_LIMIT) + CAP_EXTRA)
}

/// `keyboard.worst_case`: the most wall time a reading takes (seconds) when the page stops answering during a press.
#[must_use]
pub fn worst_case(budget: f64) -> f64 {
    budget + PRESS_GRACE + 2.0 * RELEASE_TIMEOUT + RESTORE_ALLOWANCE
}

/// `keyboard.unread`: a reading that was NOT taken: `measured: false`, the reason, and every count `null`. Never a zero.
#[must_use]
pub fn unread(reason: &str, restored: Option<bool>) -> Value {
    let mut out: Vec<(String, Value)> = RESULT_KEYS.iter().map(|k| ((*k).to_string(), Value::Null)).collect();
    let mut put = |k: &str, v: Value| {
        if let Some(slot) = out.iter_mut().find(|(n, _)| n == k) {
            slot.1 = v;
        }
    };
    put("measured", Value::Bool(false));
    put("finished", Value::Bool(false));
    put("reason", Value::Str(printable(reason, text::REASON_LIMIT)));
    put("never_focused", Value::List(Vec::new()));
    put("restored", restored.map_or(Value::Null, Value::Bool));
    Value::Dict(out)
}

/// `cli._keyboard_floor`: a verdict-shaped result of a run that ASKED for `--keyboard` and took no walk (the url was refused, no browser started, the browser died, a repeat invented a
/// verdict) still carries `keyboard`, `measured: false` with the reason, never a missing key a caller would read as "not asked". A run that did not ask is returned untouched.
#[must_use]
pub fn keyboard_floor(result: Value, asked: bool) -> Value {
    if asked && matches!(result, Value::Dict(_)) && result.get("verdict").is_some() && result.get("keyboard").is_none() {
        let mut out = result;
        out.insert("keyboard", unread("no page was walked: the run ended before iris could press Tab in it", None));
        return out;
    }
    result
}

/// `cli._walk_the_keyboard`: press Tab through the page AFTER the verdict is decided and put `keyboard` on the result. A navigation that produced no document has no page to walk.
pub fn walk_the_keyboard(b: &Browser, page: &Page, state: &mut ActState, mut res: Value) -> Value {
    let reading = if crate::ax::truthy(res.get("navigation")) {
        unread("the navigation produced no document, so there was no page to press Tab in", None)
    } else {
        read(b, page, state, &Options::default())
    };
    crate::result::set(&mut res, "keyboard", reading);
    res
}

// ---------------------------------------------------------------------------------------------------------------- the shape of what comes back

/// `keyboard._count`: a non-negative int inside the clamp, else `None` (a bool is not a number; NaN and the infinities are not finite).
fn count(v: Option<&Value>) -> Option<i64> {
    let n = match v? {
        Value::Int(n) => *n,
        Value::Float(f) if f.is_finite() => f.round_ties_even() as i64,
        _ => return None,
    };
    (n >= 0).then_some(n.min(COUNT_LIMIT))
}

/// `keyboard._indexes`: a list of distinct ints below `n`; `None` when anything else.
fn indexes(v: Option<&Value>, n: i64) -> Option<Vec<i64>> {
    let Some(Value::List(items)) = v else { return None };
    if items.len() as i64 > n {
        return None;
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in items {
        let Value::Int(i) = item else { return None };
        if *i < 0 || *i >= n || !seen.insert(*i) {
            return None;
        }
        out.push(*i);
    }
    Some(out)
}

/// `keyboard._example`: one example rebuilt from the closed fields (strings escaped and cut), or `None` when it is not a mapping.
fn example(raw: &Value) -> Option<Value> {
    if !matches!(raw, Value::Dict(_)) {
        return None;
    }
    let field = |k: &str, limit: usize| Value::Str(raw.get(k).and_then(Value::as_str).map(|s| printable(s, limit)).unwrap_or_default());
    Some(Value::Dict(vec![("role".to_string(), field("role", ROLE_LIMIT)), ("name".to_string(), field("name", NAME_LIMIT)), ("tag".to_string(), field("tag", TAG_LIMIT))]))
}

/// The enumeration's answer rebuilt from its closed fields.
#[derive(Clone, Debug, PartialEq)]
pub struct Enumeration {
    pub n: i64,
    pub tabbable: Vec<i64>,
    pub negative: Vec<i64>,
    pub pointer_count: i64,
    pub pointer_examples: Vec<Value>,
    pub walked: i64,
    pub truncated: bool,
    pub inert_modal: i64,
}

/// `keyboard._validate_enum`: `None` when any field is wrong, and no count is trusted.
#[must_use]
pub fn validate_enum(got: &Value) -> Option<Enumeration> {
    if !matches!(got, Value::Dict(_)) {
        return None;
    }
    let n = count(got.get("n"))?;
    let pointer = count(got.get("pointer_count"))?;
    let walked = count(got.get("walked"))?;
    let Some(Value::Bool(truncated)) = got.get("truncated") else { return None };
    let tabbable = indexes(got.get("tabbable"), n)?;
    let negative = indexes(got.get("negative"), n)?;
    if tabbable.iter().any(|i| negative.contains(i)) {
        return None;
    }
    let Some(Value::List(examples)) = got.get("pointer_examples") else { return None };
    let kept: Vec<Value> = examples.iter().filter_map(example).take(MAX_EXAMPLES).collect();
    if kept.len() as i64 > pointer {
        return None;
    }
    let inert = match got.get("inert_modal") {
        None => 0,
        other => count(other)?,
    };
    Some(Enumeration { n, tabbable, negative, pointer_count: pointer, pointer_examples: kept, walked, truncated: *truncated, inert_modal: inert })
}

/// Where a focus read says the focused element lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameKind {
    Same,
    Cross,
}

/// `keyboard._validate_focus`: `(index, frame kind, has focus)`, or `None` when the answer is not one.
#[must_use]
pub fn validate_focus(got: &Value) -> Option<(i64, Option<FrameKind>, bool)> {
    if !matches!(got, Value::Dict(_)) {
        return None;
    }
    let Some(Value::Int(i)) = got.get("i") else { return None };
    if *i < -3 || *i > COUNT_LIMIT {
        return None;
    }
    let frame = match got.get("frame") {
        None | Some(Value::Null) => None,
        Some(Value::Str(s)) if s == "same" => Some(FrameKind::Same),
        Some(Value::Str(s)) if s == "cross" => Some(FrameKind::Cross),
        _ => return None,
    };
    let Some(Value::Bool(hf)) = got.get("hf") else { return None };
    Some((*i, frame, *hf))
}

// ---------------------------------------------------------------------------------------------------------------- the reading

/// One document the reading covers: the top (`fid` `None`) or a same-origin frame it can read.
struct Doc {
    fid: Option<String>,
    tabbable: Vec<i64>,
    negative: Vec<i64>,
    pointer_count: i64,
    pointer_examples: Vec<Value>,
    truncated: bool,
    inert_modal: i64,
}

type Key = (Option<String>, i64);

/// What one reading knows, kept where the cleanup that puts the page back can see it.
struct St {
    survey: frames::Survey,
    closed: Option<closed::ClosedRoots>,
    docs: Vec<Doc>,
    saved_scroll: Option<Vec<(Option<String>, bool)>>,
    /// Document ids (`None` for the top) whose state iris must delete.
    enumerated: Vec<Option<String>>,
    /// Keys in the order focus reached them.
    seen: Vec<Key>,
    presses: i64,
    mark: i64,
    unread_frames: i64,
    unread_roots: i64,
    /// The spec of a key an earlier step left down and this reading freed.
    released: Option<String>,
    deadline: Instant,
    hard: Instant,
}

impl St {
    fn new(budget: f64) -> St {
        let deadline = Instant::now() + Duration::from_secs_f64(budget);
        St {
            survey: frames::Survey::default(),
            closed: None,
            docs: Vec::new(),
            saved_scroll: None,
            enumerated: Vec::new(),
            seen: Vec::new(),
            presses: 0,
            mark: 0,
            unread_frames: 0,
            unread_roots: 0,
            released: None,
            deadline,
            hard: deadline + Duration::from_secs_f64(PRESS_GRACE),
        }
    }
}

fn secs_until(t: Instant) -> f64 {
    t.saturating_duration_since(Instant::now()).as_secs_f64()
}

/// `_left`: how long ONE call may wait: `cap`, or what is left of the reading's wall, and never under [`MIN_CALL`].
fn left(st: &St, cap: f64) -> f64 {
    MIN_CALL.max(cap.min(secs_until(st.hard)))
}

/// `_probe`: `expr` run in iris's world for the top document (with its closed roots in scope) or frame `fid`.
fn probe(b: &Browser, page: &Page, st: &St, fid: Option<&str>, expr: &str, timeout: f64) -> Result<Value, Fault> {
    let got = match fid {
        None => closed::evaluate_with(b, page, expr, st.closed.as_ref(), timeout),
        Some(f) => measure::probe_in(b, page, Some(f), expr, timeout),
    };
    got.map_err(|e| of_cdp(&e))
}

/// `_json`: the text a probe returned, parsed; `None` when it is not JSON text.
fn json(raw: &Value) -> Option<Value> {
    match raw {
        Value::Str(s) => iris_state::json::loads_probe(s.as_bytes()).ok(),
        _ => None,
    }
}

fn ask_focus(b: &Browser, page: &Page, st: &St, fid: Option<&str>) -> Result<(i64, Option<FrameKind>, bool), Fault> {
    let raw = probe(b, page, st, fid, &pagejs::keyboard_focus(), left(st, CALL_TIMEOUT))?;
    json(&raw).as_ref().and_then(validate_focus).ok_or_else(|| Fault::Browser("the page's answer to a focus read was not what the reading returns".to_string()))
}

/// Where focus is now.
#[derive(Clone, Debug, PartialEq)]
enum Where {
    El(Key),
    Anchor,
    /// The body holds it; the flag is whether the document still HAS focus.
    Body(bool),
    Blind,
}

fn where_now(b: &Browser, page: &Page, st: &St) -> Result<Where, Fault> {
    let (i, frame, top_has_focus) = ask_focus(b, page, st, None)?;
    if i == -3 {
        return Ok(Where::Anchor);
    }
    match frame {
        None => return Ok(if i == -1 { Where::Body(top_has_focus) } else { Where::El((None, i)) }),
        Some(FrameKind::Cross) => return Ok(Where::Blind),
        Some(FrameKind::Same) => {}
    }
    let mut holder: Option<Key> = None;
    for doc in &st.docs {
        let Some(fid) = doc.fid.as_deref() else { continue };
        let (j, inner, hf) = ask_focus(b, page, st, Some(fid))?;
        if hf && inner.is_none() {
            holder = Some((Some(fid.to_string()), j));
        }
    }
    if let Some(h) = holder {
        return Ok(Where::El(h));
    }
    // The frame element holds focus and no document iris reads does: an unread same-origin frame is where Tab went, and iris cannot say more; with none, it is the frame element itself.
    if st.unread_frames > 0 {
        return Ok(Where::Blind);
    }
    Ok(Where::El((None, i)))
}

/// `_walk`: press Tab until something ends the walk. `st.seen` and `st.presses` fill in.
fn walk(d: &mut dyn Drive, b: &Browser, page: &Page, st: &mut St, cap: i64, deadline: Instant) -> (Stop, Option<String>) {
    let mut first: Option<Key> = None;
    let mut last: Option<Key> = None;
    let mut seen: BTreeSet<Key> = BTreeSet::new();
    let (mut run, mut dropped) = (0_i64, 0_i64);
    loop {
        if st.presses >= cap {
            return (Stop::Cap, None);
        }
        if secs_until(deadline) <= 0.0 {
            return (Stop::Budget, None);
        }
        // THE BUDGET IS CHECKED BETWEEN PRESSES: a press that has started must finish and be released (a `keyUp` timing out on a jammed renderer is a stuck key), and one slow press can
        // overshoot it. So the press waits what is left of the wall (the budget plus `PRESS_GRACE`), never the full call timeout, and a release after a press that timed out waits
        // `RELEASE_TIMEOUT`, because a page that did not answer the key will not answer its release.
        let timeout = left(st, CALL_TIMEOUT);
        if let Err(r) = tap_key(d, "Tab", timeout, Some(RELEASE_TIMEOUT)) {
            return status_of(&of_raise(&r));
        }
        st.presses += 1;
        if d.dialog_mark() != st.mark {
            return (Stop::Dialog, None);
        }
        let at = match where_now(b, page, st) {
            Ok(w) => w,
            Err(f) => return status_of(&f),
        };
        match at {
            Where::Blind => return (Stop::Blind, None),
            Where::Body(has_focus) => {
                // Tab LEFT THE PAGE (the document no longer has focus: the browser's own UI has it) is a full cycle. Focus on the body while the document still HAS it is focus that was
                // DROPPED: the control was removed, disabled or blurred by the page, and the next Tab goes on from where it stood.
                if !has_focus {
                    return (Stop::Wrapped, None);
                }
                dropped += 1;
                if dropped >= TRAP_RUN {
                    return (Stop::Trap, None);
                }
                last = None;
            }
            Where::Anchor => {
                // Back at the start after reaching controls is a full cycle; never having left it is a Tab the page swallowed, which is a trap once it has happened enough.
                if first.is_some() {
                    return (Stop::Wrapped, None);
                }
                run += 1;
                if run >= TRAP_RUN {
                    return (Stop::Trap, None);
                }
            }
            Where::El(key) => {
                if last.as_ref() == Some(&key) {
                    run += 1;
                    if run >= TRAP_RUN {
                        return (Stop::Trap, None);
                    }
                    continue;
                }
                run = 0;
                dropped = 0;
                if first.is_none() {
                    first = Some(key.clone());
                } else if first.as_ref() == Some(&key) {
                    return (Stop::Wrapped, None);
                } else if seen.contains(&key) {
                    return (Stop::Loop, None);
                }
                seen.insert(key.clone());
                st.seen.push(key.clone());
                last = Some(key);
            }
        }
    }
}

/// What the walk found, kept where the cleanup cannot lose it.
struct Run {
    enumerated: bool,
    fault: Option<Fault>,
    outcome: (Stop, Option<String>),
    spent: f64,
    cap: Option<i64>,
    truncated: bool,
    /// `(tab_order, tabindex_negative)` counts once a full cycle finished.
    missing: Option<(i64, i64)>,
    replaced: i64,
    examples: Option<Vec<Value>>,
    restored: bool,
    restore_why: Option<String>,
    stuck: Option<Value>,
}

impl Run {
    fn new() -> Run {
        Run {
            enumerated: false,
            fault: None,
            outcome: (Stop::Error, Some("the walk did not start".to_string())),
            spent: 0.0,
            cap: None,
            truncated: false,
            missing: None,
            replaced: 0,
            examples: None,
            restored: true,
            restore_why: None,
            stuck: None,
        }
    }
}

/// `_frames_unread`: how many frames the survey could not read: the unread ones, past the caps, and inside an unread one.
fn frames_unread(sv: &frames::Survey) -> i64 {
    let n = sv.frames.iter().filter(|f| f.status == frames::Status::Unread).count() as i64;
    (n + sv.unexamined + sv.inside_unread).min(COUNT_LIMIT)
}

/// `_closed_reason`: why the closed shadow roots make the walk unreadable, or `None` when every root there is was resolved.
fn closed_reason(summary: &Value) -> Option<String> {
    if !matches!(summary, Value::Dict(_)) {
        return None;
    }
    if crate::ax::truthy(summary.get("blind")) {
        return Some("iris could not tell whether this page holds closed shadow roots, and controls inside one would be missed, so it cannot say which controls Tab skips".to_string());
    }
    if let Some(Value::Int(n)) = summary.get("unread") {
        if *n > 0 {
            return Some(format!("this page holds {} closed shadow root(s) iris could not read, so a count would not cover their controls", (*n).min(COUNT_LIMIT)));
        }
    }
    None
}

/// `_enumerate`: fill `st.docs` from the top document and each readable frame. `Ok(Some(reason))` when it cannot.
fn enumerate(b: &Browser, page: &Page, st: &mut St, opts: &Options) -> Result<Option<String>, Fault> {
    let expr = pagejs::keyboard_enum(opts.walk_limit, opts.cand_limit, MAX_EXAMPLES as i64);
    let raw = probe(b, page, st, None, &expr, left(st, ENUM_TIMEOUT))?;
    let top = json(&raw).as_ref().and_then(validate_enum);
    st.enumerated.push(None);
    let Some(top) = top else { return Ok(Some("the page's answer was not what the reading returns, so no count is trusted".to_string())) };
    st.docs.push(doc_of(None, top));
    let timeout = left(st, ENUM_TIMEOUT);
    let read = frames::read_each(b, page, &mut st.survey, "keyboard", &expr, timeout);
    for (index, value) in read {
        let id = st.survey.frames[index].id.clone();
        st.enumerated.push(id.clone());
        match validate_enum(&value) {
            None => st.survey.fail(index, "keyboard", "it answered something that is not a reading"),
            Some(e) => st.docs.push(doc_of(id, e)),
        }
    }
    st.unread_frames = frames_unread(&st.survey);
    st.unread_roots = st.closed.as_ref().map_or(0, |c| c.in_frames as i64).min(COUNT_LIMIT);
    Ok(None)
}

fn doc_of(fid: Option<String>, e: Enumeration) -> Doc {
    Doc { fid, tabbable: e.tabbable, negative: e.negative, pointer_count: e.pointer_count, pointer_examples: e.pointer_examples, truncated: e.truncated, inert_modal: e.inert_modal }
}

/// `_gone`: the ids among `ids` whose element left the document. A document that cannot be asked loses nothing (the walk's own restore reports the document); a dialog is raised.
fn gone(b: &Browser, page: &Page, st: &St, fid: Option<&str>, ids: &[i64]) -> Result<Vec<i64>, Fault> {
    let rows = match probe(b, page, st, fid, &pagejs::keyboard_gone(ids), left(st, ENUM_TIMEOUT)) {
        Ok(raw) => json(&raw),
        Err(Fault::Dialog) => return Err(Fault::Dialog),
        Err(_) => return Ok(Vec::new()),
    };
    Ok(match rows {
        Some(Value::List(items)) => items.iter().filter_map(|v| if let Value::Int(i) = v { Some(*i) } else { None }).collect(),
        _ => Vec::new(),
    })
}

/// `_names`: `[(doc index, control index, why)]` as examples, role, tag and name escaped and cut. A miss is a bare example.
fn names(b: &Browser, page: &Page, st: &St, picks: &[(usize, i64, &'static str)]) -> Result<Vec<Value>, Fault> {
    let mut by_doc: Vec<(Option<String>, Vec<i64>)> = Vec::new();
    for (doc, i, _) in picks {
        let fid = st.docs[*doc].fid.clone();
        match by_doc.iter_mut().find(|(f, _)| *f == fid) {
            Some((_, ids)) => ids.push(*i),
            None => by_doc.push((fid, vec![*i])),
        }
    }
    let mut got: Vec<(Option<String>, i64, Value)> = Vec::new();
    for (fid, ids) in &by_doc {
        let rows = match probe(b, page, st, fid.as_deref(), &pagejs::keyboard_names(ids), left(st, ENUM_TIMEOUT)) {
            Ok(raw) => json(&raw),
            Err(Fault::Dialog) => return Err(Fault::Dialog),
            Err(_) => None,
        };
        if let Some(Value::List(rows)) = rows {
            for row in rows {
                if let Some(Value::Int(i)) = row.get("i") {
                    got.push((fid.clone(), *i, row.clone()));
                }
            }
        }
    }
    Ok(picks
        .iter()
        .map(|(doc, i, why)| {
            let fid = &st.docs[*doc].fid;
            let row = got.iter().rev().find(|(f, j, _)| f == fid && j == i).map(|(_, _, r)| r.clone()).unwrap_or(Value::Dict(Vec::new()));
            let mut e = example(&row).unwrap_or(Value::Dict(Vec::new()));
            e.insert("why", Value::Str((*why).to_string()));
            e
        })
        .collect())
}

/// `_walk_page`: enumerate, anchor, press, and (on a full cycle) work out what was never focused. Fills `run`.
fn walk_page(d: &mut dyn Drive, b: &Browser, page: &Page, st: &mut St, run: &mut Run, opts: &Options) -> Result<(), Fault> {
    if let Some(why) = enumerate(b, page, st, opts)? {
        return Err(Fault::Unreadable(why));
    }
    let tabbable: i64 = st.docs.iter().map(|d| d.tabbable.len() as i64).sum();
    let pointer: i64 = st.docs.iter().map(|d| d.pointer_count).sum();
    run.cap = Some(cap_for(tabbable + pointer).min(opts.max_presses));
    run.truncated = st.docs.iter().any(|d| d.truncated);
    run.enumerated = true;
    if run.truncated {
        run.outcome = (Stop::Truncated, None);
        return Ok(());
    }
    if where_now(b, page, st)? == Where::Blind {
        return Err(Fault::Unreadable("focus sits inside a frame iris cannot read, so the walk could not put it back".to_string()));
    }
    st.saved_scroll = Some(frame_reads::scroll_save_with(b, page, &st.survey, true, left(st, frames::CALL_TIMEOUT)));
    for index in (0..st.docs.len()).rev() {
        let fid = st.docs[index].fid.clone();
        let raw = probe(b, page, st, fid.as_deref(), &pagejs::keyboard_start(fid.is_none()), left(st, ENUM_TIMEOUT))?;
        if json(&raw).as_ref().and_then(|v| v.get("ok")) != Some(&Value::Bool(true)) {
            return Err(Fault::Browser("a document could not be prepared for the walk".to_string()));
        }
    }
    let t0 = Instant::now();
    let deadline = st.deadline;
    let cap = run.cap.unwrap_or(HARD_CAP);
    run.outcome = walk(d, b, page, st, cap, deadline);
    run.spent = t0.elapsed().as_secs_f64();
    if run.outcome.0 != Stop::Wrapped {
        return Ok(());
    }
    let focused: BTreeSet<Key> = st.seen.iter().cloned().collect();
    let mut tab: Vec<(usize, i64, &'static str)> = Vec::new();
    let mut neg: Vec<(usize, i64, &'static str)> = Vec::new();
    for (k, doc) in st.docs.iter().enumerate() {
        let mut t = doc.tabbable.clone();
        t.sort_unstable();
        tab.extend(t.into_iter().filter(|i| !focused.contains(&(doc.fid.clone(), *i))).map(|i| (k, i, "tab_order")));
    }
    for (k, doc) in st.docs.iter().enumerate() {
        let mut n = doc.negative.clone();
        n.sort_unstable();
        neg.extend(n.into_iter().filter(|i| !focused.contains(&(doc.fid.clone(), *i))).map(|i| (k, i, "tabindex_negative")));
    }
    // A control the page took out of the document while Tab was moving has no identity left to judge.
    let mut gone_set: BTreeSet<(usize, i64)> = BTreeSet::new();
    for k in 0..st.docs.len() {
        let ids: Vec<i64> = tab.iter().chain(neg.iter()).filter(|(dd, _, _)| *dd == k).map(|(_, i, _)| *i).collect();
        if !ids.is_empty() {
            for i in gone(b, page, st, st.docs[k].fid.as_deref(), &ids)? {
                gone_set.insert((k, i));
            }
        }
    }
    run.replaced = gone_set.len() as i64;
    tab.retain(|(k, i, _)| !gone_set.contains(&(*k, *i)));
    neg.retain(|(k, i, _)| !gone_set.contains(&(*k, *i)));
    run.missing = Some((tab.len() as i64, neg.len() as i64));
    let picks: Vec<(usize, i64, &'static str)> = tab.into_iter().chain(neg).take(MAX_EXAMPLES).collect();
    run.examples = Some(if picks.is_empty() { Vec::new() } else { names(b, page, st, &picks)? });
    Ok(())
}

/// `_restore`: put the page back. `(ok, why)`; never fails. The top document first, then each frame in tree order. ONE ALLOWANCE FOR ALL OF IT ([`RESTORE_ALLOWANCE`]): the first call that
/// times out, or the first one reached after the allowance is spent, ends the restore: `(false, why)`, and the reading is unmeasured.
fn restore(b: &Browser, page: &Page, st: &St) -> (bool, Option<String>) {
    let (mut ok, mut why): (bool, Option<String>) = (true, None);
    let until = Instant::now() + Duration::from_secs_f64(RESTORE_ALLOWANCE);
    let gave_up = format!("the page did not answer inside the {RESTORE_ALLOWANCE} s the restore is allowed, so iris gave up putting it back");
    for fid in &st.enumerated {
        let budget = secs_until(until);
        if budget <= 0.05 {
            return (false, why.or(Some(gave_up)));
        }
        match probe(b, page, st, fid.as_deref(), &pagejs::keyboard_end(), budget) {
            Err(Fault::Dialog) => {
                ok = false;
                why = why.or(Some("a JavaScript dialog blocks the page".to_string()));
            }
            Err(Fault::Timeout) => return (false, why.or(Some(gave_up))),
            Err(_) => {
                ok = false;
                why = why.or(Some("a document could not be asked".to_string()));
            }
            Ok(raw) => {
                if json(&raw).as_ref().and_then(|v| v.get("ok")) != Some(&Value::Bool(true)) {
                    ok = false;
                    why = why.or(Some("focus did not read as it did before the walk".to_string()));
                }
            }
        }
    }
    if let Some(saved) = &st.saved_scroll {
        let moved = frame_reads::scroll_restore_until(b, page, saved, until);
        if !moved.is_empty() {
            ok = false;
            let said = if Instant::now() < until { "a scroller would not go back to where it was".to_string() } else { gave_up };
            why = why.or(Some(said));
        }
    }
    (ok, why)
}

/// `_free_the_stuck_key`: release what an EARLIER step left down before anything is pressed, or an `unread()` reading saying it could not.
fn free_the_stuck_key(d: &mut dyn Drive, st: &mut St) -> Option<Value> {
    let timeout = left(st, CALL_TIMEOUT);
    let freed = match release_stuck(d, timeout) {
        Ok(f) => f,
        Err(Raise::Dialog { .. }) => return Some(unread("a JavaScript dialog was open, so the page could not be asked", None)),
        Err(r) if r.is_browser_error() => {
            return Some(unread(&format!("an earlier step left an input held and iris could not release it ({}), so it pressed nothing", flat(&r.message(), 120)), None));
        }
        Err(r) => return Some(unread(&unreadable_reason(&of_raise(&r)), None)),
    };
    let freed = freed?;
    let what = printable(&str_of(freed.record.get("spec")), 20);
    let kind = if freed.record.get("kind").and_then(Value::as_str) == Some("key") { "key" } else { "mouse button" };
    if !freed.released {
        return Some(unread(
            &format!(
                "the {what} {kind} is STILL HELD DOWN in the browser (an earlier step left it down and iris could not release it now: {}), so nothing was pressed beside it",
                flat(freed.why.as_deref().filter(|w| !w.is_empty()).unwrap_or("no reason given"), 160)
            ),
            None,
        ));
    }
    if freed.dialog.is_some() {
        return Some(unread(&format!("releasing the {what} {kind} an earlier step left down opened a JavaScript dialog, so the page could not be walked"), None));
    }
    st.released = Some(what);
    None
}

/// `keyboard.read`: walk the keyboard once and say what it found, or an [`unread`] reading when it could not. `state` is the browser's own record of what is held down (a fresh one for a
/// one-shot run); every number is validated and clamped, non-finite first, and a value that was replaced is said in the reason.
pub fn read(b: &Browser, page: &Page, state: &mut ActState, opts: &Options) -> Value {
    let mut notes: Vec<String> = Vec::new();
    let budget = match numeric::clamped("budget", &Value::Float(opts.budget), Number::Float(BUDGET), Number::Float(MIN_BUDGET), Number::Float(MAX_BUDGET), Cast::Float, true) {
        Ok(c) => {
            notes.extend(c.note);
            match c.value {
                Number::Float(f) => f,
                Number::Int(n) => n as f64,
            }
        }
        Err(_) => BUDGET,
    };
    let max_presses = match numeric::clamped("max_presses", &Value::Int(opts.max_presses), Number::Int(HARD_CAP), Number::Int(1), Number::Int(HARD_CAP), Cast::Int, true) {
        Ok(c) => {
            notes.extend(c.note);
            match c.value {
                Number::Int(n) => n,
                Number::Float(f) => f as i64,
            }
        }
        Err(_) => HARD_CAP,
    };
    let opts = Options { budget, max_presses, ..*opts };
    let mut st = St::new(budget);
    let mut d = RealDrive::new(b, page, state);
    read_inner(&mut d, b, page, &mut st, &opts, &notes)
}

fn read_inner(d: &mut RealDrive<'_>, b: &Browser, page: &Page, st: &mut St, opts: &Options, notes: &[String]) -> Value {
    if d.pending_dialog().is_some() {
        return unread("a JavaScript dialog was open, so the page could not be asked", None);
    }
    if let Some(refused) = free_the_stuck_key(d, st) {
        return refused;
    }
    st.mark = d.dialog_mark();
    st.survey = frames::survey(b, page);
    if !st.survey.measured {
        return unread(&format!("the page's frames could not be surveyed, so iris could not say where Tab goes: {}", flat(st.survey.reason.as_deref().unwrap_or("unknown"), 160)), None);
    }
    st.closed = Some(closed::discover(b, page));
    let summary = st.closed.as_ref().map_or(Value::Null, closed::ClosedRoots::summary);
    let out = if let Some(why) = closed_reason(&summary) {
        unread(&why, None)
    } else {
        let mut run = Run::new();
        if let Err(f) = walk_page(d, b, page, st, &mut run, opts) {
            run.fault = Some(f);
        }
        let (ok, why) = restore(b, page, st);
        run.restored = ok;
        run.restore_why = why;
        run.stuck = stuck_input(&*d);
        build(st, &run, notes, opts.budget)
    };
    if let Some(mut c) = st.closed.take() {
        c.release(b, page);
    }
    out
}

/// `_build`: the reading, from what the run found and whether the page went back.
fn build(st: &St, run: &Run, notes: &[String], budget: f64) -> Value {
    if let Some(stuck) = &run.stuck {
        return unread(
            &format!(
                "the {} key is STILL HELD DOWN in the browser (it was pressed for the walk and the release failed: {}), so the reading is not trusted; the next input verb frees it",
                printable(&str_of(stuck.get("spec")), 20),
                flat(&match stuck.get("why") {
                    Some(w) if crate::ax::truthy(Some(w)) => str_of(Some(w)),
                    _ => "no reason given".to_string(),
                }, 160)
            ),
            Some(run.restored),
        );
    }
    if let (Some(f), false) = (&run.fault, run.enumerated) {
        return unread(&unreadable_reason(f), Some(run.restored));
    }
    if !run.restored {
        return unread(&format!("the page could not be put back as it was found ({}), so the reading is not trusted", run.restore_why.as_deref().unwrap_or("unknown")), Some(false));
    }
    let (status, detail) = match &run.fault {
        Some(f) => status_of(f),
        None => run.outcome.clone(),
    };
    let pointer_total: i64 = st.docs.iter().map(|d| d.pointer_count).sum();
    let examples: Vec<Value> = st.docs.iter().flat_map(|d| d.pointer_examples.iter().cloned()).collect();
    let walked = status != Stop::Truncated;
    let finished = status == Stop::Wrapped && !run.truncated;
    let tabbable: i64 = st.docs.iter().map(|d| d.tabbable.len() as i64).sum();
    let judged = finished && run.missing.is_some();
    // WHAT IT COULD NOT READ makes every count a lower bound: a frame iris did not enter, a closed root inside a frame, a control the page took away mid-walk. `clean` is a finished walk with a
    // zero that nothing hides: never a bare 0 beside an unread scope.
    let unread_scope = st.unread_frames > 0 || st.unread_roots > 0;
    let dropped = if judged { Some(run.replaced.min(COUNT_LIMIT)) } else { None };
    let mut out: Vec<(String, Value)> = RESULT_KEYS.iter().map(|k| ((*k).to_string(), Value::Null)).collect();
    let mut put = |k: &str, v: Value| {
        if let Some(slot) = out.iter_mut().find(|(n, _)| n == k) {
            slot.1 = v;
        }
    };
    put("measured", Value::Bool(true));
    put("finished", Value::Bool(finished));
    put("stopped", Value::Str(status.word().to_string()));
    put("candidates", Value::Int(tabbable));
    put("focused", if walked { Value::Int(st.seen.iter().filter(|k| k.1 >= 0).count() as i64) } else { Value::Null });
    put("never_focused", Value::List(Vec::new()));
    put("clean", Value::Bool(false));
    put("dropped", dropped.map_or(Value::Null, Value::Int));
    put(
        "pointer_only",
        Value::Dict(vec![
            ("count".to_string(), Value::Int(pointer_total.min(COUNT_LIMIT))),
            ("examples".to_string(), Value::List(examples.into_iter().take(MAX_EXAMPLES).collect())),
            ("at_least".to_string(), Value::Bool(run.truncated || unread_scope)),
        ]),
    );
    put("presses", Value::Int(st.presses));
    put("cap", run.cap.map_or(Value::Null, Value::Int));
    put("budget_spent", Value::Float(round2(run.spent)));
    put("unread_frames", Value::Int(st.unread_frames));
    put("unread_roots", Value::Int(st.unread_roots));
    put("released_stuck", st.released.clone().map_or(Value::Null, Value::Str));
    put("traps", if walked { Value::Dict(vec![("focus_trap".to_string(), Value::Bool(status == Stop::Trap))]) } else { Value::Null });
    put("restored", Value::Bool(true));
    let mut never_count: Option<i64> = None;
    let mut by: Option<(i64, i64)> = None;
    let mut at_least = false;
    if let (true, Some((t, n))) = (judged, run.missing) {
        let count = (t + n).min(COUNT_LIMIT);
        never_count = Some(count);
        by = Some((t, n));
        at_least = unread_scope || dropped.is_some_and(|d| d > 0);
        put("never_focused", Value::List(run.examples.clone().unwrap_or_default()));
        put("never_focused_count", Value::Int(count));
        put("never_focused_by", Value::Dict(vec![("tab_order".to_string(), Value::Int(t)), ("tabindex_negative".to_string(), Value::Int(n))]));
        put("at_least", Value::Bool(at_least));
        put("clean", Value::Bool(count == 0 && !at_least));
    }
    let inert: i64 = st.docs.iter().map(|d| d.inert_modal).sum();
    let facts = Facts {
        presses: st.presses,
        focused: if walked { Some(st.seen.iter().filter(|k| k.1 >= 0).count() as i64) } else { None },
        finished,
        candidates: tabbable,
        never_count,
        by,
        at_least,
        pointer_count: pointer_total.min(COUNT_LIMIT),
        pointer_at_least: run.truncated || unread_scope,
        unread_frames: st.unread_frames,
        unread_roots: st.unread_roots,
        released: st.released.clone(),
    };
    let sentence = sentence(&facts, status, detail.as_deref(), budget, run.replaced, inert, notes);
    put("reason", Value::Str(printable(&sentence, text::REASON_LIMIT)));
    Value::Dict(out)
}

/// `round(x, 2)`: correctly rounded from the exact value.
fn round2(x: f64) -> f64 {
    format!("{x:.2}").parse().unwrap_or(0.0)
}

/// What the sentence reads of a reading (`_sentence(out, ...)` reads these from the dict).
struct Facts {
    presses: i64,
    focused: Option<i64>,
    finished: bool,
    candidates: i64,
    never_count: Option<i64>,
    by: Option<(i64, i64)>,
    at_least: bool,
    pointer_count: i64,
    pointer_at_least: bool,
    unread_frames: i64,
    unread_roots: i64,
    released: Option<String>,
}

/// `_sentence`: the one line a caller quotes. Counts only: no string of the page's goes into it.
fn sentence(f: &Facts, status: Stop, detail: Option<&str>, budget: f64, replaced: i64, inert_modal: i64, notes: &[String]) -> String {
    let n = f.presses;
    let focused = f.focused.unwrap_or(0);
    let mut bits: Vec<String> = Vec::new();
    if f.finished {
        let (t, neg) = f.by.unwrap_or((0, 0));
        bits.push(format!(
            "Tab walked a full cycle in {n} press(es) and stopped on {focused} element(s); {} tabbable control(s) were listed and {}{} never took focus ({t} in the tab order, {neg} taken out with tabindex=-1)",
            f.candidates,
            if f.at_least { "at least " } else { "" },
            f.never_count.unwrap_or(0)
        ));
    } else {
        bits.push(match status {
            Stop::Truncated => format!("the element walk stopped at {WALK_LIMIT} elements (or {CAND_LIMIT} controls), so controls past it were not listed and no key was pressed"),
            Stop::Wrapped => "the walk completed a cycle but the element walk stopped short, so it cannot say which controls Tab skips".to_string(),
            Stop::Cap => format!("the walk stopped after {n} press(es), the cap for this page, with {focused} control(s) focused (a lower bound), so it cannot say which controls Tab skips"),
            Stop::Budget => format!("the walk spent its {budget:.1} s budget after {n} press(es) with {focused} control(s) focused (a lower bound), so it cannot say which controls Tab skips"),
            Stop::Trap => format!(
                "focus stopped moving after {n} press(es): the same control kept it for {TRAP_RUN} presses in a row, or a loop that does not contain the start (a focus trap), so the controls past it were not tested"
            ),
            Stop::Loop => format!(
                "Tab came back after {n} press(es) to a control that is not the first one it reached (a loop that excludes the start: a modal or widget cycling inside itself, a script sending focus back, or a page that wraps to a different control than it began at), so it cannot say which controls Tab skips"
            ),
            Stop::Blind => format!("focus entered a frame iris cannot read after {n} press(es), so the presses inside it cannot be counted and the walk is not finished"),
            Stop::Dialog => format!("a JavaScript dialog opened while Tab was pressed (after {n} press(es)), so the walk stopped unfinished"),
            Stop::Error => format!("the walk stopped after {n} press(es): {}", flat(detail.filter(|d| !d.is_empty()).unwrap_or("an error"), 160)),
        });
    }
    bits.push(format!("{}{} control(s) look clickable (cursor:pointer) and Tab cannot reach them", if f.pointer_at_least { "at least " } else { "" }, f.pointer_count));
    if f.unread_frames > 0 {
        bits.push(format!("{} frame(s) were not entered, so their controls are not counted", f.unread_frames));
    }
    if f.unread_roots > 0 {
        bits.push(format!("{} closed shadow root(s) inside frames were not entered, so their controls are not counted", f.unread_roots));
    }
    if replaced > 0 {
        bits.push(format!("{replaced} listed control(s) left the page or were disabled while Tab was moving (the page changed them) and were not judged"));
    }
    if f.finished && f.at_least {
        bits.push("so the never-focused count is a lower bound and this reading is not clean".to_string());
    }
    if let Some(r) = f.released.as_deref().filter(|r| !r.is_empty()) {
        bits.push(format!("released {r}, which an earlier step left held down, before walking"));
    }
    if inert_modal > 0 {
        bits.push(format!("{inert_modal} control(s) outside an open modal dialog are inert and were not judged"));
    }
    bits.extend(notes.iter().cloned());
    bits.join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Value {
        iris_state::json::loads(text.as_bytes()).expect("json")
    }

    #[test]
    fn the_cap_is_twice_the_candidates_plus_twenty_and_never_over_three_hundred() {
        assert_eq!(cap_for(0), 20);
        assert_eq!(cap_for(5), 30);
        assert_eq!(cap_for(140), 300);
        assert_eq!(cap_for(10_000), 300);
    }

    #[test]
    fn a_count_is_a_non_negative_number_inside_the_clamp() {
        assert_eq!(count(Some(&Value::Int(4))), Some(4));
        assert_eq!(count(Some(&Value::Float(2.5))), Some(2));
        assert_eq!(count(Some(&Value::Float(3.5))), Some(4));
        assert_eq!(count(Some(&Value::Int(-1))), None);
        assert_eq!(count(Some(&Value::Bool(true))), None);
        assert_eq!(count(Some(&Value::Float(f64::INFINITY))), None);
        assert_eq!(count(Some(&Value::Str("3".into()))), None);
        assert_eq!(count(Some(&Value::Int(i64::MAX))), Some(COUNT_LIMIT));
        assert_eq!(count(None), None);
    }

    #[test]
    fn an_enumeration_with_a_wrong_field_is_no_reading() {
        let good = parse(r#"{"n": 3, "tabbable": [0, 2], "negative": [1], "pointer_count": 1, "pointer_examples": [{"role": "", "name": "x", "tag": "div"}], "walked": 9, "truncated": false, "inert_modal": 0}"#);
        let e = validate_enum(&good).expect("a reading");
        assert_eq!((e.n, e.tabbable.clone(), e.negative.clone(), e.pointer_count, e.walked), (3, vec![0, 2], vec![1], 1, 9));
        let bad = |s: &str| validate_enum(&parse(s)).is_none();
        // an index past the list, a repeat, one in both lists, a bool where a number goes, more examples than the count says, a count that is not a number
        assert!(bad(r#"{"n": 3, "tabbable": [3], "negative": [], "pointer_count": 0, "pointer_examples": [], "walked": 1, "truncated": false}"#));
        assert!(bad(r#"{"n": 3, "tabbable": [1, 1], "negative": [], "pointer_count": 0, "pointer_examples": [], "walked": 1, "truncated": false}"#));
        assert!(bad(r#"{"n": 3, "tabbable": [1], "negative": [1], "pointer_count": 0, "pointer_examples": [], "walked": 1, "truncated": false}"#));
        assert!(bad(r#"{"n": 3, "tabbable": [true], "negative": [], "pointer_count": 0, "pointer_examples": [], "walked": 1, "truncated": false}"#));
        assert!(bad(r#"{"n": 3, "tabbable": [], "negative": [], "pointer_count": 0, "pointer_examples": [{"role": "a"}], "walked": 1, "truncated": false}"#));
        assert!(bad(r#"{"n": "3", "tabbable": [], "negative": [], "pointer_count": 0, "pointer_examples": [], "walked": 1, "truncated": false}"#));
        assert!(bad(r#"{"n": 3, "tabbable": [], "negative": [], "pointer_count": 0, "pointer_examples": [], "walked": 1, "truncated": 0}"#));
    }

    #[test]
    fn a_focus_read_is_an_index_a_frame_kind_and_a_flag_or_nothing() {
        assert_eq!(validate_focus(&parse(r#"{"i": -1, "frame": null, "hf": true}"#)), Some((-1, None, true)));
        assert_eq!(validate_focus(&parse(r#"{"i": 4, "frame": "same", "hf": false}"#)), Some((4, Some(FrameKind::Same), false)));
        assert_eq!(validate_focus(&parse(r#"{"i": -3, "frame": "cross", "hf": true}"#)), Some((-3, Some(FrameKind::Cross), true)));
        for bad in [r#"{"i": -4, "frame": null, "hf": true}"#, r#"{"i": 1, "frame": "other", "hf": true}"#, r#"{"i": 1, "frame": null, "hf": 1}"#, r#"{"i": true, "frame": null, "hf": true}"#, r#"{"gone": true}"#] {
            assert_eq!(validate_focus(&parse(bad)), None, "{bad}");
        }
    }

    #[test]
    fn a_reading_that_was_not_taken_has_every_count_null_and_never_a_zero() {
        let r = unread("no page was walked", None);
        for k in RESULT_KEYS {
            let v = r.get(k).unwrap_or_else(|| panic!("{k} is missing"));
            match k {
                "measured" | "finished" => assert_eq!(v, &Value::Bool(false), "{k}"),
                "reason" => assert_eq!(v, &Value::Str("no page was walked".into())),
                "never_focused" => assert_eq!(v, &Value::List(Vec::new())),
                _ => assert_eq!(v, &Value::Null, "{k}"),
            }
        }
        assert_eq!(unread("x", Some(false)).get("restored"), Some(&Value::Bool(false)));
    }

    #[test]
    fn the_floor_adds_a_key_only_to_a_verdict_of_a_run_that_asked() {
        let verdict = Value::Dict(vec![("verdict".to_string(), Value::Str("unverified".into()))]);
        let floored = keyboard_floor(verdict.clone(), true);
        assert_eq!(floored.get("keyboard").and_then(|k| k.get("measured")), Some(&Value::Bool(false)));
        assert_eq!(keyboard_floor(verdict.clone(), false), verdict, "a run that did not ask is untouched");
        let rows = Value::Dict(vec![("rows".to_string(), Value::List(Vec::new()))]);
        assert_eq!(keyboard_floor(rows.clone(), true), rows, "no verdict, no key");
        let has = Value::Dict(vec![("verdict".to_string(), Value::Str("pass".into())), ("keyboard".to_string(), Value::Null)]);
        assert_eq!(keyboard_floor(has.clone(), true), has, "a key that is there is never replaced");
    }

    fn facts() -> Facts {
        Facts { presses: 6, focused: Some(5), finished: true, candidates: 5, never_count: Some(0), by: Some((0, 0)), at_least: false, pointer_count: 0, pointer_at_least: false, unread_frames: 0, unread_roots: 0, released: None }
    }

    #[test]
    fn the_sentence_is_the_pythons_for_a_clean_cycle_and_names_what_was_left_unread() {
        assert_eq!(
            sentence(&facts(), Stop::Wrapped, None, 3.0, 0, 0, &[]),
            "Tab walked a full cycle in 6 press(es) and stopped on 5 element(s); 5 tabbable control(s) were listed and 0 never took focus (0 in the tab order, 0 taken out with tabindex=-1); 0 control(s) look clickable (cursor:pointer) and Tab cannot reach them"
        );
        let f = Facts { never_count: Some(2), by: Some((1, 1)), at_least: true, pointer_at_least: true, pointer_count: 3, unread_frames: 2, unread_roots: 1, released: Some("Shift".into()), ..facts() };
        let s = sentence(&f, Stop::Wrapped, None, 3.0, 4, 2, &["budget was not finite, using 3.0".to_string()]);
        assert!(s.contains("and at least 2 never took focus (1 in the tab order, 1 taken out with tabindex=-1)"), "{s}");
        assert!(s.contains("at least 3 control(s) look clickable"), "{s}");
        assert!(s.contains("2 frame(s) were not entered"), "{s}");
        assert!(s.contains("1 closed shadow root(s) inside frames were not entered"), "{s}");
        assert!(s.contains("4 listed control(s) left the page or were disabled while Tab was moving"), "{s}");
        assert!(s.contains("so the never-focused count is a lower bound and this reading is not clean"), "{s}");
        assert!(s.contains("released Shift, which an earlier step left held down, before walking"), "{s}");
        assert!(s.contains("2 control(s) outside an open modal dialog are inert and were not judged"), "{s}");
        assert!(s.ends_with("budget was not finite, using 3.0"), "{s}");
    }

    #[test]
    fn an_unfinished_walk_says_why_and_gives_no_count() {
        let f = Facts { finished: false, never_count: None, by: None, ..facts() };
        assert!(sentence(&f, Stop::Cap, None, 3.0, 0, 0, &[]).starts_with("the walk stopped after 6 press(es), the cap for this page, with 5 control(s) focused (a lower bound)"));
        assert!(sentence(&f, Stop::Budget, None, 3.0, 0, 0, &[]).starts_with("the walk spent its 3.0 s budget after 6 press(es)"));
        assert!(sentence(&f, Stop::Trap, None, 3.0, 0, 0, &[]).starts_with("focus stopped moving after 6 press(es): the same control kept it for 6 presses in a row"));
        assert!(sentence(&f, Stop::Loop, None, 3.0, 0, 0, &[]).starts_with("Tab came back after 6 press(es) to a control that is not the first one it reached"));
        assert!(sentence(&f, Stop::Blind, None, 3.0, 0, 0, &[]).starts_with("focus entered a frame iris cannot read after 6 press(es)"));
        assert!(sentence(&f, Stop::Dialog, None, 3.0, 0, 0, &[]).starts_with("a JavaScript dialog opened while Tab was pressed (after 6 press(es))"));
        assert!(sentence(&f, Stop::Error, Some("the page did not answer in time"), 3.0, 0, 0, &[]).starts_with("the walk stopped after 6 press(es): the page did not answer in time"));
        assert!(sentence(&f, Stop::Truncated, None, 3.0, 0, 0, &[]).starts_with("the element walk stopped at 50000 elements (or 3000 controls)"));
    }

    #[test]
    fn every_fault_has_the_status_and_the_unread_reason_the_python_gives_it() {
        assert_eq!(status_of(&Fault::Dialog), (Stop::Dialog, None));
        assert_eq!(status_of(&Fault::World).1.as_deref(), Some("the isolated world was lost mid-walk"));
        assert_eq!(status_of(&Fault::Timeout).1.as_deref(), Some("the page did not answer in time"));
        assert_eq!(status_of(&Fault::Browser("boom".into())).1.as_deref(), Some("the browser could not be asked: boom"));
        assert_eq!(status_of(&Fault::Other("ValueError")).1.as_deref(), Some("iris raised ValueError"));
        assert_eq!(unreadable_reason(&Fault::Timeout), "the page did not answer in time");
        assert_eq!(unreadable_reason(&Fault::Browser("secret detail".into())), "the browser could not be asked");
        assert_eq!(unreadable_reason(&Fault::Other("ValueError")), "iris raised ValueError while reading the keyboard");
        assert_eq!(unreadable_reason(&Fault::Unreadable("because".into())), "because");
    }

    #[test]
    fn closed_roots_the_top_document_could_not_read_make_the_reading_unreadable() {
        assert!(closed_reason(&parse(r#"{"found": 0, "read": 0, "unread": 0, "blind": null, "why": null}"#)).is_none());
        assert!(closed_reason(&parse(r#"{"found": null, "read": 0, "unread": 0, "blind": "no", "why": null}"#)).unwrap().starts_with("iris could not tell whether this page holds closed shadow roots"));
        assert!(closed_reason(&parse(r#"{"found": 2, "read": 0, "unread": 2, "blind": null, "why": null}"#)).unwrap().starts_with("this page holds 2 closed shadow root(s) iris could not read"));
    }

    #[test]
    fn the_wall_gives_a_call_what_is_left_and_never_under_the_floor() {
        let mut st = St::new(3.0);
        assert!(left(&st, 5.0) > 4.9 && left(&st, 5.0) <= 5.0, "{}", left(&st, 5.0));
        st.hard = Instant::now();
        assert!((left(&st, 5.0) - MIN_CALL).abs() < 1e-9, "a spent wall still lets a reply that is on its way arrive");
        assert_eq!(worst_case(3.0), 10.0);
    }

    #[test]
    fn a_round_to_two_places_is_the_pythons() {
        assert!((round2(0.014_9) - 0.01).abs() < 1e-12);
        assert!((round2(0.015_1) - 0.02).abs() < 1e-12);
        assert!((round2(2.0) - 2.0).abs() < 1e-12);
    }
}
