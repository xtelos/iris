//! `iris/timeline_schema.py` (P8-45 stage 1): the sidecar `timeline`'s shape and the PURE validator for it, and `python3 -m iris.timeline_schema` as `iris timeline validate` (SPEC C-26).
//!
//! Where it lives, and why. The validator is pure (no browser, no clock, a file only to rehash a film), so it could sit in `iris-script`; it sits here because `--film` rehashes with SHA-256 and
//! `iris-script` takes no crypto crate on purpose (`ring` is already in the lock file through this crate), and because it reads the sidecar the recorder of this crate writes. Its two
//! other halves are not new: the document-side bounds of `id`, `ramp` and `still` are `iris_script::screenplay`'s (`author_id_problem`, `speed_problem`, `STILLS_MAX`), the JSON reading
//! is `iris_script::pyjson` (the frozen interpreter's own decoder and its refusal sentences) and the printing is `iris_script::pyrepr` (`%r`).
//!
//! A RECORDING IS NEVER EVIDENCE, and so a timeline is not either: nothing in the judge imports this. A problem it reports is a defect in the TIMELINE, never in the page.
//!
//! The frozen Python is the oracle for every sentence and for the ORDER of them (a sidecar's problems are printed in the order the checks find them), so every check below sits where the
//! Python's does, and Python's own semantics are kept where they decide an answer: a bool is an `int` for `isinstance(x, int)` where the Python does not exclude it (`frame`, a click's
//! `n`), `1 == True == 1.0` where a value is compared with `==` or `in (True, False, None)` (a version of `1.0`, a `scheme_ok` of `1`), a set or a dict key raises `TypeError` for a
//! list or a dict (a region named `[]`: "the validator could not finish (TypeError: unhashable type: 'list')", after the problems found so far), an int is an int in `round` and in a
//! tuple's `%r`, and a bare `NaN` (which `json.load` reads) is the one interpreter-wide object, so two of them are equal inside a container or a set and unequal as bare operands.
//!
//! **Numbers.** A time is a [`crate::pynum::Pn`]: an integer is EXACT, as in the interpreter, and an int and a float compare exactly (P8-45 review 1, F3: an integer past 2^53 used to be compared
//! as a float, so a mark-order document the frozen validator rejects passed). Where the Python meets a float in arithmetic an int is rounded to one (`a > z + TIME_EPS`), and so it is here.
//! The sums and products of a rect's fractions and CSS boxes are exact for two ints too (`check_box`, `zoom_crop`: `x + w`, `fraction * extent`), where a double loses a cancellation. What stays a double
//! is a number compared with a small constant alone (a still's dpr and scale, a zoom factor, a track's seconds): a rounded int cannot cross a constant it is nowhere near.
//!
//! **Not replicated, named:** a value nested past about 985 containers that a message quotes (the Python's `repr` runs out of stack there: "the validator could not finish (RecursionError ...)").
//! It is not reachable from a sidecar a recorder wrote.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use iris_script::pyjson::{self, LoadError};
use iris_script::pyrepr::{plen, repr_or_big, str_of, str_repr};
use iris_script::screenplay::{author_id_problem, id_ok, speed_problem};
use iris_verdict::Value;

use crate::measure::py_round;
use crate::pynum::Pn;

/// `timeline_schema.VERSION`.
pub const VERSION: i64 = 1;
/// `timeline_schema.NOT_RUN_STATES`: a step the replay never began.
pub const NOT_RUN_STATES: [&str; 2] = ["unverified:take-deadline", "unverified:unknown-step"];
/// `timeline_schema.ID_MAX`.
pub const ID_MAX: usize = 64;
/// `timeline_schema.REGION_NAMES_MAX`.
pub const REGION_NAMES_MAX: usize = 8;
/// `timeline_schema.CURSOR_SAMPLES_MAX`.
pub const CURSOR_SAMPLES_MAX: usize = 600;
/// `timeline_schema.CLICKS_MAX`.
pub const CLICKS_MAX: usize = 200;
/// `timeline_schema.CHAPTER_LABEL_MAX`.
pub const CHAPTER_LABEL_MAX: usize = 80;
/// `timeline_schema.LINE_RECTS_MAX`.
pub const LINE_RECTS_MAX: usize = 8;
/// `timeline_schema.OPENED_PAGES_MAX`.
pub const OPENED_PAGES_MAX: usize = 8;
/// `timeline_schema.MARKS_MAX`.
pub const MARKS_MAX: usize = 64;
/// `timeline_schema.TRACK_SECONDS_MIN` and `_MAX`.
pub const TRACK_SECONDS_MIN: f64 = 0.1;
pub const TRACK_SECONDS_MAX: f64 = 10.0;
/// `timeline_schema.TRACK_SAMPLES_MAX`.
pub const TRACK_SAMPLES_MAX: usize = 60;
/// `timeline_schema.MARK_SLACK`.
pub const MARK_SLACK: f64 = 0.05;
/// `timeline_schema.GAP_TAG_MAX`, `FILM_GAPS_MAX`, `IDLE_GAPS_MAX`, `SERVER_BUSY_GAPS_MAX`.
pub const GAP_TAG_MAX: i128 = 4096;
pub const FILM_GAPS_MAX: usize = 96;
pub const IDLE_GAPS_MAX: usize = 2000;
pub const SERVER_BUSY_GAPS_MAX: usize = 256;
/// `timeline_schema.IDLE_MIN_SECONDS` and `SERVER_BUSY_MIN_SECONDS`.
pub const IDLE_MIN_SECONDS: f64 = 0.1;
pub const SERVER_BUSY_MIN_SECONDS: f64 = 0.25;
/// `timeline_schema.TIME_EPS`, `FRAC_EPS`, `CSS_EPS`.
pub const TIME_EPS: f64 = 1e-3;
pub const FRAC_EPS: f64 = 2e-6;
pub const CSS_EPS: f64 = 0.06;
/// `timeline_schema.STILL_PIXELS_MAX`, `STILL_DPR_MAX`.
pub const STILL_PIXELS_MAX: i128 = 40_000_000;
pub const STILL_DPR_MAX: f64 = 4.0;
/// `timeline_schema.STILL_BYTES_MAX`.
pub const STILL_BYTES_MAX: i128 = 24 << 20;
/// `timeline_schema.STILL_ID_MAX`.
pub const STILL_ID_MAX: usize = 48;
/// How many containers deep a sidecar may nest before `python3 -m iris.timeline_schema` ends in `RecursionError` (measured: 990 load, 991 do not).
pub const MAX_NESTING: usize = 990;
/// `timeline_schema.PROBLEM_LINE_MAX`: the longest line `main` prints for one problem.
pub const PROBLEM_LINE_MAX: usize = 300;

const RECT_SOURCES: [&str; 3] = ["locator", "text-range", "unresolved"];
const MARK_SOURCES: [&str; 3] = ["locator", "text-range", "unresolved"];
const ID_SOURCES: [&str; 2] = ["author", "position"];
const READ_MOMENTS: [&str; 3] = ["after-act", "after-dwell", "gate"];
const CAPTION_PLACES: [&str; 3] = ["top", "bottom", "auto"];
const OPENED_PAGE_STATES: [&str; 2] = ["open", "closed"];
const GAP_WHYS: [&str; 9] = ["shield", "card", "no-frames", "dialog", "tab-switch", "viewport", "idle", "overflow", "server-busy"];
const CALL_GAP_WHYS: [&str; 2] = ["idle", "overflow"];
const BUSY_GAP_WHYS: [&str; 1] = ["server-busy"];
const LIVE_FORBIDDEN_KEYS: [&str; 9] = ["value", "text", "typed", "typed_text", "keys", "password", "secret", "detail", "reading"];
const MARK_TIMES: [&str; 4] = ["t_installed", "t_last_absent", "t_first_visible", "t_watched_until"];
const MARK_ORDER: [(&str, &str); 6] = [
    ("t_installed", "t_last_absent"),
    ("t_installed", "t_first_visible"),
    ("t_last_absent", "t_first_visible"),
    ("t_first_visible", "t_watched_until"),
    ("t_last_absent", "t_watched_until"),
    ("t_installed", "t_watched_until"),
];

/// A problem list; `Res` is the Python's exception: `Err("TypeError: unhashable type: 'list'")` ends the run with that text.
type Problems = Vec<String>;
type Res = Result<(), String>;

static NULL: Value = Value::Null;

// ---------------------------------------------------------------------------------------------------------------------
// Python's value semantics, where the validator's answer depends on them
// ---------------------------------------------------------------------------------------------------------------------

/// `d.get(key)`: a missing key and a `null` are the same `None`.
fn get<'a>(v: &'a Value, key: &str) -> &'a Value {
    v.get(key).unwrap_or(&NULL)
}

fn has(v: &Value, key: &str) -> bool {
    v.get(key).is_some()
}

fn is_dict(v: &Value) -> bool {
    matches!(v, Value::Dict(_))
}

fn is_none(v: &Value) -> bool {
    matches!(v, Value::Null)
}

fn is_true(v: &Value) -> bool {
    matches!(v, Value::Bool(true))
}

fn is_false(v: &Value) -> bool {
    matches!(v, Value::Bool(false))
}

fn is_bool(v: &Value) -> bool {
    matches!(v, Value::Bool(_))
}

/// `repr(v)` (`%r`); a number too long to print cannot have been read.
fn r(v: &Value) -> String {
    repr_or_big(v)
}

/// A Python `bool(v)`.
fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Int(i) => *i != 0,
        Value::BigInt(_) => true,
        Value::Float(f) => *f != 0.0,
        Value::Str(s) => !s.is_empty(),
        Value::List(l) => !l.is_empty(),
        Value::Dict(d) => !d.is_empty(),
    }
}

/// `isinstance(v, str) and v`.
fn text_nonempty(v: &Value) -> bool {
    matches!(v, Value::Str(s) if !s.is_empty())
}

/// `numeric.is_finite_number`, as the `f64` the Python's arithmetic turns it into: a real, finite number that is not a bool.
fn num(v: &Value) -> Option<f64> {
    match v {
        Value::Int(i) => Some(*i as f64),
        Value::BigInt(d) => d.parse::<f64>().ok().filter(|f| f.is_finite()),
        Value::Float(f) if f.is_finite() => Some(*f),
        _ => None,
    }
}

/// `isinstance(v, int) and not isinstance(v, bool)`, as a (saturated) integer.
fn int_of(v: &Value) -> Option<i128> {
    match v {
        Value::Int(i) => Some(i128::from(*i)),
        Value::BigInt(d) => Some(if d.starts_with('-') { i128::MIN } else { i128::MAX }),
        _ => None,
    }
}

/// `isinstance(v, int)`: a bool counts (the places the Python does not exclude one).
fn pyint_of(v: &Value) -> Option<i128> {
    match v {
        Value::Bool(b) => Some(i128::from(*b)),
        other => int_of(other),
    }
}

/// `_int_from(v, low)`.
fn int_from(v: &Value, low: i128) -> bool {
    int_of(v).is_some_and(|n| n >= low)
}

/// `_time_ok(v)`: `None` or a finite number from 0.
fn time_ok(v: &Value) -> bool {
    is_none(v) || num(v).is_some_and(|x| x >= 0.0)
}

/// `a > b + TIME_EPS`: `b + TIME_EPS` is a float (an int `b` is rounded to one), and `a` is compared with it EXACTLY, as the interpreter does.
fn after(a: &Pn, b: &Pn) -> bool {
    a.gt_f(b.plus(TIME_EPS))
}

/// `a < b - TIME_EPS`, the same way.
fn before(a: &Pn, b: &Pn) -> bool {
    a.lt_f(b.minus(TIME_EPS))
}

/// `valid_id(v)`.
fn valid_id(v: &Value) -> bool {
    matches!(v, Value::Str(s) if id_ok(s))
}

fn in_strs(v: &Value, set: &[&str]) -> bool {
    matches!(v, Value::Str(s) if set.contains(&s.as_str()))
}

/// `"(" + repr of each + ")"` for a tuple of strings, as `%s` prints a module constant.
fn tup(items: &[&str]) -> String {
    let parts: Vec<String> = items.iter().map(|s| str_repr(s)).collect();
    if parts.len() == 1 { format!("({},)", parts[0]) } else { format!("({})", parts.join(", ")) }
}

/// What two values are as a dict key or a set member (`hash` and `==`): `1`, `1.0` and `True` are one, a NaN is the one interpreter-wide NaN.
#[derive(PartialEq, Eq, Hash, Clone, Debug)]
enum Key {
    Null,
    Int(String),
    Frac(u64),
    Nan,
    Inf(bool),
    Str(String),
}

/// `hash(v)`'s identity, or the `TypeError` text for a list or a dict.
fn key_of(v: &Value) -> Result<Key, String> {
    match v {
        Value::Null => Ok(Key::Null),
        Value::Str(s) => Ok(Key::Str(s.clone())),
        Value::List(_) => Err("TypeError: unhashable type: 'list'".to_string()),
        Value::Dict(_) => Err("TypeError: unhashable type: 'dict'".to_string()),
        other => Ok(num_key(other).unwrap_or(Key::Null)),
    }
}

fn num_key(v: &Value) -> Option<Key> {
    match v {
        Value::Bool(b) => Some(Key::Int(if *b { "1" } else { "0" }.to_string())),
        Value::Int(i) => Some(Key::Int(i.to_string())),
        Value::BigInt(d) => Some(Key::Int(d.clone())),
        Value::Float(f) => Some(if f.is_nan() {
            Key::Nan
        } else if f.is_infinite() {
            Key::Inf(*f > 0.0)
        } else if f.fract() == 0.0 {
            let text = format!("{f:.0}");
            Key::Int(if text == "-0" { "0".to_string() } else { text })
        } else {
            Key::Frac(f.to_bits())
        }),
        _ => None,
    }
}

/// `a == b` for a bare operand (a NaN is never equal to anything) and, with `nested`, inside a container or a tuple (the identity shortcut makes the one NaN equal to itself).
fn py_eq(a: &Value, b: &Value, nested: bool) -> bool {
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Str(x), Value::Str(y)) => x == y,
        (Value::List(x), Value::List(y)) => x.len() == y.len() && x.iter().zip(y).all(|(p, q)| py_eq(p, q, true)),
        (Value::Dict(x), Value::Dict(y)) => x.len() == y.len() && x.iter().all(|(k, v)| y.iter().any(|(k2, v2)| k == k2 && py_eq(v, v2, true))),
        _ => match (num_key(a), num_key(b)) {
            (Some(Key::Nan), Some(Key::Nan)) => nested,
            (Some(p), Some(q)) => p == q,
            _ => false,
        },
    }
}

/// `x in (True, False, None)`.
fn is_tri(v: &Value) -> bool {
    is_none(v) || num_key(v).is_some_and(|k| k == Key::Int("0".into()) || k == Key::Int("1".into()))
}

/// The film's length on the compositor clock, as a number and as the text `%r` makes of the value it came from.
#[derive(Clone)]
struct Film {
    /// The length as the Python holds it (an int stays an exact int: [`Pn`]).
    p: Pn,
    text: String,
}

// ---------------------------------------------------------------------------------------------------------------------
// the rect
// ---------------------------------------------------------------------------------------------------------------------

/// `_check_box`: `{fractions, css}`, four finite numbers each, the fractions inside [0, 1], the css agreeing with them through `view`. Whether the vectors were readable.
fn check_box(where_: &str, boxed: &Value, view: Option<(Pn, Pn)>, p: &mut Problems) -> bool {
    let fr = get(boxed, "fractions");
    let css = get(boxed, "css");
    let mut vecs: Vec<Vec<Pn>> = Vec::new();
    for (label, vec) in [("fractions", fr), ("css", css)] {
        let nums = match vec {
            Value::List(items) if items.len() == 4 => items.iter().map(Pn::of).collect::<Option<Vec<Pn>>>(),
            _ => None,
        };
        match nums {
            Some(n) => vecs.push(n),
            None => {
                p.push(format!("{where_}: rect.{label} must be four finite numbers, got {}", r(vec)));
                return false;
            }
        }
    }
    let (f, c) = (&vecs[0], &vecs[1]);
    let (x, y, w, h) = (&f[0], &f[1], &f[2], &f[3]);
    // `min(x, y, w, h) < -FRAC_EPS or max(x, y, w, h) > 1 + FRAC_EPS`, each compared exactly
    if f.iter().any(|v| v.lt_f(-FRAC_EPS)) || f.iter().any(|v| v.gt_f(1.0 + FRAC_EPS)) {
        p.push(format!("{where_}: rect.fractions {} leave [0, 1]", r(fr)));
    }
    if w.le_f(0.0) || h.le_f(0.0) {
        p.push(format!("{where_}: rect.fractions {} have no size", r(fr)));
    }
    if x.add(w).gt_f(1.0 + FRAC_EPS) || y.add(h).gt_f(1.0 + FRAC_EPS) {
        p.push(format!("{where_}: rect.fractions {} run past the frame", r(fr)));
    }
    if let Some((vw, vh)) = &view {
        let css_items = match css {
            Value::List(items) => items.as_slice(),
            _ => &[],
        };
        for (i, (axis, extent)) in [("width", vw), ("height", vh)].into_iter().enumerate() {
            for j in [i, i + 2] {
                let want = f[j].mul(extent);
                if c[j].sub(&want).abs().gt_f(CSS_EPS + extent.f() * FRAC_EPS) {
                    p.push(format!("{where_}: rect.css[{j}]={} disagrees with fractions[{j}]*viewport_css.{axis}={:.3}", r(&css_items[j]), want.f()));
                }
            }
        }
    }
    true
}

/// `{width, height}` both finite numbers above 0.
fn view_of(v: &Value) -> Option<(Pn, Pn)> {
    if !is_dict(v) {
        return None;
    }
    let (w, h) = (Pn::of(get(v, "width"))?, Pn::of(get(v, "height"))?);
    (w.gt_f(0.0) && h.gt_f(0.0)).then_some((w, h))
}

/// `isinstance(frame, dict) and isinstance(w, int) and isinstance(h, int)` with the bool exclusion of a rect's frame (`bools_count` false) or without it (a timeline's `frame`).
fn frame_ok(frame: &Value, bools_count: bool) -> bool {
    if !is_dict(frame) {
        return false;
    }
    let pick = |v: &Value| if bools_count { pyint_of(v) } else { int_of(v) };
    match (pick(get(frame, "width")), pick(get(frame, "height"))) {
        (Some(w), Some(h)) => w > 0 && h > 0,
        _ => false,
    }
}

/// `_check_rect`: one rect object, consistent with itself.
fn check_rect(where_: &str, rect: &Value, p: &mut Problems, scroll_unread: bool) {
    if !is_dict(rect) {
        p.push(format!("{where_}: rect is not an object"));
        return;
    }
    let view = get(rect, "viewport_css");
    let view_ok = view_of(view);
    if view_ok.is_none() {
        p.push(format!("{where_}: rect.viewport_css must be {{width, height}} greater than 0, got {}", r(view)));
    }
    if !check_box(where_, rect, view_ok.clone(), p) {
        return;
    }
    // `lines` and `rects` belong to a wrapped text range
    let lines = get(rect, "lines");
    if !is_none(lines) && !int_from(lines, 1) {
        p.push(format!("{where_}: rect.lines must be a whole number from 1, got {}", r(lines)));
    }
    let rects = get(rect, "rects");
    if !is_none(rects) {
        match rects {
            Value::List(items) if items.len() <= LINE_RECTS_MAX => {
                match int_of(lines) {
                    Some(n) if n > 1 => {
                        if items.len() as i128 > n {
                            p.push(format!("{where_}: rect.rects holds {} lines for {}", items.len(), r(lines)));
                        }
                    }
                    _ => p.push(format!("{where_}: rect.rects without rect.lines above 1")),
                }
                for (i, line) in items.iter().enumerate() {
                    if !is_dict(line) {
                        p.push(format!("{where_}: rect.rects[{i}] is not an object"));
                    } else {
                        check_box(&format!("{where_}.rects[{i}]"), line, view_ok.clone(), p);
                    }
                }
            }
            _ => p.push(format!("{where_}: rect.rects is a list of at most {LINE_RECTS_MAX} lines")),
        }
    }
    let frame = get(rect, "frame");
    if !frame_ok(frame, false) {
        p.push(format!("{where_}: rect.frame must be {{width, height}} in whole film pixels, got {}", r(frame)));
    }
    let scroll = get(rect, "scroll");
    if scroll_unread && is_none(scroll) {
        if !text_nonempty(get(rect, "scroll_reason")) {
            p.push(format!("{where_}: rect.scroll is null with no scroll_reason"));
        }
    } else {
        let ok = matches!(scroll, Value::List(items) if items.len() == 2 && items.iter().all(|v| num(v).is_some()));
        if !ok {
            let note = if scroll_unread { " (or null on a gate read)" } else { "" };
            p.push(format!("{where_}: rect.scroll must be [x, y]{note}, got {}", r(scroll)));
        }
    }
    if !is_bool(get(rect, "clipped")) {
        p.push(format!("{where_}: rect.clipped must be true or false"));
    }
}

/// `_check_read`: a `target` or a `regions[]` entry: a rect or a null WITH a reason, and where it came from.
fn check_read(where_: &str, read: &Value, ran: bool, p: &mut Problems, require_name: bool, end_of_film: Option<&Film>) {
    if !is_dict(read) {
        p.push(format!("{where_} is not an object"));
        return;
    }
    if require_name && !valid_id(get(read, "name")) {
        p.push(format!("{where_}: name {} is not a usable name", r(get(read, "name"))));
    }
    if !in_strs(get(read, "source"), &RECT_SOURCES) {
        p.push(format!("{where_}: source {} is none of {}", r(get(read, "source")), tup(&RECT_SOURCES)));
    }
    if !ran {
        p.push(format!("{where_}: a step that did not run carries a rect read"));
    }
    if !in_strs(get(read, "moment"), &READ_MOMENTS) {
        p.push(format!("{where_}: moment {} is none of {}", r(get(read, "moment")), READ_MOMENTS.join(", ")));
    }
    let t = get(read, "t");
    if !time_ok(t) {
        p.push(format!("{where_}: t {} is not a time", r(t)));
    } else if let (Some(film), Some(tf)) = (end_of_film, Pn::of(t)) {
        if after(&tf, &film.p) {
            p.push(format!("{where_}: t {} is after the film ends ({})", r(t), film.text));
        }
    }
    let rect = get(read, "rect");
    if is_none(rect) {
        if !text_nonempty(get(read, "reason")) {
            p.push(format!("{where_}: a rect that could not be read is null WITH a reason"));
        }
    } else {
        check_rect(where_, rect, p, matches!(get(read, "moment"), Value::Str(s) if s == "gate"));
    }
    // `zoom_crop`: the crop the film showed while the read was taken, or null for none
    let crop = get(read, "zoom_crop");
    if !is_none(crop) {
        let vals: Option<Vec<Pn>> = if is_dict(crop) { ["x", "y", "w", "h"].iter().map(|k| Pn::of(get(crop, k))).collect() } else { None };
        match vals {
            None => p.push(format!("{where_}: zoom_crop must be {{x, y, w, h}} of finite numbers or null")),
            Some(v) => {
                let (x, y, w, h) = (&v[0], &v[1], &v[2], &v[3]);
                if x.lt_f(-FRAC_EPS) || y.lt_f(-FRAC_EPS) || w.le_f(0.0) || h.le_f(0.0) || x.add(w).gt_f(1.0 + FRAC_EPS) || y.add(h).gt_f(1.0 + FRAC_EPS) {
                    p.push(format!("{where_}: zoom_crop {} is not a box inside the frame", r(crop)));
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// a step row
// ---------------------------------------------------------------------------------------------------------------------

fn check_forbidden(where_: &str, row: &Value, p: &mut Problems) {
    for key in LIVE_FORBIDDEN_KEYS {
        if has(row, key) {
            p.push(format!("{where_}: a live row carries {}, and a live row never carries what a caller typed", str_repr(key)));
        }
    }
}

fn check_live_row(where_: &str, row: &Value, p: &mut Problems) {
    check_forbidden(where_, row, p);
    let call = get(row, "call");
    if !int_from(call, 1) {
        p.push(format!("{where_}: a live row names the tool call that made it (call, a whole number from 1), got {}", r(call)));
    }
    if !text_nonempty(get(row, "tool")) {
        p.push(format!("{where_}: a live row names its tool"));
    }
    if has(row, "sensitive") && !is_bool(get(row, "sensitive")) {
        p.push(format!("{where_}: sensitive must be true or false, got {}", r(get(row, "sensitive"))));
    }
    if has(row, "window_approx") && !is_bool(get(row, "window_approx")) {
        p.push(format!("{where_}: window_approx must be true or false, got {}", r(get(row, "window_approx"))));
    }
    for key in ["ref", "role", "name"] {
        let v = get(row, key);
        if !is_none(v) && !matches!(v, Value::Str(_)) {
            p.push(format!("{where_}: {key} is text or null, got {}", r(v)));
        }
    }
}

/// `^[0-9a-f]{64}$` (a `$` also matches before one trailing newline).
fn hex64(s: &str) -> bool {
    let body = s.strip_suffix('\n').unwrap_or(s);
    body.len() == 64 && body.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// `STILL_PATH.match(path)`: `^[^/\\\x00]{1,255}\.stills/[0-9]{2,}-[A-Za-z0-9_-]{0,48}\.png$`.
fn still_path(path: &str) -> bool {
    let body = path.strip_suffix('\n').unwrap_or(path);
    let Some((head, tail)) = body.split_once('/') else { return false };
    let Some(film) = head.strip_suffix(".stills") else { return false };
    let n = plen(film);
    if !(1..=255).contains(&n) || film.contains('\\') || film.contains('\0') {
        return false;
    }
    if tail.contains('/') {
        return false;
    }
    let digits = tail.bytes().take_while(u8::is_ascii_digit).count();
    if digits < 2 {
        return false;
    }
    let Some(rest) = tail[digits..].strip_prefix('-') else { return false };
    let Some(id) = rest.strip_suffix(".png") else { return false };
    id.len() <= STILL_ID_MAX && id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

/// `x in STILL_SCALES` (`(1, 2, 3)`): by value, so `2.0` and `True` (for 1) are in.
fn in_still_scales(v: &Value) -> Option<f64> {
    let k = num_key(v)?;
    ["1", "2", "3"].iter().position(|s| k == Key::Int((*s).to_string())).map(|i| (i + 1) as f64)
}

/// `a * b` of two positive decimal integers as decimal text (the pixel count of a still whose width is past `i128`).
fn mul_decimal(a: &str, b: &str) -> String {
    let (x, y): (Vec<u32>, Vec<u32>) = (a.bytes().rev().map(|c| u32::from(c - b'0')).collect(), b.bytes().rev().map(|c| u32::from(c - b'0')).collect());
    let mut out = vec![0u32; x.len() + y.len() + 1];
    for (i, dx) in x.iter().enumerate() {
        for (j, dy) in y.iter().enumerate() {
            out[i + j] += dx * dy;
        }
    }
    let mut carry = 0;
    for d in &mut out {
        let v = *d + carry;
        *d = v % 10;
        carry = v / 10;
    }
    while out.len() > 1 && out.last() == Some(&0) {
        out.pop();
    }
    out.iter().rev().map(|d| char::from(b'0' + *d as u8)).collect()
}

/// A positive integer value's decimal text.
fn decimal_of(v: &Value) -> String {
    match v {
        Value::Int(i) => i.to_string(),
        Value::BigInt(d) => d.clone(),
        _ => "0".to_string(),
    }
}

/// `_check_still`: a PNG taken once after a step's effect and dwell, or null WITH a reason. `evidence` is `False` and nothing else.
fn check_still(where_: &str, row: &Value, ran: bool, regions: &Value, p: &mut Problems) {
    let still = get(row, "still");
    let reason = get(row, "still_reason");
    if !is_none(reason) && !text_nonempty(reason) {
        p.push(format!("{where_}: still_reason must be text or null"));
    }
    if is_none(still) {
        return;
    }
    if !ran {
        p.push(format!("{where_}: a step that did not run carries a still"));
    }
    if !is_none(reason) {
        p.push(format!("{where_}: a step with a still carries a still_reason ({})", r(reason)));
    }
    if !is_dict(still) {
        p.push(format!("{where_}: still is an object or null"));
        return;
    }
    let where_ = format!("{where_}.still");
    if !is_false(get(still, "evidence")) {
        p.push(format!("{where_}: evidence must be false, got {} (a still is never verification evidence)", r(get(still, "evidence"))));
    }
    let path = get(still, "path");
    let path_ok = matches!(path, Value::Str(s) if still_path(s) && !format!("/{s}").contains("/../"));
    if !path_ok {
        p.push(format!("{where_}: path {} is not `<film>.stills/<NN>-<id>.png`", r(path)));
    }
    let (w, h) = (get(still, "width"), get(still, "height"));
    if !(int_from(w, 1) && int_from(h, 1)) {
        p.push(format!("{where_}: width and height are whole pixels from 1"));
    } else {
        let (wi, hi) = (int_of(w).unwrap_or(0), int_of(h).unwrap_or(0));
        let small = matches!((w, h), (Value::Int(_), Value::Int(_)));
        let product = if small { (wi * hi).to_string() } else { mul_decimal(&decimal_of(w), &decimal_of(h)) };
        let over = if small { wi * hi > STILL_PIXELS_MAX } else { true };
        if over {
            p.push(format!("{where_}: {} by {} is {product} pixels, the bound is {STILL_PIXELS_MAX}", r(w), r(h)));
        }
    }
    let asked = get(still, "scale_asked");
    let asked_in = in_still_scales(asked);
    if asked_in.is_none() || is_bool(asked) {
        p.push(format!("{where_}: scale_asked {} is none of (1, 2, 3)", r(asked)));
    }
    // `scale` is the PNG's width over the WINDOW's width in CSS pixels, and `dpr` the device ratio the browser drew it at
    let dpr_value = get(still, "dpr");
    let dpr = num(dpr_value).filter(|d| *d > 0.0 && *d <= STILL_DPR_MAX);
    if dpr.is_none() {
        p.push(format!("{where_}: dpr {} is not a device ratio above 0 and at most 4", r(dpr_value)));
    }
    let scale_value = get(still, "scale");
    match num(scale_value).filter(|s| *s > 0.0 && *s <= 3.0 * STILL_DPR_MAX) {
        None => p.push(format!("{where_}: scale {} is not the PNG's width over the window's", r(scale_value))),
        Some(scale) => {
            if let (Some(d), Some(a)) = (dpr, asked_in) {
                let want = a * d;
                if (scale - want).abs() > 0.05 * want {
                    p.push(format!(
                        "{where_}: scale {} is not scale_asked {} times dpr {} (the PNG's width over the window's)",
                        r(scale_value),
                        r(asked),
                        r(dpr_value)
                    ));
                }
            }
        }
    }
    let size = get(still, "bytes");
    if !int_from(size, 1) || int_of(size).is_some_and(|n| n > STILL_BYTES_MAX) {
        p.push(format!("{where_}: bytes {} is not a size from 1 to {STILL_BYTES_MAX}", r(size)));
    }
    let sha = get(still, "sha256");
    if !matches!(sha, Value::Str(s) if hex64(s)) {
        p.push(format!("{where_}: sha256 must be 64 lowercase hex characters, got {}", r(sha)));
    }
    let t = get(still, "t");
    if !time_ok(t) {
        p.push(format!("{where_}: t {} is not a time", r(t)));
    } else {
        let (start, end) = (get(row, "start"), get(row, "end"));
        if let (Some(tf), Some(s)) = (Pn::of(t), Pn::of(start)) {
            if before(&tf, &s) {
                p.push(format!("{where_}: t {} is before the step's start {}", r(t), r(start)));
            }
        }
        if let (Some(tf), Some(e)) = (Pn::of(t), Pn::of(end)) {
            if after(&tf, &e) {
                p.push(format!("{where_}: t {} is after the step's end {}", r(t), r(end)));
            }
        }
        if let Value::List(items) = regions {
            for (i, region) in items.iter().enumerate() {
                let rt = if is_dict(region) { get(region, "t") } else { &NULL };
                if let (Some(tf), Some(rf)) = (Pn::of(t), Pn::of(rt)) {
                    if before(&tf, &rf) {
                        p.push(format!(
                            "{where_}: t {} is before regions[{i}]'s read ({}), so the still was not taken at the moment the regions were",
                            r(t),
                            r(rt)
                        ));
                    }
                }
            }
        }
    }
}

/// `_check_opened_pages`: a step's `opened_pages`, `opened_pages_total` and `download` (P7-28): what the act reported, copied.
fn check_opened_pages(where_: &str, row: &Value, p: &mut Problems) {
    if has(row, "opened_pages") || has(row, "opened_pages_total") {
        let (pages_v, total) = (get(row, "opened_pages"), get(row, "opened_pages_total"));
        let pages: &[Value] = match pages_v {
            Value::List(items) => {
                if items.len() > OPENED_PAGES_MAX {
                    p.push(format!("{where_}: {} opened_pages, the bound is {OPENED_PAGES_MAX}", items.len()));
                }
                items
            }
            _ => {
                p.push(format!("{where_}: opened_pages is not a list"));
                &[]
            }
        };
        if !int_of(total).is_some_and(|t| t >= pages.len() as i128) {
            p.push(format!("{where_}: opened_pages_total {} is not a whole number from {} (the pages listed)", r(total), pages.len()));
        }
        for (i, page) in pages.iter().take(OPENED_PAGES_MAX + 1).enumerate() {
            let at = format!("{where_}.opened_pages[{i}]");
            if !is_dict(page) {
                p.push(format!("{at} is not an object"));
                continue;
            }
            if !in_strs(get(page, "state"), &OPENED_PAGE_STATES) {
                p.push(format!("{at}: state {} is none of {}", r(get(page, "state")), tup(&OPENED_PAGE_STATES)));
            }
            if !is_bool(get(page, "closed_by_iris")) {
                p.push(format!("{at}: closed_by_iris must be true or false"));
            }
            if !is_tri(get(page, "scheme_ok")) {
                p.push(format!("{at}: scheme_ok must be true, false or null"));
            }
            if is_false(get(page, "scheme_ok")) && !text_nonempty(get(page, "scheme")) {
                p.push(format!("{at}: a refused scheme is named in scheme"));
            }
            if is_false(get(page, "scheme_ok")) && !is_none(get(page, "title")) {
                p.push(format!("{at}: a refused page carries no title"));
            }
        }
    }
    if has(row, "download") {
        let dl = get(row, "download");
        if !is_dict(dl) {
            p.push(format!("{where_}: download is not an object"));
        } else if !is_false(get(dl, "written")) {
            p.push(format!("{where_}: download.written must be false, iris saves nothing"));
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// marks, gaps and the clock
// ---------------------------------------------------------------------------------------------------------------------

/// `_check_track`: a mark's `track`: its rect sampled over a bounded window after it first showed.
fn check_track(where_: &str, track: &Value, mark: &Value, film: Option<&Film>, p: &mut Problems) {
    if !is_dict(track) {
        p.push(format!("{where_}.track is not an object"));
        return;
    }
    if !is_true(get(mark, "seen")) {
        p.push(format!("{where_}: a track on a mark that is not seen"));
    }
    let seconds = get(track, "seconds");
    if !num(seconds).is_some_and(|s| TRACK_SECONDS_MIN - 1e-9 <= s && s <= TRACK_SECONDS_MAX + 1e-9) {
        p.push(format!("{where_}.track.seconds {} is not {} to {}", r(seconds), "0.1", "10.0"));
    }
    let view = get(track, "viewport_css");
    if view_of(view).is_none() {
        p.push(format!("{where_}.track.viewport_css must be {{width, height}} greater than 0, got {}", r(view)));
    }
    let Value::List(samples) = get(track, "samples") else {
        p.push(format!("{where_}.track.samples is not a list"));
        return;
    };
    if samples.len() > TRACK_SAMPLES_MAX {
        p.push(format!("{where_}.track.samples holds {}, the bound is {TRACK_SAMPLES_MAX}", samples.len()));
    }
    let raw = get(track, "raw_count");
    if !int_from(raw, 0) || int_of(raw).is_some_and(|n| n < samples.len() as i128) {
        p.push(format!("{where_}.track.raw_count {} is not a count of at least the {} samples kept", r(raw), samples.len()));
    }
    let (first, until) = (Pn::of(get(mark, "t_first_visible")), Pn::of(get(mark, "t_watched_until")));
    let mut prior: Option<Pn> = None;
    for (i, sample) in samples.iter().take(TRACK_SAMPLES_MAX + 1).enumerate() {
        let vals: Option<Vec<Pn>> = match sample {
            Value::List(items) if items.len() == 7 => items.iter().map(Pn::of).collect(),
            _ => None,
        };
        let Some(v) = vals.filter(|v| v[0].ge_f(0.0) && v[3].ge_f(0.0) && v[4].ge_f(0.0)) else {
            p.push(format!("{where_}.track.samples[{i}] is [t, x, y, w, h, scroll_x, scroll_y] of finite numbers"));
            break;
        };
        if prior.as_ref().is_some_and(|pr| before(&v[0], pr)) {
            p.push(format!("{where_}.track.samples[{i}] runs backwards in time"));
            break;
        }
        prior = Some(v[0].clone());
        if first.as_ref().is_some_and(|f| before(&v[0], f)) || until.as_ref().is_some_and(|u| after(&v[0], u)) || film.is_some_and(|f| after(&v[0], &f.p)) {
            p.push(format!("{where_}.track.samples[{i}] is outside the time the mark was watched"));
            break;
        }
    }
}

/// `_check_marks`: timed appearance inside a step, banked in the page and read once.
fn check_marks(marks: &Value, steps: &[Value], film: Option<&Film>, p: &mut Problems) -> Res {
    let Value::List(items) = marks else {
        p.push("marks is not a list".to_string());
        return Ok(());
    };
    if items.len() > MARKS_MAX {
        p.push(format!("marks holds {}, the bound is {MARKS_MAX}", items.len()));
    }
    let mut by_n: HashMap<i128, &Value> = HashMap::new();
    for row in steps {
        if is_dict(row) {
            if let Some(n) = int_of(get(row, "n")).filter(|n| *n >= 1) {
                by_n.insert(n, row);
            }
        }
    }
    let mut prior_n: Option<i128> = None;
    let mut names: HashSet<(Key, String)> = HashSet::new();
    for (i, mark) in items.iter().take(MARKS_MAX + 1).enumerate() {
        let where_ = format!("marks[{i}]");
        if !is_dict(mark) {
            p.push(format!("{where_} is not an object"));
            continue;
        }
        let nv = get(mark, "n");
        let n_int = int_of(nv).filter(|n| *n >= 1);
        let step = n_int.and_then(|n| by_n.get(&n).copied());
        match (n_int, step) {
            (None, _) => p.push(format!("{where_}: n must be a whole number from 1, got {}", r(nv))),
            (Some(_), None) => p.push(format!("{where_}: names step {}, which the timeline does not have", r(nv))),
            (Some(n), Some(step)) => {
                if is_false(get(step, "ran")) {
                    p.push(format!("{where_}: step {} is a step that did not run, and carries no mark", r(nv)));
                }
                if !py_eq(get(mark, "step_id"), get(step, "id"), false) {
                    p.push(format!("{where_}: step_id {} is not step {}'s id ({})", r(get(mark, "step_id")), r(nv), r(get(step, "id"))));
                }
                if let Some(pn) = prior_n {
                    if n < pn {
                        p.push(format!("{where_}: runs backwards in step order (step {} after step {pn})", r(nv)));
                    }
                }
                prior_n = Some(prior_n.map_or(n, |pn| pn.max(n)));
            }
        }
        let name = get(mark, "name");
        if !valid_id(name) {
            p.push(format!("{where_}: name {} is not a usable name", r(name)));
        } else {
            let key = (key_of(nv)?, str_of(name));
            if names.contains(&key) {
                p.push(format!("{where_}: name {} is repeated in step {}", r(name), r(nv)));
            } else {
                names.insert(key);
            }
        }
        if !in_strs(get(mark, "source"), &MARK_SOURCES) {
            p.push(format!("{where_}: source {} is none of {}", r(get(mark, "source")), tup(&MARK_SOURCES)));
        }
        let seen = get(mark, "seen");
        if !(is_true(seen) || is_false(seen) || is_none(seen)) {
            p.push(format!("{where_}: seen must be true, false or null, got {}", r(seen)));
        }
        for key in MARK_TIMES {
            let value = get(mark, key);
            if !time_ok(value) {
                p.push(format!("{where_}: {key} {} is not a time", r(value)));
            } else if let (Some(v), Some(f)) = (Pn::of(value), film) {
                if after(&v, &f.p) {
                    p.push(format!("{where_}: {key} {} is after the film ({})", r(value), f.text));
                }
            }
        }
        let stamped = get(mark, "t_stamped");
        if !time_ok(stamped) {
            p.push(format!("{where_}: t_stamped {} is not a time", r(stamped)));
        } else if let (Some(s), Some(inst)) = (Pn::of(stamped), Pn::of(get(mark, "t_installed"))) {
            if s.lt_f(inst.minus(MARK_SLACK)) {
                p.push(format!("{where_}: t_stamped {} is before t_installed {} (the film clock was mapped wrongly)", r(stamped), r(get(mark, "t_installed"))));
            }
        }
        let first = get(mark, "t_first_visible");
        if is_true(seen) && is_none(first) {
            p.push(format!("{where_}: seen is true with no t_first_visible"));
        }
        if !is_true(seen) && !is_none(first) {
            p.push(format!("{where_}: t_first_visible {} on a mark that is not seen (seen={})", r(first), r(seen)));
        }
        let reason = get(mark, "reason");
        if is_none(seen) && !text_nonempty(reason) {
            p.push(format!("{where_}: an unmeasured mark (seen null) says why in reason"));
        }
        if is_false(seen) && !(num(get(mark, "t_installed")).is_some() && num(get(mark, "t_watched_until")).is_some()) {
            p.push(format!("{where_}: a not-seen mark says how long iris watched (t_installed and t_watched_until)"));
        }
        for (early, late) in MARK_ORDER {
            if let (Some(a), Some(z)) = (Pn::of(get(mark, early)), Pn::of(get(mark, late))) {
                if after(&a, &z) {
                    p.push(format!("{where_}: {early} {} is after {late} {}", r(get(mark, early)), r(get(mark, late))));
                }
            }
        }
        if let Some(step) = step {
            let (lo, hi) = (Pn::of(get(step, "start")), Pn::of(get(step, "end")));
            for key in MARK_TIMES {
                let value = get(mark, key);
                if let (Some(v), Some(l)) = (Pn::of(value), lo.as_ref()) {
                    if v.lt_f(l.minus(MARK_SLACK)) {
                        p.push(format!("{where_}: {key} {} is before its step starts ({})", r(value), r(get(step, "start"))));
                    }
                }
                if let (Some(v), Some(h)) = (Pn::of(value), hi.as_ref()) {
                    if v.gt_f(h.plus(MARK_SLACK)) {
                        p.push(format!("{where_}: {key} {} is after its step ends ({})", r(value), r(get(step, "end"))));
                    }
                }
            }
        }
        for key in ["rect", "rect_end"] {
            let rect = get(mark, key);
            if is_none(rect) {
                if key == "rect" && is_true(seen) && !text_nonempty(reason) {
                    p.push(format!("{where_}: a rect that could not be read is null WITH a reason"));
                }
            } else if !is_true(seen) {
                p.push(format!("{where_}: a {key} on a mark that is not seen"));
            } else {
                check_rect(&format!("{where_}.{key}"), rect, p, false);
            }
        }
        if is_true(seen) && is_none(get(mark, "rect_end")) && !text_nonempty(reason) {
            p.push(format!("{where_}: a rect_end that could not be read is null WITH a reason"));
        }
        let matches = get(mark, "matches");
        if !is_none(matches) && !int_from(matches, 0) {
            p.push(format!("{where_}: matches must be a count or null"));
        }
        if !is_none(get(mark, "track")) {
            check_track(&where_, get(mark, "track"), mark, film, p);
        }
    }
    Ok(())
}

/// `_check_film_gaps`: stretches of the film that are not the page, ordered and apart. A list, or null with `film_gaps_reason` where the compositor could not be read.
fn check_film_gaps(timeline: &Value, film: Option<&Film>, p: &mut Problems) {
    if !has(timeline, "film_gaps") {
        return;
    }
    let (gaps, reason) = (get(timeline, "film_gaps"), get(timeline, "film_gaps_reason"));
    if is_none(gaps) {
        if !text_nonempty(reason) {
            p.push("film_gaps is null with no film_gaps_reason".to_string());
        }
        return;
    }
    let Value::List(items) = gaps else {
        p.push("film_gaps is not a list".to_string());
        return;
    };
    if !is_none(reason) {
        p.push(format!("film_gaps_reason {} beside a gap list that was read", r(reason)));
    }
    if has(timeline, "film_gaps_capped") && !is_bool(get(timeline, "film_gaps_capped")) {
        p.push("film_gaps_capped must be true or false".to_string());
    }
    if has(timeline, "film_gaps_threshold_s") && !num(get(timeline, "film_gaps_threshold_s")).is_some_and(|t| t > 0.0) {
        p.push("film_gaps_threshold_s must be a positive number of seconds".to_string());
    }
    // THREE GROUPS: the page's gaps are ordered and apart from one another; the TOOL-CALL gaps (`idle`, `overflow`) may overlap every page gap; `server-busy` is a third group
    let why_in = |g: &Value, set: &[&str]| is_dict(g) && in_strs(get(g, "why"), set);
    let indexed: Vec<(usize, &Value)> = items.iter().enumerate().collect();
    let call_rows: Vec<(usize, &Value)> = indexed.iter().filter(|(_, g)| why_in(g, &CALL_GAP_WHYS)).copied().collect();
    let busy_rows: Vec<(usize, &Value)> = indexed.iter().filter(|(_, g)| why_in(g, &BUSY_GAP_WHYS)).copied().collect();
    let other_rows: Vec<(usize, &Value)> = indexed.iter().filter(|(_, g)| !(why_in(g, &CALL_GAP_WHYS) || why_in(g, &BUSY_GAP_WHYS))).copied().collect();
    if other_rows.len() > FILM_GAPS_MAX {
        p.push(format!("film_gaps holds {}, the bound is {FILM_GAPS_MAX}", other_rows.len()));
    }
    if call_rows.len() > IDLE_GAPS_MAX {
        p.push(format!("film_gaps holds {} idle gaps, the bound is {IDLE_GAPS_MAX} (idle and overflow gaps share it)", call_rows.len()));
    }
    if busy_rows.len() > SERVER_BUSY_GAPS_MAX {
        p.push(format!("film_gaps holds {} server-busy gaps, the bound is {SERVER_BUSY_GAPS_MAX}", busy_rows.len()));
    }
    for (rows, bound) in [(&other_rows, FILM_GAPS_MAX), (&call_rows, IDLE_GAPS_MAX), (&busy_rows, SERVER_BUSY_GAPS_MAX)] {
        let (mut prior0, mut prior1): (Option<Pn>, Option<Pn>) = (None, None);
        for (i, gap) in rows.iter().take(bound + 1) {
            let where_ = format!("film_gaps[{i}]");
            if !is_dict(gap) {
                p.push(format!("{where_} is not an object"));
                continue;
            }
            let (t0v, t1v) = (get(gap, "t0"), get(gap, "t1"));
            let why = get(gap, "why");
            if !in_strs(why, &GAP_WHYS) {
                p.push(format!("{where_}: why {} is none of {}", r(why), tup(&GAP_WHYS)));
            }
            if has(gap, "n") && !int_of(get(gap, "n")).is_some_and(|n| (0..GAP_TAG_MAX).contains(&n)) {
                p.push(format!("{where_}: `n` {} is not a small whole number", r(get(gap, "n"))));
            }
            let Some(t0) = Pn::of(t0v).filter(|t| t.ge_f(0.0)) else {
                p.push(format!("{where_}: t0 {} is not a time", r(t0v)));
                continue;
            };
            let Some(t1) = Pn::of(t1v).filter(|t| t.gt(&t0)) else {
                p.push(format!("{where_}: t1 {} is not after t0 {}", r(t1v), r(t0v)));
                continue;
            };
            if let Some(f) = film {
                if after(&t1, &f.p) {
                    p.push(format!("{where_}: t1 {} is after the film ({})", r(t1v), f.text));
                }
            }
            let length = t1.sub(&t0);
            if matches!(why, Value::Str(s) if s == "idle") && length.lt_f(IDLE_MIN_SECONDS - TIME_EPS) {
                p.push(format!("{where_}: an idle gap of {:.3} s is under the {:.1} s floor", length.f(), IDLE_MIN_SECONDS));
            }
            if matches!(why, Value::Str(s) if s == "server-busy") && length.lt_f(SERVER_BUSY_MIN_SECONDS - TIME_EPS) {
                p.push(format!("{where_}: a server-busy gap of {:.3} s is under the {:.2} s floor", length.f(), SERVER_BUSY_MIN_SECONDS));
            }
            if prior0.as_ref().is_some_and(|p0| before(&t0, p0)) {
                p.push(format!("{where_}: runs backwards in time"));
            } else if prior1.as_ref().is_some_and(|p1| before(&t0, p1)) {
                p.push(format!("{where_}: overlaps the gap before it"));
            }
            // `max(t1, prior1 if prior1 is not None else t1)`: the earlier gap's end only where it is later than this one's
            let longest = match prior1.take() {
                Some(p1) if p1.gt(&t1) => p1,
                _ => t1.clone(),
            };
            prior0 = Some(t0);
            prior1 = Some(longest);
        }
    }
}

/// `round(cont - span, 3)` as `%r` prints it: an int stays an int, a float is correctly rounded.
fn rounded_difference(cont: &Value, span: &Value) -> String {
    let (Some(c), Some(s)) = (Pn::of(cont), Pn::of(span)) else { return iris_verdict::pystr::float_repr(0.0) };
    match c.sub(&s) {
        Pn::I { neg, mag } => format!("{}{mag}", if neg { "-" } else { "" }),
        Pn::F(_) => iris_verdict::pystr::float_repr(py_round(c.f() - s.f(), 3)),
    }
}

/// `_check_span_check`: the recorder's span against the container's duration. `ok: null` where the container was not parsed, with the reason; a guess is never an answer.
fn check_span_check(clock: &Value, film: Option<&Film>, p: &mut Problems) {
    if !has(clock, "span_check") {
        return;
    }
    let check = get(clock, "span_check");
    if !is_dict(check) {
        p.push("clock.span_check is not an object".to_string());
        return;
    }
    let ok = get(check, "ok");
    if !(is_true(ok) || is_false(ok) || is_none(ok)) {
        p.push(format!("clock.span_check.ok must be true, false or null, got {}", r(ok)));
        return;
    }
    let (span_v, cont_v, diff_v, tol_v) = (get(check, "recorder_span_s"), get(check, "container_s"), get(check, "diff_s"), get(check, "tolerance_s"));
    for (label, value) in [("recorder_span_s", span_v), ("container_s", cont_v)] {
        if !time_ok(value) {
            p.push(format!("clock.span_check.{label} {} is not a time", r(value)));
        }
    }
    let tol = Pn::of(tol_v).filter(|t| t.gt_f(0.0));
    if tol.is_none() {
        p.push(format!("clock.span_check.tolerance_s {} is not a positive number", r(tol_v)));
    }
    let (span, cont, diff) = (Pn::of(span_v), Pn::of(cont_v), Pn::of(diff_v));
    if let (Some(s), Some(f)) = (&span, film) {
        if s.sub(&f.p).abs().gt_f(TIME_EPS) {
            p.push(format!("clock.span_check.recorder_span_s {} is not film.seconds {}", r(span_v), f.text));
        }
    }
    if is_none(ok) {
        if !text_nonempty(get(check, "reason")) {
            p.push("clock.span_check.ok is null with no reason".to_string());
        }
        if !is_none(diff_v) || (span.is_some() && cont.is_some()) {
            p.push("clock.span_check.ok is null though the spans are comparable (a guess is never an answer)".to_string());
        }
        return;
    }
    let (Some(s), Some(c), Some(d)) = (span, cont, diff) else {
        p.push(format!("clock.span_check.ok is {} without recorder_span_s, container_s and diff_s", r(ok)));
        return;
    };
    if c.sub(&s).sub(&d).abs().gt_f(2.0 * TIME_EPS) {
        p.push(format!("clock.span_check.diff_s {} is not container_s - recorder_span_s ({})", r(diff_v), rounded_difference(cont_v, span_v)));
    }
    if let Some(t) = &tol {
        if is_true(ok) != d.abs().le_f(t.plus(1e-9)) {
            p.push(format!("clock.span_check.ok is {} for a difference of {} against a tolerance of {}", r(ok), r(diff_v), r(tol_v)));
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// the timeline
// ---------------------------------------------------------------------------------------------------------------------

/// `validate(timeline, film_seconds, sidecar_source)`: problems with a `timeline` object, as a list of sentences. Empty means it holds the schema. Never panics.
#[must_use]
pub fn validate(timeline: &Value, film_seconds: Option<&Value>, sidecar_source: Option<&str>) -> Vec<String> {
    let mut problems = Vec::new();
    if let Err(exc) = validate_inner(timeline, film_seconds, &mut problems, sidecar_source) {
        problems.push(format!("the validator could not finish ({exc})"));
    }
    problems
}

/// The two time reads of a step row, as `_num` gives them.
fn row_time(row: &Value, key: &str) -> Option<Pn> {
    Pn::of(get(row, key))
}

fn validate_inner(timeline: &Value, film_seconds: Option<&Value>, p: &mut Problems, sidecar_source: Option<&str>) -> Res {
    if !is_dict(timeline) {
        p.push("the timeline is not an object".to_string());
        return Ok(());
    }
    let version = get(timeline, "version");
    if !py_eq(version, &Value::Int(VERSION), false) || is_bool(version) {
        p.push(format!("version is {}, this validator reads {VERSION}", r(version)));
    }
    let film_v = get(timeline, "film");
    let mut seconds: Option<&Value> = film_seconds;
    if seconds.is_none() && is_dict(film_v) {
        seconds = Some(get(film_v, "seconds"));
    }
    let mut film: Option<Film> = None;
    if let Some(sv) = seconds.filter(|v| !is_none(v)) {
        match Pn::of(sv).filter(|f| f.ge_f(0.0)) {
            Some(p) => film = Some(Film { p, text: r(sv) }),
            None => p.push(format!("the film length {} is not a time", r(sv))),
        }
    }
    let clock = get(timeline, "clock");
    if !(is_dict(clock) && matches!(get(clock, "basis"), Value::Str(s) if s == "compositor") && matches!(get(clock, "unit"), Value::Str(s) if s == "seconds")) {
        p.push("clock must say basis compositor and unit seconds".to_string());
    }
    if is_dict(clock) {
        check_span_check(clock, film.as_ref(), p);
    }
    if !text_nonempty(get(timeline, "derived_from")) {
        p.push("derived_from must say what the timeline was derived from".to_string());
    }
    let frame = get(timeline, "frame");
    if !is_none(frame) && !frame_ok(frame, true) {
        p.push("frame must be {width, height} in whole film pixels or null".to_string());
    }
    if is_dict(film_v) {
        let sha = get(film_v, "sha256");
        if !is_none(sha) && !matches!(sha, Value::Str(s) if hex64(s)) {
            p.push(format!("film.sha256 must be 64 lowercase hex characters or null, got {}", r(sha)));
        }
        if is_none(sha) && !truthy(get(film_v, "reason")) {
            p.push("film.sha256 is null with no film.reason".to_string());
        }
        let mime = get(film_v, "mime_type");
        if !is_none(mime) && !text_nonempty(mime) {
            p.push("film.mime_type must be text or null".to_string());
        }
    } else if !is_none(film_v) {
        p.push("film must be an object or null".to_string());
    }

    let Value::List(steps) = get(timeline, "steps") else {
        p.push("steps is not a list".to_string());
        return Ok(());
    };
    // THE WALL FAILS CLOSED: the strictest set unless the document is POSITIVELY a scripted take
    let strict = !matches!(get(timeline, "source"), Value::Str(s) if s == "scripted");
    let doc_live = matches!(get(timeline, "source"), Value::Str(s) if s == "live") || sidecar_source == Some("live");
    let mut seen_ids: HashMap<String, usize> = HashMap::new();
    let mut previous_n: i128 = 0;
    let mut previous_end: Option<(Pn, String)> = None;
    let mut previous_call: Option<i128> = None;
    let mut call_spans: HashMap<i128, (Value, Value)> = HashMap::new();
    for (pos, row) in steps.iter().enumerate() {
        let where_ = format!("steps[{pos}]");
        if !is_dict(row) {
            p.push(format!("{where_} is not an object"));
            continue;
        }
        let live = matches!(get(row, "source"), Value::Str(s) if s == "live");
        if live {
            check_live_row(&where_, row, p);
        } else if strict {
            check_forbidden(&where_, row, p);
        }
        if doc_live && !live {
            p.push(format!("{where_}: this timeline is a live take's, so every row says source live, got {}", r(get(row, "source"))));
        }
        let nv = get(row, "n");
        match int_of(nv).filter(|n| *n >= 1) {
            None => p.push(format!("{where_}: n must be a whole number from 1, got {}", r(nv))),
            Some(n) if n <= previous_n => p.push(format!("{where_}: n={} does not follow n={previous_n}, so a step moved", r(nv))),
            Some(n) => previous_n = n,
        }
        let (sid, source) = (get(row, "id"), get(row, "id_source"));
        if !in_strs(source, &ID_SOURCES) {
            p.push(format!("{where_}: id_source {} is none of {}", r(source), tup(&ID_SOURCES)));
        } else if matches!(source, Value::Str(s) if s == "position") && !matches!(sid, Value::Str(s) if *s == format!("step-{}", str_of(nv))) {
            p.push(format!("{where_}: a positional id is step-<n>, got {} for n={}", r(sid), r(nv)));
        } else if matches!(source, Value::Str(s) if s == "author") {
            if let Some(why) = author_id_problem(sid) {
                p.push(format!("{where_}: {why}"));
            }
        }
        match sid {
            Value::Str(s) => match seen_ids.get(s) {
                Some(at) => p.push(format!("{where_}: id {} is also steps[{at}]'s", r(sid))),
                None => {
                    seen_ids.insert(s.clone(), pos);
                }
            },
            _ => p.push(format!("{where_}: id is not text")),
        }
        let state = get(row, "state");
        if !text_nonempty(state) {
            p.push(format!("{where_}: a step keeps its state"));
        }
        let mut ran = true;
        match get(row, "ran") {
            Value::Bool(b) => ran = *b,
            _ => p.push(format!("{where_}: ran must be true or false")),
        }
        // `state in NOT_RUN_STATES` is a frozenset lookup: a list or a dict is unhashable
        key_of(state)?;
        let refused_state = in_strs(state, &NOT_RUN_STATES);
        if refused_state && ran {
            p.push(format!("{where_}: state {} is a refusal, so ran must be false", str_of(state)));
        }
        if !ran && !refused_state {
            p.push(format!("{where_}: ran is false for state {}, which iris did run", r(state)));
        }
        let (start_v, end_v) = (get(row, "start"), get(row, "end"));
        for (label, value) in [("start", start_v), ("end", end_v), ("t_action", get(row, "t_action")), ("t_acted", get(row, "t_acted"))] {
            if !time_ok(value) {
                p.push(format!("{where_}: {label} {} is not a time", r(value)));
            }
        }
        if !ran {
            for label in ["start", "end", "t_action", "t_acted"] {
                if !is_none(get(row, label)) {
                    p.push(format!("{where_}: a step that did not run carries {label}"));
                }
            }
            for label in ["target", "caption", "zoom", "motion"] {
                if !is_none(get(row, label)) {
                    p.push(format!("{where_}: a step that did not run carries {label}"));
                }
            }
            if truthy(get(row, "regions")) {
                p.push(format!("{where_}: a step that did not run carries regions"));
            }
        }
        let (start, end) = (Pn::of(start_v), Pn::of(end_v));
        if let (Some(s), Some(e)) = (&start, &end) {
            if after(s, e) {
                p.push(format!("{where_}: start {} is after end {}", r(start_v), r(end_v)));
            }
        }
        // THE STEPS OF ONE TOOL CALL SHARE ITS SPAN (a batch, a flow run)
        let call_v = get(row, "call");
        let same_call = live && pyint_of(call_v).is_some() && previous_call == pyint_of(call_v);
        if live && int_of(call_v).is_some() {
            let call = int_of(call_v).unwrap_or(0);
            let ours = (start_v.clone(), end_v.clone());
            let span = call_spans.entry(call).or_insert_with(|| ours.clone()).clone();
            if !(py_eq(&span.0, &ours.0, true) && py_eq(&span.1, &ours.1, true)) {
                p.push(format!(
                    "{where_}: call {} already spans ({}, {}) and this row says ({}, {}): the steps of one call share its span",
                    r(call_v),
                    r(&span.0),
                    r(&span.1),
                    r(&ours.0),
                    r(&ours.1)
                ));
            }
            previous_call = Some(call);
        } else {
            previous_call = None;
        }
        if let Some(s) = &start {
            if let Some((pe, shown)) = &previous_end {
                if before(s, pe) && !same_call {
                    p.push(format!("{where_}: starts at {}, before the previous step ended ({shown})", r(start_v)));
                }
            }
        }
        if let Some(e) = &end {
            previous_end = Some((e.clone(), r(end_v)));
            if let Some(f) = &film {
                if after(e, &f.p) {
                    p.push(format!("{where_}: ends at {}, after the film ({})", r(end_v), f.text));
                }
            }
        }
        for label in ["t_action", "t_acted"] {
            let value = get(row, label);
            if let (Some(v), Some(s)) = (Pn::of(value), start.as_ref()) {
                if before(&v, s) {
                    p.push(format!("{where_}: {label} {} is before the step's start {}", r(value), r(start_v)));
                }
            }
            if let (Some(v), Some(e)) = (Pn::of(value), end.as_ref()) {
                if after(&v, e) {
                    p.push(format!("{where_}: {label} {} is after the step's end {}", r(value), r(end_v)));
                }
            }
        }
        if let (Some(a), Some(b)) = (row_time(row, "t_action"), row_time(row, "t_acted")) {
            if after(&a, &b) {
                p.push(format!("{where_}: t_action is after t_acted"));
            }
        }
        if !(!is_none(start_v) && !is_none(end_v)) && ran && !text_nonempty(get(row, "reason")) {
            p.push(format!("{where_}: a step with no time says why in reason"));
        }
        let motion = get(row, "motion");
        if !is_none(motion) {
            let ok = is_dict(motion);
            for key in ["frames_relayed", "frames_decoded"] {
                let value = if ok { get(motion, key) } else { &NULL };
                if !is_none(value) && !int_from(value, 0) {
                    p.push(format!("{where_}: motion.{key} must be a whole number or null"));
                }
            }
            if !ok {
                p.push(format!("{where_}: motion is not an object"));
            }
        }
        let target = get(row, "target");
        if !is_none(target) {
            check_read(&format!("{where_}.target"), target, ran, p, false, film.as_ref());
        }
        let regions = get(row, "regions");
        if !is_none(regions) && !matches!(regions, Value::List(_)) {
            p.push(format!("{where_}: regions is not a list"));
        } else if let Value::List(items) = regions {
            if !items.is_empty() {
                if items.len() > REGION_NAMES_MAX {
                    p.push(format!("{where_}: {} regions, the bound is {REGION_NAMES_MAX}", items.len()));
                }
                let mut names: HashSet<Key> = HashSet::new();
                for (i, region) in items.iter().enumerate() {
                    check_read(&format!("{where_}.regions[{i}]"), region, ran, p, true, film.as_ref());
                    if is_dict(region) {
                        let name = get(region, "name");
                        let key = key_of(name)?;
                        if names.contains(&key) {
                            p.push(format!("{where_}.regions[{i}]: name {} is repeated", r(name)));
                        }
                        names.insert(key);
                    }
                }
            }
        }
        if has(row, "hidden") && !is_bool(get(row, "hidden")) {
            p.push(format!("{where_}: hidden must be true or false, got {}", r(get(row, "hidden"))));
        }
        if has(row, "ramp") {
            if let Some(why) = ramp_row_problem(get(row, "ramp"), get(row, "kind")) {
                p.push(format!("{where_}: {why}"));
            }
        }
        if has(row, "still") || has(row, "still_reason") {
            check_still(&where_, row, ran, regions, p);
        }
        check_opened_pages(&where_, row, p);
        check_caption(&where_, get(row, "caption"), film.as_ref(), p);
        check_zoom(&where_, get(row, "zoom"), p);
    }

    let stills: Vec<&Value> = steps.iter().filter(|row| is_dict(row) && is_dict(get(row, "still"))).map(|row| get(row, "still")).collect();
    if stills.len() > iris_script::screenplay::STILLS_MAX {
        p.push(format!("{} stills, the bound is {}", stills.len(), iris_script::screenplay::STILLS_MAX));
    }
    let mut paths: HashSet<Key> = HashSet::new();
    for st in &stills {
        paths.insert(key_of(get(st, "path"))?);
    }
    if paths.len() != stills.len() {
        p.push("two steps share a still's path, so one would overwrite the other".to_string());
    }

    if has(timeline, "marks") {
        check_marks(get(timeline, "marks"), steps, film.as_ref(), p)?;
    }
    check_film_gaps(timeline, film.as_ref(), p);
    check_chapters(get(timeline, "chapters"), film.as_ref(), p);
    check_cursor(get(timeline, "cursor"), film.as_ref(), p);
    Ok(())
}

/// `ramp_row_problem(ramp, kind)`: `{speed: N}` and nothing else, on a `pause`.
fn ramp_row_problem(ramp: &Value, kind: &Value) -> Option<String> {
    if !matches!(kind, Value::Str(s) if s == "pause") {
        return Some(format!("a ramp sits on a pause step only, not on a {} one", r(kind)));
    }
    match ramp {
        Value::Dict(items) if items.len() == 1 && items[0].0 == "speed" => speed_problem(&items[0].1),
        other => Some(format!("ramp must be {{speed: N}}, got {}", r(other))),
    }
}

/// A step's `caption`: `{text, start, end}` and where it may be placed.
fn check_caption(where_: &str, caption: &Value, film: Option<&Film>, p: &mut Problems) {
    if is_none(caption) {
        return;
    }
    if !(is_dict(caption) && matches!(get(caption, "text"), Value::Str(_))) {
        p.push(format!("{where_}: caption is {{text, start, end}}"));
        return;
    }
    let (c0v, c1v) = (get(caption, "start"), get(caption, "end"));
    if !(time_ok(c0v) && time_ok(c1v)) {
        p.push(format!("{where_}: caption times are not times"));
    } else if matches!((Pn::of(c0v), Pn::of(c1v)), (Some(a), Some(b)) if after(&a, &b)) {
        p.push(format!("{where_}: caption starts after it ends"));
    } else if let (Some(f), Some(c1)) = (film, Pn::of(c1v)) {
        if after(&c1, &f.p) {
            p.push(format!("{where_}: caption ends after the film"));
        }
    }
    if has(caption, "place") && !in_strs(get(caption, "place"), &CAPTION_PLACES) {
        p.push(format!("{where_}: caption.place is top, bottom or auto"));
    }
}

/// A step's `zoom`.
fn check_zoom(where_: &str, zoom: &Value, p: &mut Problems) {
    if is_none(zoom) {
        return;
    }
    let state = if is_dict(zoom) { get(zoom, "state") } else { &NULL };
    if !(is_dict(zoom) && (matches!(state, Value::Str(s) if s == "zoomed") || matches!(state, Value::Str(s) if s == "refused"))) {
        p.push(format!("{where_}: zoom.state is zoomed or refused"));
    } else if matches!(state, Value::Str(s) if s == "refused") && !truthy(get(zoom, "reason")) {
        p.push(format!("{where_}: a refused zoom says why"));
    } else if !time_ok(get(zoom, "start")) {
        p.push(format!("{where_}: zoom.start is not a time"));
    } else {
        // P7-43: what the zoom asked, where the recorder wrote it (absent on an older take, and null where the zoom refused before it measured anything)
        let (factor, rect) = (get(zoom, "factor"), get(zoom, "rect"));
        if !is_none(factor) && !num(factor).is_some_and(|f| (1.0..=8.0).contains(&f)) {
            p.push(format!("{where_}: zoom.factor is a number from 1 to 8 or null"));
        }
        if !is_none(rect) && !matches!(rect, Value::List(items) if items.len() == 4 && items.iter().all(|v| num(v).is_some())) {
            p.push(format!("{where_}: zoom.rect is four finite numbers or null"));
        }
    }
}

fn check_chapters(chapters: &Value, film: Option<&Film>, p: &mut Problems) {
    if is_none(chapters) {
        return;
    }
    let Value::List(items) = chapters else {
        p.push("chapters is not a list".to_string());
        return;
    };
    let mut prior: Option<Pn> = None;
    for (i, chap) in items.iter().enumerate() {
        let where_ = format!("chapters[{i}]");
        let label_ok = is_dict(chap) && matches!(get(chap, "label"), Value::Str(s) if !s.is_empty() && plen(s) <= CHAPTER_LABEL_MAX + 20);
        if !label_ok {
            p.push(format!("{where_}: needs a label"));
            continue;
        }
        let t = get(chap, "t");
        if !time_ok(t) {
            p.push(format!("{where_}: t is not a time"));
            continue;
        }
        if let Some(tf) = Pn::of(t) {
            if prior.as_ref().is_some_and(|pr| before(&tf, pr)) {
                p.push(format!("{where_}: chapters run backwards"));
            }
            let late = film.is_some_and(|f| after(&tf, &f.p));
            prior = Some(tf);
            if late {
                p.push(format!("{where_}: t is after the film"));
            }
        }
    }
}

fn check_cursor(cursor: &Value, film: Option<&Film>, p: &mut Problems) {
    if is_none(cursor) {
        return;
    }
    if !is_dict(cursor) {
        p.push("cursor is not an object".to_string());
        return;
    }
    match get(cursor, "samples") {
        Value::List(samples) => {
            if samples.len() > CURSOR_SAMPLES_MAX {
                p.push(format!("cursor.samples holds {}, the bound is {CURSOR_SAMPLES_MAX}", samples.len()));
            }
            let mut prior: Option<Pn> = None;
            for (i, sample) in samples.iter().take(CURSOR_SAMPLES_MAX + 1).enumerate() {
                let vals: Option<Vec<Pn>> = match sample {
                    Value::List(items) if items.len() == 3 => items.iter().map(Pn::of).collect(),
                    _ => None,
                };
                let Some(v) = vals.filter(|v| v[0].ge_f(0.0)) else {
                    p.push(format!("cursor.samples[{i}] is [t, x, y] of finite numbers"));
                    break;
                };
                if prior.as_ref().is_some_and(|pr| before(&v[0], pr)) {
                    p.push(format!("cursor.samples[{i}] runs backwards in time"));
                    break;
                }
                prior = Some(v[0].clone());
                if film.is_some_and(|f| after(&v[0], &f.p)) {
                    p.push(format!("cursor.samples[{i}] is after the film"));
                    break;
                }
            }
        }
        _ => p.push("cursor.samples is not a list".to_string()),
    }
    let clicks = get(cursor, "clicks");
    if is_none(clicks) {
        return;
    }
    match clicks {
        Value::List(items) if items.len() <= CLICKS_MAX => {
            for (i, click) in items.iter().enumerate() {
                if !(is_dict(click) && time_ok(get(click, "t")) && pyint_of(get(click, "n")).is_some()) {
                    p.push(format!("cursor.clicks[{i}] needs n and t"));
                } else if has(click, "approx") && !is_bool(get(click, "approx")) {
                    p.push(format!("cursor.clicks[{i}]: approx must be true or false"));
                } else if is_true(get(click, "approx")) && !is_none(get(click, "point")) {
                    p.push(format!(
                        "cursor.clicks[{i}]: an approximate click (a window shared with other steps) names no point, because the point could belong to any of them"
                    ));
                }
            }
        }
        _ => p.push(format!("cursor.clicks is a list of at most {CLICKS_MAX}")),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// the sidecar and the entry point
// ---------------------------------------------------------------------------------------------------------------------

/// The Python exception class name of an `OSError` the way `open` raises it, and its `str`.
fn os_error(err: &std::io::Error, path: &str) -> (&'static str, String) {
    let errno = err.raw_os_error().unwrap_or(0);
    let class = match errno {
        2 => "FileNotFoundError",
        13 | 1 => "PermissionError",
        21 => "IsADirectoryError",
        20 => "NotADirectoryError",
        17 => "FileExistsError",
        _ => "OSError",
    };
    let full = std::io::Error::from_raw_os_error(errno).to_string();
    let text = full.rsplit_once(" (os error").map_or(full.as_str(), |(head, _)| head).to_string();
    (class, format!("[Errno {errno}] {text}: {}", str_repr(path)))
}

fn sha256_of(path: &str) -> std::io::Result<String> {
    use ring::digest;
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut ctx = digest::Context::new(&digest::SHA256);
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
    }
    Ok(ctx.finish().as_ref().iter().map(|b| format!("{b:02x}")).collect())
}

/// `validate_sidecar(sidecar, film_path)`: problems with a whole sidecar: its timeline against its own film. Pass `film_path` and the film is REHASHED and compared with both copies of its hash.
#[must_use]
pub fn validate_sidecar(sidecar: &Value, film_path: Option<&str>) -> Vec<String> {
    if !is_dict(sidecar) {
        return vec!["the sidecar is not an object".to_string()];
    }
    let empty = Value::Dict(vec![]);
    let file_ = if is_dict(get(sidecar, "file")) { get(sidecar, "file") } else { &empty };
    let seconds = get(file_, "recorder_span_seconds");
    let take = if is_dict(get(sidecar, "take")) { get(sidecar, "take") } else { &empty };
    let live = |v: &Value| matches!(v, Value::Str(s) if s == "live");
    let live_claim = if live(get(sidecar, "source")) || live(get(take, "source")) { Some("live") } else { None };
    let timeline = get(sidecar, "timeline");
    let mut problems = validate(timeline, if num(seconds).is_some() { Some(seconds) } else { None }, live_claim);
    if is_dict(timeline) && is_dict(get(timeline, "film")) {
        let film = get(timeline, "film");
        for (mine, theirs) in [("sha256", "sha256"), ("mime_type", "recorder_mime_type")] {
            if !py_eq(get(film, mine), get(file_, theirs), false) {
                problems.push(format!("timeline.film.{mine} ({}) and file.{theirs} ({}) disagree", r(get(film, mine)), r(get(file_, theirs))));
            }
        }
    }
    if let Some(path) = film_path {
        let claimed = get(file_, "sha256");
        match sha256_of(path) {
            Err(e) => {
                let (class, _) = os_error(&e, path);
                problems.push(format!("the film at {path} could not be read to check its hash ({class})"));
            }
            Ok(actual) => {
                if is_none(claimed) {
                    problems.push(format!("the sidecar records no film hash, so the film at {path} cannot be checked against it"));
                } else if !matches!(claimed, Value::Str(s) if *s == actual) {
                    problems.push(format!(
                        "the film at {path} hashes to {actual} and the sidecar says {}: it is not the film this timeline describes",
                        str_of(claimed)
                    ));
                }
            }
        }
    }
    problems
}

/// What `main` wrote: stdout, stderr and the exit code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Out {
    pub stdout: String,
    pub stderr: String,
    pub code: i32,
}

/// The usage line (the program name is the one place this differs from the frozen module's own: `iris timeline validate`, as `iris graduation`'s says `iris graduation`).
pub const USAGE: &str = "usage: iris timeline validate [--film <take.mp4>] <sidecar.json>...";

/// `python3 -m iris.timeline_schema [--film <take.mp4>] <sidecar.json>...`: exit 0 when every file holds the schema. `--film` (one sidecar only) also rehashes the film and compares.
#[must_use]
pub fn main(args: &[String]) -> Out {
    let mut argv: Vec<String> = args.to_vec();
    let mut film_path: Option<String> = None;
    let usage_error = |text: &str| Out { stdout: String::new(), stderr: format!("{text}\n"), code: 2 };
    if let Some(at) = argv.iter().position(|a| a == "--film") {
        if at + 1 >= argv.len() {
            return usage_error("--film needs the path of the film");
        }
        film_path = Some(argv[at + 1].clone());
        argv.drain(at..at + 2);
        if argv.len() != 1 {
            return usage_error("--film checks ONE sidecar's film");
        }
    }
    if argv.is_empty() {
        return usage_error(USAGE);
    }
    let mut out = String::new();
    let mut code = 0;
    for path in &argv {
        let body = match std::fs::read(Path::new(path)) {
            Ok(b) => b,
            Err(e) => {
                out.push_str(&format!("{path}: unreadable ({})\n", os_error(&e, path).1));
                code = 1;
                continue;
            }
        };
        let doc = match pyjson::loads_text_limited(&body, MAX_NESTING) {
            Ok(v) => v,
            Err(LoadError::Recursion) => {
                out.push_str(&format!("{path}: unreadable (nested too deeply for the JSON parser)\n"));
                code = 1;
                continue;
            }
            Err(LoadError::Message(m)) => {
                out.push_str(&format!("{path}: unreadable ({m})\n"));
                code = 1;
                continue;
            }
        };
        let problems = validate_sidecar(&doc, film_path.as_deref());
        if problems.is_empty() {
            out.push_str(&format!("{path}: the timeline holds the schema\n"));
        } else {
            code = 1;
            out.push_str(&format!("{path}: {} problem(s)\n", problems.len()));
            for line in problems {
                let shown = if line.chars().count() > PROBLEM_LINE_MAX { format!("{}...", line.chars().take(PROBLEM_LINE_MAX).collect::<String>()) } else { line };
                out.push_str(&format!("  {shown}\n"));
            }
        }
    }
    Out { stdout: out, stderr: String::new(), code }
}
