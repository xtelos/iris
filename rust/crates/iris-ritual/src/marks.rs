//! `iris/marks.py` (P8-45 stage 3): the `mark` step key, WHEN something first shows inside a step, banked in the page and read once.
//!
//! A `mark: {name: locator | {text[, nth]}[, track: seconds]}` asks one question of a step: at what moment of the film did this appear? THE SHAPE is P6-18's V-05: ONE install call before the
//! step's act and ONE read after its dwell; between the two the host sends the page nothing, and the watching is done IN the page by an observer iris installed there. THE OBSERVER LIVES IN THE ISOLATED
//! WORLD (P6-13): the page's own `MutationObserver`, `performance.now` and `JSON.stringify` are the page's to redefine, the world has its own copies, and every call here goes through
//! [`Drive::probe`] with `main = false` or [`on_element`] with `main = false`, never the page's. A recording is never evidence: nothing reads a mark to decide anything, and a mark that cannot be
//! taken is a row with a reason, never a panic and never a changed ledger. A credential field's text is masked before it is searched (`irisFindText`), and a step that types a credential takes no
//! mark (the screenplay validator; the sign-in shield refuses it again in [`crate::film_timeline::Stamps`]).
//!
//! This module holds the pure half (what a block becomes, the film time of a page time, the rows of the timeline's `marks`) and the two page calls ([`install`], [`read`]). The take's side of it (the
//! install before a step, the read after its dwell, the stamp the compositor banks beside each) is `impl Camera for Stamps` in [`crate::film_timeline`] and `install_marks` / `read_marks` below. Held
//! by `tests/marks_differential.rs` against `tests/data/marks-differential.json`, which `tests/marks_port.py` renders from the FROZEN module (the rows over a grid of banks, and the REAL `install` and
//! `read` run against a script, so the expressions, their order and their bounds are compared).

use std::collections::HashMap;

use iris_script::pyrepr;
use iris_verdict::{numeric, text, Value};

use crate::act::readbacks::on_element;
use crate::act::{truthy, Drive};
use crate::direction::{observed_ref, Asker};
use crate::film_timeline::{Stamps, FRAME_READ_WHY};
use crate::measure::py_round;
use crate::regions;
use crate::take::Budget;
use crate::timeline_schema::{REGION_NAMES_MAX, TRACK_SAMPLES_MAX, TRACK_SECONDS_MAX, TRACK_SECONDS_MIN};

/// `marks.MIN_GAP_MS`, `IDLE_GAP_MS`, `BACKOFF`: the page-side cadence. A check is never closer than the floor, a mutation brings the next one to it, and with none the timer checks every `IDLE_GAP_MS`.
pub const MIN_GAP_MS: i64 = 30;
pub const IDLE_GAP_MS: i64 = 100;
pub const BACKOFF: i64 = 8;
/// `marks.HARD_STOP_MS`: an observer nobody read (the take went away, a step threw) stops itself after this long.
pub const HARD_STOP_MS: i64 = 120_000;
/// `timeline_schema.TRACK_RAW_MAX`: the page-side bank stops a track at this many raw samples.
pub const TRACK_RAW_MAX: i64 = 240;

const ENGINE_HEAD: &str = include_str!("../../iris-js/assets/marks/ENGINE.1.js");
const ENGINE_TAIL: &str = include_str!("../../iris-js/assets/marks/ENGINE.2.js");
/// `marks._ADD_NODE`: the function a located node is added with (`this` is the element, resolved INTO the isolated world).
pub const ADD_NODE: &str = include_str!("../../iris-js/assets/marks/ADD_NODE.js");
const START: &str = include_str!("../../iris-js/assets/marks/install.1.js");
const GLOBAL: &str = include_str!("../../iris-js/assets/marks/install.2.js");
const GUARDED: &str = include_str!("../../iris-js/assets/marks/install.3.js");
const START_ENGINE: &str = include_str!("../../iris-js/assets/marks/install.4.js");
const ARM: &str = include_str!("../../iris-js/assets/marks/install.5.js");
const ABORT: &str = include_str!("../../iris-js/assets/marks/abort.js");
const READ: &str = include_str!("../../iris-js/assets/marks/read.js");

/// `marks.SHIELD_WHY`.
pub const SHIELD_WHY: &str = "the sign-in shield was up, so iris installed no observer then (a credential may have been on the page)";
/// `marks.NOT_INSTALLED_WHY`.
pub const NOT_INSTALLED_WHY: &str = "the step never reached the point where its marks are installed (it resolved no element to act on), so iris watched for nothing";
/// `marks.NO_OBSERVER_WHY`.
pub const NO_OBSERVER_WHY: &str = "the observer was not in the page when iris read it (the page navigated, or replaced its document, after the install), so iris cannot say whether it showed";
/// `marks.NO_CLOCK_WHY`.
pub const NO_CLOCK_WHY: &str = "the page saw it, and the film's clock could not be mapped from the compositor's origin, so there is no film time to give";
/// `marks.LOST_WHY[cause]`: why a mark iris had NOT seen was lost. `None` for a cause the table does not name (the caller's default).
#[must_use]
pub fn lost_why(cause: &str) -> Option<&'static str> {
    Some(match cause {
        "detached" => "the element iris was watching left the page (a page that replaces a node is not followed: mark its text instead), so iris cannot say whether it showed",
        "bound" => "the text search stopped at its bound before it could say whether the text showed",
        "empty" => "the text to find is only whitespace, so there is nothing to look for",
        "threw" => "the page made iris's check throw, so iris cannot say whether it showed",
        _ => return None,
    })
}
/// `marks.LOST_AFTER_SEEN_WHY[cause]`: the same causes for a mark iris HAD seen (the sighting stands, only the watching ended).
#[must_use]
pub fn lost_after_seen_why(cause: &str) -> Option<&'static str> {
    Some(match cause {
        "detached" => "the element left the page (a page that replaces a node is not followed: mark its text instead)",
        "bound" => "the text search hit its bound as the page grew",
        "empty" => "the text to find is only whitespace",
        "threw" => "the page made iris's check throw",
        _ => return None,
    })
}

/// `marks.WINDOW_WHY % (HARD_STOP_MS // 1000, stop, until)`.
fn window_why(stop: &str, until: &str) -> String {
    format!("the observer stopped itself at its {} s limit (film {stop} s), and iris read it at {until} s, so the mark was not watched for the rest of that time and iris cannot say whether it showed then", HARD_STOP_MS / 1000)
}

/// `marks._ENGINE`: the observer's engine, defined ONCE per document in the isolated world (`window.__irisMarks`, invisible to the page), re-sent with an install only when the document has none.
/// `irisFindText` is `regions`' own text search and `irisMeasure` its own measurement: a mark finds and boxes a thing by EXACTLY the rule `rect_of` does.
#[must_use]
pub fn engine() -> String {
    let tail = ENGINE_TAIL
        .replace("%(min_gap)d", &MIN_GAP_MS.to_string())
        .replace("%(idle_gap)d", &IDLE_GAP_MS.to_string())
        .replace("%(backoff)d", &BACKOFF.to_string())
        .replace("%(hard_stop)d", &HARD_STOP_MS.to_string())
        .replace("%(raw_max)d", &TRACK_RAW_MAX.to_string())
        .replace("%(nodes)d", &regions::TEXT_NODES_MAX.to_string())
        .replace("%(tries)d", &regions::TEXT_TRIES_MAX.to_string());
    crate::scripts::expand(&format!("{ENGINE_HEAD}{}{}{tail}", regions::measure_js(), regions::text_fn()))
}

fn fill(template: &str, args: &[&str]) -> String {
    let mut out = String::with_capacity(template.len() + args.iter().map(|a| a.len()).sum::<usize>());
    let mut rest = template;
    let mut i = 0;
    while let Some(at) = rest.find("%s") {
        out.push_str(&rest[..at]);
        out.push_str(args[i]);
        i += 1;
        rest = &rest[at + 2..];
    }
    out.push_str(rest);
    out
}

fn dumps_str(s: &str) -> String {
    pyrepr::dumps(&Value::Str(s.to_string()))
}

/// What one mark of a step keeps on the host: `{name, source, installed, reason, node, track}` (`marks._specs`'s second list).
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub name: String,
    /// `locator`, `text-range` or `unresolved`.
    pub source: String,
    pub installed: bool,
    pub reason: Option<String>,
    pub node: Option<i64>,
    pub track: Option<f64>,
}

/// `{name: (backend node id or None, why)}` for the locator marks of a step, resolved by the caller against what the take already observed (V-05: no fresh `observe`).
pub type Resolved = HashMap<String, (Option<i64>, Option<String>)>;

fn dict_items(v: &Value) -> &[(String, Value)] {
    match v {
        Value::Dict(items) => items,
        _ => &[],
    }
}

/// `marks._specs(wanted, resolved)`: `([the page-side spec of each mark], [the host-side entry of each mark])` in authored order.
#[must_use]
pub fn specs(wanted: &Value, resolved: &Resolved) -> (Vec<Value>, Vec<Entry>) {
    let (mut specs, mut entries) = (Vec::new(), Vec::new());
    for (name, want) in dict_items(wanted).iter().take(REGION_NAMES_MAX) {
        let mut entry = Entry { name: name.clone(), source: "unresolved".to_string(), installed: false, reason: None, node: None, track: None };
        if !matches!(want, Value::Dict(_)) {
            entry.reason = Some("the mark names nothing iris can watch".to_string());
            entries.push(entry);
            continue;
        }
        if let Some(track) = want.get("track").filter(|t| numeric::is_finite_number(t)).and_then(|t| numeric::finite_float(t)) {
            // `max(MIN, min(MAX, float(track)))`, each keeping its first argument on a tie
            let t = track.get();
            let lo = if t < TRACK_SECONDS_MAX { t } else { TRACK_SECONDS_MAX };
            entry.track = Some(if lo > TRACK_SECONDS_MIN { lo } else { TRACK_SECONDS_MIN });
        }
        let track_value = entry.track.map_or(Value::Null, Value::Float);
        if let Some(needle) = want.get("text") {
            entry.source = "text-range".to_string();
            specs.push(Value::dict(vec![
                ("name".into(), Value::Str(name.clone())),
                ("kind".into(), Value::Str("text".into())),
                ("needle".into(), needle.clone()),
                ("nth".into(), want.get("nth").cloned().unwrap_or(Value::Null)),
                ("track".into(), track_value),
            ]));
            entry.installed = true;
        } else {
            let fallback = (None, Some("the mark's control was not resolved".to_string()));
            let (node, why) = resolved.get(name).cloned().unwrap_or(fallback);
            entry.source = if node.is_some() { "locator" } else { "unresolved" }.to_string();
            let Some(node) = node else {
                entry.reason = why;
                entries.push(entry);
                continue;
            };
            entry.node = Some(node);
            specs.push(Value::dict(vec![("name".into(), Value::Str(name.clone())), ("kind".into(), Value::Str("node".into())), ("track".into(), track_value)]));
            entry.installed = true;
        }
        entries.push(entry);
    }
    (specs, entries)
}

/// `marks.refused(wanted, why)`: the entries of a step's marks when none could be installed, each carrying `why`.
#[must_use]
pub fn refused(wanted: &Value, why: &str) -> Vec<Entry> {
    dict_items(wanted)
        .iter()
        .take(REGION_NAMES_MAX)
        .map(|(name, want)| Entry {
            name: name.clone(),
            source: if matches!(want, Value::Dict(_)) && want.get("text").is_some() { "text-range" } else { "unresolved" }.to_string(),
            installed: false,
            reason: Some(why.to_string()),
            node: None,
            track: None,
        })
        .collect()
}

/// `marks.install`'s second answer: the page's `timeOrigin` and `now()` at the install (`installed_at`, the host's clock, is nothing the timeline reads).
#[derive(Clone, Debug, PartialEq)]
pub struct Info {
    pub origin: f64,
    pub now: f64,
}

fn num_of(v: Option<&Value>) -> Option<f64> {
    v.and_then(|v| numeric::finite_float(v)).map(numeric::Finite::get)
}

pub(crate) fn browser_text(e: &crate::act::Raise) -> String {
    match e {
        crate::act::Raise::Browser { message, .. } => message.clone(),
        other => other.message(),
    }
}

/// `marks.install(b, group, wanted, resolved, timeout)`: install the observer for one step's marks. `(entries, info)`; NEVER fails. `info` is `None` when nothing was installed. An entry that could not
/// be installed has `installed: false` and a `reason`.
pub fn install(d: &mut dyn Drive, group: &str, wanted: &Value, resolved: &Resolved, timeout: Option<f64>) -> (Vec<Entry>, Option<Info>) {
    let (specs, mut entries) = specs(wanted, resolved);
    if specs.is_empty() {
        return (entries, None);
    }
    let per = regions::timeout_of(timeout);
    match try_install(d, group, specs, &mut entries, per) {
        Ok(info) => (entries, Some(info)),
        Err(why) => {
            for entry in &mut entries {
                if entry.installed {
                    entry.installed = false;
                    entry.reason = Some(why.clone());
                }
            }
            abort(d, group, per);
            (entries, None)
        }
    }
}

fn said(e: &crate::act::Raise) -> String {
    if e.is_browser_error() {
        format!("iris could not install the observer ({})", text::flat(&browser_text(e), Some(160), false).into_string())
    } else {
        format!("iris could not install the observer ({})", e.class())
    }
}

/// The body of `marks.install`'s `try`: the start, each located node, the arm. `Err` is the sentence every entry still installed is given.
fn try_install(d: &mut dyn Drive, group: &str, specs: Vec<Value>, entries: &mut [Entry], per: f64) -> Result<Info, String> {
    let group_json = dumps_str(group);
    let specs_json = pyrepr::dumps(&Value::List(specs));
    // THE ENGINE IS SENT ONLY WHEN THE DOCUMENT HAS NONE (it is about 100 KB): a short expression asks the world's own copy first, and the first install in a document pays the second call
    let call = fill(START, &[GLOBAL, &group_json, &specs_json]);
    let mut started = d.probe(&fill(GUARDED, &[&call]), per, false).map_err(|e| said(&e))?;
    if matches!(started, Value::Null) {
        started = d.probe(&fill(START_ENGINE, &[&engine(), &group_json, &specs_json]), per, false).map_err(|e| said(&e))?;
    }
    let origin = if matches!(started, Value::Dict(_)) { num_of(started.get("origin")) } else { None };
    let Some(origin) = origin else { return Err("iris could not install the observer (the page's observer did not answer)".to_string()) };
    for entry in entries.iter_mut() {
        let (true, Some(node)) = (entry.installed, entry.node) else { continue };
        let args = [Value::Str(group.to_string()), Value::Str(entry.name.clone())];
        let got = on_element(d, node, ADD_NODE, per, Some(&args[..]), false).map_err(|e| said(&e))?;
        if !(matches!(got, Value::Dict(_)) && truthy(got.get("ok").unwrap_or(&Value::Null))) {
            entry.installed = false;
            entry.reason = Some("iris could not hand the element to the observer".to_string());
        }
    }
    let armed = d.probe(&fill(ARM, &[&group_json]), per, false).map_err(|e| said(&e))?;
    if matches!(armed, Value::Dict(_)) && truthy(armed.get("ok").unwrap_or(&Value::Null)) {
        // `float(armed.get("now", started.get("now", 0.0)))`
        let now = if armed.get("now").is_some() { num_of(armed.get("now")) } else if started.get("now").is_some() { num_of(started.get("now")) } else { Some(0.0) };
        return Ok(Info { origin, now: now.unwrap_or(0.0) });
    }
    Err("iris could not arm the observer".to_string())
}

/// `marks._abort(b, group, per)`: stop the observer a FAILED install may have started: no row will ever read it, so nothing else would. Best effort and silent.
fn abort(d: &mut dyn Drive, group: &str, per: f64) {
    let _ = d.probe(&fill(ABORT, &[&dumps_str(group)]), per, false);
}

/// `marks.read(b, group, timeout)`: `(Some(bank), None)` or `(None, Some(why))`: the page's bank for `group`, read ONCE, the observer stopped by it. A document that no longer has the observer (a
/// navigation) is a reason, never `not-seen`. Never fails.
pub fn read(d: &mut dyn Drive, group: &str, timeout: Option<f64>) -> (Option<Value>, Option<String>) {
    let raw = match d.probe(&fill(READ, &[&dumps_str(group)]), regions::timeout_of(timeout), false) {
        Ok(v) => v,
        Err(e) if e.is_browser_error() => return (None, Some(format!("iris could not read the observer ({})", text::flat(&browser_text(&e), Some(160), false).into_string()))),
        Err(e) => return (None, Some(format!("iris could not read the observer ({})", e.class()))),
    };
    let got = match &raw {
        Value::Str(s) => match iris_state::json::loads_probe(s.as_bytes()) {
            Ok(v) => v,
            Err(_) => return (None, Some("the observer's answer could not be read".to_string())),
        },
        other => other.clone(),
    };
    if !matches!(got, Value::Dict(_)) {
        return (None, Some(NO_OBSERVER_WHY.to_string()));
    }
    if !matches!(got.get("marks"), Some(Value::List(_))) || !got.get("origin").is_some_and(numeric::is_finite_number) {
        return (None, Some("the observer's answer could not be read".to_string()));
    }
    (Some(got), None)
}

/// `marks.to_film(page_ms, page_origin_ms, film_origin_ms)`: film seconds for a page `performance.now()` value, or `None`. Both documents count epoch milliseconds as `timeOrigin + now()`, so the
/// film's clock (origin `MediaRecorder.start()`) is the page's reading less the compositor's `timeOrigin + t0`. Rounded to the timeline's 3 places.
#[must_use]
pub fn to_film(page_ms: &Value, page_origin_ms: &Value, film_origin_ms: &Value) -> Option<f64> {
    let (p, o, f) = (num_of(Some(page_ms))?, num_of(Some(page_origin_ms))?, num_of(Some(film_origin_ms))?);
    let seconds = (o + p - f) / 1000.0;
    if !seconds.is_finite() || seconds < -0.5 {
        return None;
    }
    Some(py_round(if seconds > 0.0 { seconds } else { 0.0 }, 3))
}

fn rect_of(m: Option<&Value>, vi: Option<&Value>, frame: Option<(i64, i64)>, text_range: bool) -> (Value, Option<String>) {
    let (Some(m @ Value::Dict(_)), Some(vi @ Value::Dict(_))) = (m, vi) else { return (Value::Null, Some("the page gave no box".to_string())) };
    match regions::rect_from(m, vi, frame, if text_range { "the text" } else { "the element" }, text_range) {
        Ok(rect) => (rect, None),
        Err(why) => (Value::Null, Some(why)),
    }
}

fn float_value(v: f64, places: usize) -> Value {
    Value::Float(py_round(v, places))
}

/// `isinstance(v, int)`: a bool is one in Python too.
fn is_py_int(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::Int(_) | Value::BigInt(_) | Value::Bool(_)))
}

fn py_int_value(v: Option<&Value>) -> Option<i64> {
    match v {
        Some(Value::Int(i)) => Some(*i),
        Some(Value::Bool(b)) => Some(i64::from(*b)),
        Some(Value::BigInt(_)) => Some(i64::MAX),
        _ => None,
    }
}

/// `marks._track(bank_mark, info, origin, frame, want_seconds)`: a mark's `track` object, or `Null` when it asked for none.
fn track(bank_mark: &Value, bank: &Value, origin: &Value, frame: Option<(i64, i64)>, want_seconds: Option<f64>) -> Value {
    let (Some(want), Some(Value::List(raw_samples))) = (want_seconds.filter(|w| *w != 0.0), bank_mark.get("samples")) else { return Value::Null };
    let empty = Value::Dict(vec![]);
    let vi = match bank_mark.get("vi") {
        Some(v @ Value::Dict(_)) if truthy(v) => v,
        _ => &empty,
    };
    let bank_origin = bank.get("origin").cloned().unwrap_or(Value::Null);
    let mut samples: Vec<Value> = Vec::new();
    for s in raw_samples {
        let Value::List(s) = s else { continue };
        if s.len() != 7 || !s.iter().all(numeric::is_finite_number) {
            continue;
        }
        let Some(t) = to_film(&s[0], &bank_origin, origin) else { continue };
        let f = |i: usize| num_of(Some(&s[i])).unwrap_or(0.0);
        let mut row = vec![Value::Float(t)];
        row.extend((1..5).map(|i| float_value(f(i), 2)));
        row.push(float_value(f(5), 2));
        row.push(float_value(f(6), 2));
        samples.push(Value::List(row));
    }
    let raw = if is_py_int(bank_mark.get("raw")) { py_int_value(bank_mark.get("raw")).unwrap_or(0) } else { samples.len() as i64 };
    let limit = TRACK_SAMPLES_MAX;
    let keep: Vec<Value> = if samples.len() > limit {
        (0..limit).map(|i| samples[((i * (samples.len() - 1)) as f64 / (limit - 1) as f64).round_ties_even() as usize].clone()).collect()
    } else {
        samples.clone()
    };
    let view = match (vi.get("vw").and_then(|v| num_of(Some(v))), vi.get("vh").and_then(|v| num_of(Some(v)))) {
        (Some(w), Some(h)) => Value::dict(vec![("width".into(), float_value(w, 2)), ("height".into(), float_value(h, 2))]),
        _ => Value::Null,
    };
    Value::dict(vec![
        ("seconds".into(), float_value(want, 3)),
        ("samples".into(), Value::List(keep)),
        ("raw_count".into(), Value::Int(raw.max(samples.len() as i64))),
        ("capped".into(), Value::Bool(truthy(bank_mark.get("capped").unwrap_or(&Value::Null)) || samples.len() > limit)),
        ("viewport_css".into(), view),
        ("frame".into(), frame.map_or(Value::Null, |(w, h)| Value::dict(vec![("width".into(), Value::Int(w)), ("height".into(), Value::Int(h))]))),
        ("dpr".into(), vi.get("dpr").and_then(|v| num_of(Some(v))).map_or(Value::Null, |d| float_value(d, 3))),
    ])
}

fn opt_f(v: Option<f64>) -> Value {
    v.map_or(Value::Null, Value::Float)
}

/// `marks.rows(n, step_id, entries, bank, bank_why, origin, frame, stamped)`: the timeline `marks` rows of one step: one per authored mark, in authored order.
///
/// `entries` is [`install`]'s, `bank` is [`read`]'s answer (`None` with `bank_why` when it could not be had), `origin` the compositor's `timeOrigin + t0` in epoch ms (`None` when the compositor could not
/// be read), `frame` the film frame, `stamped` the film time of the stamp the compositor banked right AFTER the install (a second, independent reading of the same moment). Pure; never fails.
#[must_use]
pub fn rows(n: i64, step_id: &str, entries: &[Entry], bank: Option<&Value>, bank_why: Option<&str>, origin: Option<f64>, frame: Option<(i64, i64)>, stamped: Option<f64>) -> Vec<Value> {
    let origin_v = opt_f(origin);
    let mut by_name: HashMap<&str, &Value> = HashMap::new();
    if let Some(Value::List(items)) = bank.and_then(|b| b.get("marks")) {
        for item in items {
            if let Some(name) = item.get("name").and_then(Value::as_str).filter(|_| matches!(item, Value::Dict(_))) {
                by_name.insert(name, item);
            }
        }
    }
    let bank_origin = bank.and_then(|b| b.get("origin")).cloned().unwrap_or(Value::Null);
    let at = |v: Option<&Value>| to_film(v.unwrap_or(&Value::Null), &bank_origin, &origin_v);
    let until = bank.and_then(|b| at(b.get("now")));
    let window = bank.is_some_and(|b| b.get("stopped").and_then(Value::as_str) == Some("window"));
    let frames = bank.and_then(|b| b.get("frames")).filter(|v| matches!(v, Value::Int(_))).and_then(|v| if let Value::Int(i) = v { Some(*i) } else { None }).unwrap_or(0);
    let mut out = Vec::new();
    for entry in entries {
        let mut row = Value::dict(vec![
            ("n".into(), Value::Int(n)),
            ("step_id".into(), Value::Str(step_id.to_string())),
            ("name".into(), Value::Str(entry.name.clone())),
            ("source".into(), Value::Str(entry.source.clone())),
            ("seen".into(), Value::Null),
            ("visible_at_install".into(), Value::Bool(false)),
            ("checks".into(), Value::Null),
            ("t_installed".into(), Value::Null),
            ("t_stamped".into(), opt_f(stamped)),
            ("t_last_absent".into(), Value::Null),
            ("t_first_visible".into(), Value::Null),
            ("t_watched_until".into(), Value::Null),
            ("matches".into(), Value::Null),
            ("rect".into(), Value::Null),
            ("rect_end".into(), Value::Null),
            ("track".into(), Value::Null),
            ("reason".into(), Value::Null),
        ]);
        let set = |row: &mut Value, k: &str, v: Value| row.insert(k, v);
        let reason = |row: &mut Value, why: String| row.insert("reason", Value::Str(why));
        let clear_times = |row: &mut Value| {
            for k in ["t_installed", "t_last_absent", "t_watched_until"] {
                row.insert(k, Value::Null);
            }
        };
        if !entry.installed {
            reason(&mut row, entry.reason.clone().filter(|r| !r.is_empty()).unwrap_or_else(|| NOT_INSTALLED_WHY.to_string()));
            out.push(row);
            continue;
        }
        let Some(bank) = bank else {
            reason(&mut row, bank_why.filter(|w| !w.is_empty()).unwrap_or(NO_OBSERVER_WHY).to_string());
            out.push(row);
            continue;
        };
        let Some(item) = by_name.get(entry.name.as_str()).copied() else {
            reason(&mut row, "the observer's bank did not list this mark".to_string());
            out.push(row);
            continue;
        };
        if is_py_int(item.get("checks")) {
            set(&mut row, "checks", item.get("checks").cloned().unwrap_or(Value::Null));
        }
        let lost = item.get("lost").filter(|l| truthy(l));
        let seen = truthy(item.get("seen").unwrap_or(&Value::Null));
        if let (Some(lost), false) = (lost, seen) {
            let cause = lost.as_str().and_then(lost_why).unwrap_or("the observer lost this mark");
            reason(&mut row, cause.to_string());
            out.push(row);
            continue;
        }
        let t_installed = at(bank.get("t_install"));
        set(&mut row, "t_installed", opt_f(t_installed));
        set(&mut row, "t_watched_until", opt_f(until));
        // WHERE THE WATCHING ENDED, when it ended before the read: at the loss of a mark iris had seen, or at the observer's own hard stop for a mark it was still waiting on or tracking
        let done = truthy(item.get("done").unwrap_or(&Value::Null));
        let ended = if lost.is_some() {
            at(item.get("t_lost"))
        } else if window && !done {
            at(bank.get("stopped_at"))
        } else {
            None
        };
        let mut watched_until = until;
        if ended.is_some() {
            watched_until = ended;
            set(&mut row, "t_watched_until", opt_f(ended));
        }
        let last_absent = if item.get("t_absent").is_some_and(|v| !matches!(v, Value::Null)) { at(item.get("t_absent")) } else { None };
        set(&mut row, "t_last_absent", opt_f(last_absent));
        let text_range = entry.source == "text-range";
        if is_py_int(item.get("count")) && text_range {
            set(&mut row, "matches", item.get("count").cloned().unwrap_or(Value::Null));
        }
        if seen {
            let first = at(item.get("t_first"));
            if first.is_none() || t_installed.is_none() || until.is_none() {
                set(&mut row, "seen", Value::Null);
                reason(&mut row, NO_CLOCK_WHY.to_string());
                clear_times(&mut row);
                out.push(row);
                continue;
            }
            set(&mut row, "seen", Value::Bool(true));
            set(&mut row, "t_first_visible", opt_f(first));
            set(&mut row, "visible_at_install", Value::Bool(truthy(item.get("at_install").unwrap_or(&Value::Null))));
            let mut reasons: Vec<String> = Vec::new();
            let (rect, why) = rect_of(item.get("m"), item.get("vi"), frame, text_range);
            set(&mut row, "rect", rect);
            if let Some(why) = why {
                reasons.push(format!("when it first showed: {why}"));
            }
            match item.get("end") {
                Some(end @ Value::Dict(_)) => {
                    let (rect_end, why_end) = rect_of(end.get("m"), end.get("vi"), frame, text_range);
                    set(&mut row, "rect_end", rect_end);
                    if let Some(why) = why_end {
                        reasons.push(format!("at the read: {why}"));
                    }
                }
                _ if lost.is_some() => {
                    let cause = lost.and_then(Value::as_str).and_then(lost_after_seen_why).unwrap_or("the observer lost this mark");
                    reasons.push(format!("tracking stopped at {:.3} s of the film because {cause}; what iris saw before that is kept", watched_until.unwrap_or(0.0)));
                }
                _ => reasons.push("at the read: it was no longer showing".to_string()),
            }
            if let (true, true, Some(ended)) = (window && !done, lost.is_none(), ended) {
                reasons.push(format!("the observer stopped itself at its {} s limit, so the watch (and any track) ends at {ended:.3} s of the film", HARD_STOP_MS / 1000));
            }
            if truthy(item.get("ambiguous").unwrap_or(&Value::Null)) {
                reasons.push("more than one rendered place contains the text and the mark has no `nth`, so the rect is the first one in document order".to_string());
            }
            if !reasons.is_empty() {
                set(&mut row, "reason", Value::Str(reasons.join("; ")));
            }
            set(&mut row, "track", track(item, bank, &origin_v, frame, entry.track));
        } else {
            let (Some(t_installed), Some(until)) = (t_installed, until) else {
                reason(&mut row, NO_CLOCK_WHY.replace("the page saw it, and ", ""));
                clear_times(&mut row);
                out.push(row);
                continue;
            };
            if window {
                let stop = at(bank.get("stopped_at"));
                reason(&mut row, window_why(&stop.map_or_else(|| "?".to_string(), |s| format!("{s:.3}")), &format!("{until:.3}")));
                if stop.is_none() {
                    clear_times(&mut row);
                }
                out.push(row);
                continue;
            }
            set(&mut row, "seen", Value::Bool(false));
            let checks = py_int_value(item.get("checks")).filter(|_| is_py_int(item.get("checks"))).unwrap_or(0);
            let looks = if checks != 0 { format!("{checks} looks") } else { "looks".to_string() };
            let mut why = format!(
                "iris could not see it in any of its {looks}, from {t_installed:.3} s to {until:.3} s of the film; it looks every {MIN_GAP_MS} to {IDLE_GAP_MS} ms (slower on a heavy page), so something that showed for less than that could have been missed"
            );
            if frames != 0 && entry.source == "text-range" {
                why.push_str(&format!("; the page has {frames} iframe{} and iris does not search the text inside them (or inside a closed shadow root)", if frames == 1 { "" } else { "s" }));
            }
            reason(&mut row, why);
        }
        out.push(row);
    }
    out
}

// ---------------------------------------------------------------------------------------------------------------- the take's side

/// One step's marks as the take holds them (`_Stamps.marks[n]`): what the install kept, and what the read brought back.
#[derive(Clone, Debug)]
pub struct MarkRec {
    pub entries: Vec<Entry>,
    pub info: Option<Info>,
    pub bank: Option<Value>,
    pub bank_why: Option<String>,
    /// The observer's name in the page, `s<n>`.
    pub group: String,
}

impl Stamps<'_> {
    /// `_Stamps.install_marks(b, budget, n, wanted, refs)`: install step `n`'s `mark` observer in the page: ONE call here, before the step's act, and ONE read ([`Stamps::read_marks`]) after its dwell.
    /// Between the two the host sends the page nothing (V-05). A locator is resolved against what the take ALREADY observed (`observed_ref`, no fresh `observe`), a `{text}` is watched for by the
    /// observer itself. Charged to direction's pool like every read, refused while the sign-in shield is up and once the take's allowance is spent, and a refusal is an entry with a reason: never a
    /// failure, never a changed ledger.
    pub(crate) fn install_marks(&mut self, d: &mut dyn Drive, budget: &Budget, n: i64, wanted: &Value, refs: &crate::observe::RefTable) {
        let Value::Dict(items) = wanted else { return };
        let rec = self.marks.entry(n).or_insert_with(|| MarkRec { entries: vec![], info: None, bank: None, bank_why: None, group: format!("s{n}") });
        let (allowance, spent) = Stamps::allowance(d, budget);
        if self.relay.is_shielded() {
            rec.entries = refused(wanted, SHIELD_WHY);
        } else if let Some(why) = spent {
            rec.entries = refused(wanted, why);
        } else {
            let mut resolved: Resolved = HashMap::new();
            for (name, want) in items.iter().take(REGION_NAMES_MAX) {
                if matches!(want, Value::Dict(_)) && want.get("text").is_none() {
                    let answer = match observed_ref(refs, want, Asker::Mark) {
                        Ok((_, true)) => (None, Some(FRAME_READ_WHY.to_string())),
                        Ok((node, false)) => (Some(node), None),
                        Err(why) => (None, Some(why)),
                    };
                    resolved.insert(name.clone(), answer);
                }
            }
            let began = d.monotonic();
            let (entries, info) = install(d, &rec.group, wanted, &resolved, allowance);
            budget.charge(d.monotonic() - began);
            rec.entries = entries;
            rec.info = info;
        }
        // THE COMPOSITOR'S STAMP OF THE INSTALL: when it RAN the command, a few ms after the page's own `now()` at the install, which is how the clock mapping is checked against the stamps
        crate::take::Camera::event(self, "mark");
    }

    /// `_Stamps.read_marks(b, budget, n)`: the step's marks, read from the page ONCE (after the dwell), which also stops the observer.
    pub(crate) fn read_marks(&mut self, d: &mut dyn Drive, budget: &Budget, n: i64) {
        if !self.marks.get(&n).is_some_and(|r| r.info.is_some()) {
            return;
        }
        crate::take::Camera::event(self, "mark_read");
        let (allowance, spent) = Stamps::allowance(d, budget);
        let shielded = self.relay.is_shielded();
        let Some(rec) = self.marks.get_mut(&n) else { return };
        if shielded {
            rec.bank_why = Some(SHIELD_WHY.to_string());
        } else if let Some(why) = spent {
            rec.bank_why = Some(why.to_string());
        } else {
            let began = d.monotonic();
            let (bank, why) = read(d, &rec.group, allowance);
            budget.charge(d.monotonic() - began);
            rec.bank = bank;
            rec.bank_why = why;
        }
    }
}

/// `recorder._mark_rows(rows, facts, banked)`: the timeline's `marks`: one row per authored mark of every step that ran, in step order. A step that ran and carries a `mark` always has its rows. One whose
/// marks were never installed (the act resolved no element, the shield was up, the allowance was spent) says why per mark.
#[must_use]
pub fn timeline_rows(step_rows: &[Value], facts: &crate::film_timeline::Facts, banked: &HashMap<(i64, String), f64>) -> Vec<Value> {
    let mut out = Vec::new();
    for row in step_rows {
        if row.get("ran") != Some(&Value::Bool(true)) {
            continue;
        }
        let n = match row.get("n") {
            Some(Value::Int(i)) => *i,
            _ => continue,
        };
        let step = usize::try_from(n - 1).ok().and_then(|i| facts.doc_steps.get(i)).filter(|s| matches!(s, Value::Dict(_)));
        let Some(wanted @ Value::Dict(items)) = step.and_then(|s| s.get("mark")) else { continue };
        if items.is_empty() {
            continue;
        }
        let rec = facts.marks.get(&n);
        let id = row.get("id").and_then(Value::as_str).unwrap_or("");
        let stamped = rec.and_then(|_| banked.get(&(n, "mark".to_string()))).map(|ms| py_round(ms / 1000.0, 3));
        match rec.filter(|r| !r.entries.is_empty()) {
            None => out.extend(rows(n, id, &refused(wanted, NOT_INSTALLED_WHY), None, None, facts.film_origin_ms, facts.frame, stamped)),
            Some(rec) => out.extend(rows(n, id, &rec.entries, rec.bank.as_ref(), rec.bank_why.as_deref(), facts.film_origin_ms, facts.frame, stamped)),
        }
    }
    out
}
