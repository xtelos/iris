//! `iris/regions.py` (P8-44 stage 4): where one located element sits in the film, read from the page's isolated world and turned into the rect the timeline's `target` row carries.
//!
//! [`read_node`] (the acted element, read right after its act), [`read_text`] (a `rect_of` region named by its text, P8-45 stage 2) and [`build_rect`]. Nothing here writes a ledger, a verdict
//! or a state: a read is a navigation aid and is never allowed to break the hand that is filming.

use iris_verdict::{text, Value};

use crate::act::readbacks::on_element;
use crate::act::{Drive, Raise};
use crate::measure::py_round;
use crate::scripts::expand;

/// `regions.READ_TIMEOUT`: the most one CDP call of a read may take.
pub const READ_TIMEOUT: f64 = 5.0;
/// `regions.READ_CALLS`: a node read makes up to four calls.
pub const READ_CALLS: f64 = 4.0;
/// `regions.LINES_SCANNED_MAX`.
pub const LINES_SCANNED_MAX: i64 = 64;
/// `regions.LINE_RECTS_MAX`.
pub const LINE_RECTS_MAX: usize = 8;
/// `regions.SANE`: a box wider or taller than this is not a layout.
pub const SANE: f64 = 1.0e7;

const NODE_HEAD: &str = include_str!("../../iris-js/assets/regions/NODE_FN.1.js");
const NODE_TAIL: &str = include_str!("../../iris-js/assets/regions/NODE_FN.2.js");
const MEASURE: &str = include_str!("../../iris-js/assets/regions/MEASURE.js");
const TEXT_FN_HEAD: &str = include_str!("../../iris-js/assets/regions/TEXT_FN.1.js");
const TEXT_FN_TAIL: &str = include_str!("../../iris-js/assets/regions/TEXT_FN.2.js");
const TEXT_EXPR_HEAD: &str = include_str!("../../iris-js/assets/regions/TEXT_EXPR.1.js");
const TEXT_EXPR_TAIL: &str = include_str!("../../iris-js/assets/regions/TEXT_EXPR.2.js");
/// `regions.TEXT_NODES_MAX`, `TEXT_TRIES_MAX`: the search's own bounds. `TEXT_MATCHES_MAX` is `timeline_schema.TEXT_MATCHES_MAX`.
pub const TEXT_NODES_MAX: i64 = 20000;
pub const TEXT_TRIES_MAX: i64 = 2000;
/// `regions.TEXT_MATCHES_MAX` (`timeline_schema.TEXT_MATCHES_MAX`).
pub const TEXT_MATCHES_MAX: i64 = 50;

pub(crate) fn measure_js() -> String {
    MEASURE.replace("%(lines)d", &LINES_SCANNED_MAX.to_string()).replace("%(keep)d", &LINE_RECTS_MAX.to_string())
}

/// `regions._NODE_FN`: the measurement of a located node, `this` the element, in the isolated world.
#[must_use]
pub fn node_fn() -> String {
    expand(&format!("{NODE_HEAD}{}{NODE_TAIL}", measure_js()))
}

/// `regions._TEXT_FN`: `irisFindText` with `irisMeasure` composed in, markers expanded (the marks observer's engine carries it too).
#[must_use]
pub(crate) fn text_fn() -> String {
    expand(&format!("{TEXT_FN_HEAD}{}{TEXT_FN_TAIL}", measure_js()))
}

/// `regions._TEXT_EXPR % (json.dumps(needle), TEXT_NODES_MAX, TEXT_TRIES_MAX, TEXT_MATCHES_MAX)`: the `{text}` search, run in the isolated world over the document's own text nodes.
#[must_use]
pub fn text_expr(needle: &str) -> String {
    let function = text_fn();
    let tail = TEXT_EXPR_TAIL
        .replacen("%s", &iris_script::pyrepr::dumps(&Value::Str(needle.to_string())), 1)
        .replacen("%d", &TEXT_NODES_MAX.to_string(), 1)
        .replacen("%d", &TEXT_TRIES_MAX.to_string(), 1)
        .replacen("%d", &TEXT_MATCHES_MAX.to_string(), 1);
    format!("{TEXT_EXPR_HEAD}{function}{tail}")
}

fn num(v: Option<&Value>) -> Option<f64> {
    match v {
        Some(Value::Int(i)) => Some(*i as f64),
        Some(Value::Float(f)) if f.is_finite() => Some(*f),
        _ => None,
    }
}

fn r(x: f64, places: usize) -> Value {
    Value::Float(py_round(x, places))
}

fn view_cut(b: [f64; 4], vw: f64, vh: f64) -> Option<(f64, f64, f64, f64)> {
    let (x, y, w, h) = (b[0], b[1], b[2], b[3]);
    let (x0, y0) = (x.max(0.0), y.max(0.0));
    let (x1, y1) = ((x + w).min(vw), (y + h).min(vh));
    (x1 > x0 && y1 > y0).then_some((x0, y0, x1, y1))
}

fn vectors(cut: (f64, f64, f64, f64), vw: f64, vh: f64) -> (Value, Value) {
    let (x0, y0, x1, y1) = cut;
    let (cw, ch) = (x1 - x0, y1 - y0);
    (
        Value::List(vec![r(x0 / vw, 6), r(y0 / vh, 6), r(cw / vw, 6), r(ch / vh, 6)]),
        Value::List(vec![r(x0, 2), r(y0, 2), r(cw, 2), r(ch, 2)]),
    )
}

fn four(v: &Value) -> Option<[f64; 4]> {
    let Value::List(l) = v else { return None };
    if l.len() != 4 {
        return None;
    }
    Some([num(l.first())?, num(l.get(1))?, num(l.get(2))?, num(l.get(3))?])
}

/// `regions.build_rect(box, view, scroll, dpr, frame, full=, lines=, line_boxes=)`: `Ok(rect)` or `Err(reason)` from one CSS box and the viewport it was read in. Pure; never panics.
///
/// `frame` is `(width, height)` in film pixels. `box_` is `[x, y, w, h]` in CSS pixels AFTER the ancestors that clip it, `full` the box before they cut it.
pub fn build_rect(box_: &Value, view: (Option<f64>, Option<f64>), scroll: (Option<f64>, Option<f64>), dpr: Option<f64>, frame: (i64, i64), full: Option<&Value>) -> Result<Value, String> {
    build_rect_lines(box_, view, scroll, dpr, frame, full, None, None)
}

/// [`build_rect`] with `lines` (how many line boxes the box unions: a wrapped text range) and `line_boxes` (those lines, each cut like the union).
#[allow(clippy::too_many_arguments)]
pub fn build_rect_lines(
    box_: &Value,
    view: (Option<f64>, Option<f64>),
    scroll: (Option<f64>, Option<f64>),
    dpr: Option<f64>,
    frame: (i64, i64),
    full: Option<&Value>,
    lines: Option<i64>,
    line_boxes: Option<&Value>,
) -> Result<Value, String> {
    let bad = || "the page gave a box iris could not read as numbers".to_string();
    let Some(b) = four(box_) else { return Err(bad()) };
    let (Some(vw), Some(vh)) = (view.0, view.1) else { return Err(bad()) };
    let (Some(sx), Some(sy)) = (scroll.0, scroll.1) else { return Err(bad()) };
    let fullv = match full {
        Some(f) => Some(four(f).ok_or_else(bad)?),
        None => None,
    };
    if !(0.0 < vw && vw <= SANE && 0.0 < vh && vh <= SANE) || b.iter().any(|v| v.abs() > SANE) {
        return Err("the page gave a viewport or a box that is not a layout".to_string());
    }
    let (x, y, w, h) = (b[0], b[1], b[2], b[3]);
    if w <= 0.0 || h <= 0.0 {
        return Err("the element has no size on this page (it is empty or not displayed)".to_string());
    }
    let Some(cut) = view_cut(b, vw, vh) else {
        return Err(format!("the element is outside the viewport (the page was scrolled to {sx:.0}, {sy:.0}), so it is not in the film"));
    };
    let f = fullv.unwrap_or(b);
    if f.iter().any(|v| v.abs() > SANE) {
        return Err("the page gave a viewport or a box that is not a layout".to_string());
    }
    let round2 = |v: f64| py_round(v, 2);
    let clipped = cut != (x, y, x + w, y + h) || [round2(f[0]), round2(f[1]), round2(f[2]), round2(f[3])] != [round2(x), round2(y), round2(w), round2(h)];
    let (fractions, css) = vectors(cut, vw, vh);
    let mut rect = Value::dict(vec![
        ("fractions".into(), fractions),
        ("css".into(), css),
        ("clipped".into(), Value::Bool(clipped)),
        ("viewport_css".into(), Value::dict(vec![("width".into(), r(vw, 2)), ("height".into(), r(vh, 2))])),
        ("scroll".into(), Value::List(vec![r(sx, 2), r(sy, 2)])),
        ("dpr".into(), dpr.map_or(Value::Null, |d| r(d, 3))),
        ("frame".into(), Value::dict(vec![("width".into(), Value::Int(frame.0)), ("height".into(), Value::Int(frame.1))])),
    ]);
    if clipped {
        rect.insert("css_unclipped", Value::List(vec![r(f[0], 2), r(f[1], 2), r(f[2], 2), r(f[3], 2)]));
    }
    if let Some(n) = lines {
        rect.insert("lines", Value::Int(n));
        if n > 1 {
            if let Some(Value::List(lbs)) = line_boxes.filter(|l| matches!(l, Value::List(v) if !v.is_empty())) {
                let mut kept: Vec<Value> = Vec::new();
                for lb in lbs.iter().take(LINE_RECTS_MAX) {
                    let Some(four) = four(lb) else { continue };
                    if let Some(lcut) = view_cut(four, vw, vh) {
                        let (lf, lc) = vectors(lcut, vw, vh);
                        kept.push(Value::dict(vec![("fractions".into(), lf), ("css".into(), lc)]));
                    }
                }
                rect.insert("rects", Value::List(kept));
            }
        }
    }
    Ok(rect)
}

const CLIPPED_AWAY: &str = "a container that scrolls or hides its overflow (or by a clip path), so it is not in the film";

/// `regions._from(got, frame, which, what, text)`: `Ok(rect)` or `Err(reason)`. A node is `which` 0, `what` "the element", not text; a text range is the `which`th match, "the text", with its lines.
fn from_reading(got: Option<&Value>, frame: (i64, i64), which: usize, what: &str, text_range: bool) -> Result<Value, String> {
    let Some(got @ Value::Dict(_)) = got else { return Err("the page's answer could not be read".to_string()) };
    let meas = match got.get("m") {
        Some(Value::List(l)) => match l.get(which) {
            Some(m @ Value::Dict(_)) => m,
            _ => return Err("the page gave no box".to_string()),
        },
        _ => return Err("the page gave no box".to_string()),
    };
    let truthy = |v: Option<&Value>| match v {
        Some(Value::Bool(b)) => *b,
        Some(Value::Int(i)) => *i != 0,
        Some(Value::Float(f)) => *f != 0.0,
        Some(Value::Str(s)) => !s.is_empty(),
        Some(Value::List(l)) => !l.is_empty(),
        Some(Value::Dict(d)) => !d.is_empty(),
        _ => false,
    };
    if truthy(meas.get("many")) {
        return Err(format!("{what} wraps over more than {LINES_SCANNED_MAX} lines, so iris did not measure it"));
    }
    if matches!(meas.get("n"), Some(Value::Int(0))) {
        return Err("the element has no size on this page (it is empty or not displayed)".to_string());
    }
    if truthy(meas.get("unknown")) {
        let said = match meas.get("unknown") {
            Some(Value::Str(s)) => s.clone(),
            Some(other) => iris_script::pyrepr::str_of(other),
            None => String::new(),
        };
        return Err(format!("{what} sits under a clip iris cannot reduce to a box ({}), so iris did not say where it is", text::flat(&said, Some(40), false).into_string()));
    }
    let Some(box_) = meas.get("box").filter(|v| !matches!(v, Value::Null)) else {
        return Err(format!("{what} is clipped away by {CLIPPED_AWAY}"));
    };
    let lines = if text_range { if let Some(Value::Int(n)) = meas.get("n") { Some(*n) } else { None } } else { None };
    let line_boxes = meas.get("rects").filter(|v| matches!(v, Value::List(_)));
    build_rect_lines(box_, (num(got.get("vw")), num(got.get("vh"))), (num(got.get("sx")), num(got.get("sy"))), num(got.get("dpr")), frame, meas.get("full").filter(|v| !matches!(v, Value::Null)), lines, line_boxes)
}

/// `regions.rect_from(measure, view, frame, what, text)`: `Ok(rect)` or `Err(reason)` from one page-side measurement (`irisMeasure`'s `n`, `full`, `box`, `rects`, `unknown`, `many`) and the view it was taken in
/// (`{vw, vh, sx, sy, dpr}`). The marks observer banks both at the instant it saw the thing. Pure. A `frame` of `None` is the frozen function's `frame[0]` on `None`: everything before the rect is built
/// answers as it does, and the build itself is "could not read as numbers".
pub fn rect_from(measure: &Value, view: &Value, frame: Option<(i64, i64)>, what: &str, text_range: bool) -> Result<Value, String> {
    let Value::Dict(items) = view else { return Err("the page's answer could not be read".to_string()) };
    let mut got: Vec<(String, Value)> = items.iter().filter(|(k, _)| k != "m").cloned().collect();
    got.push(("m".to_string(), Value::List(vec![measure.clone()])));
    let got = Value::Dict(got);
    match from_reading(Some(&got), frame.unwrap_or((0, 0)), 0, what, text_range) {
        Ok(_) if frame.is_none() => Err("the page gave a box iris could not read as numbers".to_string()),
        other => other,
    }
}

/// `regions._timeout_of(timeout)`: the per-call bound of a read, the whole allowance spread over the calls a read makes.
pub(crate) fn timeout_of(timeout: Option<f64>) -> f64 {
    match timeout {
        None => READ_TIMEOUT,
        Some(t) if t.is_finite() => (t / READ_CALLS).min(READ_TIMEOUT).max(0.05),
        Some(_) => READ_TIMEOUT,
    }
}

/// `regions.read_node(b, backend_node_id, frame, timeout)`: `(rect, None)` or `(None, reason)`, the box of one located node in the isolated world. `timeout` is the seconds the take has
/// left for this read (`None`: the usual bound). Never fails: a node that has gone from the page, a browser that stopped answering and a world that cannot be had are each a reason.
pub fn read_node(d: &mut dyn Drive, backend_node_id: i64, frame: (i64, i64), timeout: Option<f64>) -> (Value, Value) {
        let raw = on_element(d, backend_node_id, &node_fn(), timeout_of(timeout), None, false);
    let got = match raw {
        Ok(v) => v,
        Err(e) if e.is_browser_error() => {
            let said = match &e {
                Raise::Browser { message, .. } => message.clone(),
                other => other.message(),
            };
            return (Value::Null, Value::Str(format!("iris could not measure the element ({})", text::flat(&said, Some(160), false).into_string())));
        }
        Err(e) => return (Value::Null, Value::Str(format!("iris could not measure the element ({})", e.class()))),
    };
    match from_reading(Some(&got), frame, 0, "the element", false) {
        Ok(rect) => (rect, Value::Null),
        Err(why) => (Value::Null, Value::Str(why)),
    }
}

const NOT_FOUND: &str = "no rendered text on the page contains it (whitespace is collapsed as the page paints it, `text-transform` is not applied, and a credential field's text is not searched: write the text as it is in the page source)";

/// `regions.read_text(b, needle, nth, frame, timeout)`: `(rect, None, matches)` or `(None, reason, matches)`, the box of a rendered text range.
///
/// `needle` is the AUTHOR'S text (validated, never a credential); `nth` picks among several rendered matches in document order. Several matches with no `nth` is a refusal, not the first one: a
/// ring that hugs the wrong word is the false picture this is here to prevent. `matches` is how many rendered matches the scan saw (`Null` when it could not scan).
pub fn read_text(d: &mut dyn Drive, needle: &str, nth: Option<&Value>, frame: (i64, i64), timeout: Option<f64>) -> (Value, Value, Value) {
    let raw = d.probe(&text_expr(needle), timeout_of(timeout), false);
    let raw = match raw {
        Ok(v) => v,
        Err(e) if e.is_browser_error() => {
            let said = match &e {
                Raise::Browser { message, .. } => message.clone(),
                other => other.message(),
            };
            return (Value::Null, Value::Str(format!("iris could not search the page's text ({})", text::flat(&said, Some(160), false).into_string())), Value::Null);
        }
        Err(e) => return (Value::Null, Value::Str(format!("iris could not search the page's text ({})", e.class())), Value::Null),
    };
    let got = match &raw {
        Value::Str(s) => iris_state::json::loads_probe(s.as_bytes()).ok().filter(|v| matches!(v, Value::Dict(_))),
        Value::Dict(_) => Some(raw.clone()),
        _ => None,
    };
    let Some(got) = got else { return (Value::Null, Value::Str("the page's answer could not be read".to_string()), Value::Null) };
    let truthy = |v: Option<&Value>| match v {
        Some(Value::Bool(b)) => *b,
        Some(Value::Int(i)) => *i != 0,
        Some(Value::Float(f)) => *f != 0.0,
        Some(Value::Str(s)) => !s.is_empty(),
        Some(Value::List(l)) => !l.is_empty(),
        Some(Value::Dict(d)) => !d.is_empty(),
        _ => false,
    };
    if truthy(got.get("empty")) {
        return (Value::Null, Value::Str("the text to find is only whitespace, so there is nothing to look for".to_string()), Value::Int(0));
    }
    let count = match got.get("m") {
        Some(Value::List(l)) => l.len(),
        _ => 0,
    };
    let capped = truthy(got.get("capped"));
    let n = Value::Int(count as i64);
    if truthy(got.get("stopped")) {
        let why = match got.get("why") {
            Some(Value::Str(w)) if w == "nodes" => "too many text nodes",
            Some(Value::Str(w)) if w == "tries" => "too many occurrences to measure",
            _ => "no document body",
        };
        return (Value::Null, Value::Str(format!("the text search stopped at its bound ({why}) before it could say where the text is")), n);
    }
    if count == 0 {
        return (Value::Null, Value::Str(NOT_FOUND.to_string()), Value::Int(0));
    }
    let nth = match nth {
        None | Some(Value::Null) => {
            if count > 1 {
                return (Value::Null, Value::Str(format!("{}{count} rendered places contain it and the entry has no `nth`, so iris will not pick one", if capped { "at least " } else { "" })), n);
            }
            0
        }
        Some(Value::Int(i)) => *i,
        // the validator only lets an integer through; a value that is not one is a read that cannot place the text
        Some(_) => return (Value::Null, Value::Str("the page's answer could not be read".to_string()), n),
    };
    if nth >= count as i64 {
        if capped {
            return (Value::Null, Value::Str(format!("at least {count} rendered places contain it and the scan stops there, so `nth` {nth} is out of reach")), n);
        }
        return (Value::Null, Value::Str(format!("only {count} rendered place(s) contain it and `nth` asks for the one at {nth}")), n);
    }
    match from_reading(Some(&got), frame, usize::try_from(nth).unwrap_or(0), "the text", true) {
        Ok(rect) => (rect, Value::Null, n),
        Err(why) => (Value::Null, Value::Str(why), n),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn l(v: &[f64]) -> Value {
        Value::List(v.iter().map(|x| Value::Float(*x)).collect())
    }

    #[test]
    fn a_box_inside_the_viewport_is_a_rect_with_fractions_of_it() {
        let rect = build_rect(&l(&[200.0, 300.0, 80.0, 60.0]), (Some(800.0), Some(600.0)), (Some(0.0), Some(0.0)), Some(1.0), (800, 600), None).unwrap();
        assert_eq!(rect.get("fractions"), Some(&l(&[0.25, 0.5, 0.1, 0.1])));
        assert_eq!(rect.get("clipped"), Some(&Value::Bool(false)));
        assert_eq!(rect.get("frame").and_then(|f| f.get("width")), Some(&Value::Int(800)));
    }

    #[test]
    fn a_box_with_no_size_and_one_outside_the_viewport_each_say_so() {
        let none = build_rect(&l(&[0.0, 0.0, 0.0, 5.0]), (Some(800.0), Some(600.0)), (Some(0.0), Some(0.0)), None, (800, 600), None).unwrap_err();
        assert_eq!(none, "the element has no size on this page (it is empty or not displayed)");
        let out = build_rect(&l(&[900.0, 10.0, 5.0, 5.0]), (Some(800.0), Some(600.0)), (Some(0.0), Some(12.0)), None, (800, 600), None).unwrap_err();
        assert_eq!(out, "the element is outside the viewport (the page was scrolled to 0, 12), so it is not in the film");
    }

    #[test]
    fn a_box_cut_by_its_ancestors_is_clipped_and_names_the_uncut_one() {
        let rect = build_rect(&l(&[10.0, 10.0, 50.0, 50.0]), (Some(800.0), Some(600.0)), (Some(0.0), Some(0.0)), None, (800, 600), Some(&l(&[10.0, 10.0, 90.0, 50.0]))).unwrap();
        assert_eq!(rect.get("clipped"), Some(&Value::Bool(true)));
        assert_eq!(rect.get("css_unclipped"), Some(&l(&[10.0, 10.0, 90.0, 50.0])));
    }

    #[test]
    fn the_node_function_is_the_pinned_one_with_its_holes_filled_and_markers_expanded() {
        let f = node_fn();
        assert!(!f.contains("%(lines)d") && !f.contains("%(keep)d") && !f.contains("/*@iris:"));
        assert!(f.contains("irisMeasure") && f.contains("irisClipBox"));
    }
}
