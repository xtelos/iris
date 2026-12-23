//! `iris/live_timeline.py`: the live take's TARGET rows and the per-batch-step gate windows (P8-46, stage 5).
//!
//! The camera stamps CALLS on the compositor's clock (`live_shield::Core::stamp`: `start`, the `act` stamp at each verb's gate, `acted`, `end`) and keeps the gate's box of each verb
//! (`live_shield::GateNote`). This module turns those notes into what the timeline rows need and nothing else: it makes no read of the page (a recording changes no dispatch), so the gate's box is
//! the only rect a live row has.
//!
//! * [`rect_from_gate`] is `live_timeline.rect_from_gate` (the box clipped to the session's WINDOW, `scroll` null with its reason);
//! * [`target`] is `_target` (the `moment: "gate"` read of the `k`-th act step of a call, or an `unresolved` one saying why);
//! * [`aligned`] and [`aligned_gates`] are the alignment rule (`len(gates) == len(acts)`, else NO target is matched to a step: a guess would put a box on the wrong row);
//! * [`own_window`] is `_own_window` (a batch's `k`-th act step runs from its own gate to the next step's gate, the last to the call's `acted`);
//! * [`assemble`] is the first half of `timeline` (the ledger, the stamps each step is joined to and the steps whose window is the batch's); [`finish`] is the second (a row's `target`, the
//!   `window_approx` mark, the clicks a shared window cannot place); [`jitter`] is `jitter` (the stamps of a batch's gates included).
//!
//! A ROW NEVER CARRIES WHAT WAS TYPED: nothing here reads a step's value.

use std::collections::{HashMap, HashSet};

use iris_verdict::Value;

use crate::live_shield::{Call, CallStep, GateNote, STEP_STRIDE};
use crate::measure::py_round;

/// The reason a step whose gate note cannot be matched to it carries (`_target`).
pub const UNMATCHED: &str = "the gate's box was not matched to this step (a batch whose steps and gates do not line up, or a step refused before its gate)";
/// `rect_from_gate`'s four reasons, verbatim.
pub const NO_BOX: &str = "the gate measured no box for this target";
pub const NO_VIEWPORT: &str = "the viewport's size is not known, so the box cannot be placed on the frame";
pub const NO_FRAME: &str = "the film frame's size is not known";
pub const NOTHING_INSIDE: &str = "the target's box has nothing inside the viewport";
/// The `scroll_reason` of every rect.
pub const SCROLL_REASON: &str = "the gate reads the box and not the scroll offsets; the box is relative to the viewport";

fn f(x: f64) -> Value {
    Value::Float(x)
}

/// A viewport side as Python prints it: `vw if vw != int(vw) else int(vw)`.
fn side(v: f64) -> Value {
    if v == v.trunc() && v.abs() < 9.0e15 {
        Value::Int(v as i64)
    } else {
        Value::Float(v)
    }
}

/// `rect_from_gate(box, window, dpr, frame)`: `(Some(rect), None)` or `(None, Some(why))`.
///
/// `box_` is the gate's `[x, y, w, h]` in viewport CSS pixels. A box that leaves the viewport is CLIPPED to it (`clipped: true`, `css_unclipped` the whole box); one with nothing inside it is `None`
/// with a reason. `dpr` that is not a finite positive number is 1, and a whole one is an integer (the frozen `b.dpr` is the launch flag's integer; a device's exact ratio stays a float).
#[must_use]
pub fn rect_from_gate(box_: Option<&[f64]>, window: Option<(f64, f64)>, dpr: Option<f64>, frame: Option<(i64, i64)>) -> (Option<Value>, Option<&'static str>) {
    let Some(&[x, y, w, h]) = box_.filter(|b| b.len() == 4 && b.iter().all(|v| v.is_finite())) else {
        return (None, Some(NO_BOX));
    };
    let Some((vw, vh)) = window.filter(|(vw, vh)| *vw > 0.0 && *vh > 0.0 && vw.is_finite() && vh.is_finite()) else {
        return (None, Some(NO_VIEWPORT));
    };
    let Some((fw, fh)) = frame.filter(|(fw, fh)| *fw > 0 && *fh > 0) else {
        return (None, Some(NO_FRAME));
    };
    let (x0, y0, x1, y1) = (x.max(0.0), y.max(0.0), vw.min(x + w), vh.min(y + h));
    if w <= 0.0 || h <= 0.0 || x1 <= x0 || y1 <= y0 {
        return (None, Some(NOTHING_INSIDE));
    }
    let clipped = (x0, y0, x1, y1) != (x, y, x + w, y + h);
    let dpr_v = match dpr {
        Some(d) if d.is_finite() && d > 0.0 => {
            if d == d.trunc() {
                Value::Int(d as i64)
            } else {
                f(d)
            }
        }
        _ => Value::Int(1),
    };
    let list = |items: [f64; 4], digits: usize| Value::List(items.iter().map(|v| f(py_round(*v, digits))).collect());
    let mut rect = Value::dict(vec![
        ("fractions".into(), list([x0 / vw, y0 / vh, (x1 - x0) / vw, (y1 - y0) / vh], 6)),
        ("css".into(), list([x0, y0, x1 - x0, y1 - y0], 2)),
        ("clipped".into(), Value::Bool(clipped)),
        ("viewport_css".into(), Value::dict(vec![("width".into(), side(vw)), ("height".into(), side(vh))])),
        ("scroll".into(), Value::Null),
        ("scroll_reason".into(), Value::Str(SCROLL_REASON.into())),
        ("dpr".into(), dpr_v),
        ("frame".into(), Value::dict(vec![("width".into(), Value::Int(fw)), ("height".into(), Value::Int(fh))])),
    ]);
    if clipped {
        rect.insert("css_unclipped", list([x, y, w, h], 2));
    }
    (Some(rect), None)
}

/// `_target(call, step_gates, k, frame, window, dpr, t)`: the `moment: "gate"` target of the `k`-th act step of a call, or an `unresolved` read saying why not. `t` is the row's `t_action`.
#[must_use]
pub fn target(step_gates: &[GateNote], k: usize, frame: Option<(i64, i64)>, window: Option<(i64, i64)>, dpr: Option<f64>, t: Value) -> Value {
    let Some(gate) = step_gates.get(k) else {
        return Value::dict(vec![
            ("source".into(), Value::Str("unresolved".into())),
            ("moment".into(), Value::Str("gate".into())),
            ("t".into(), Value::Null),
            ("rect".into(), Value::Null),
            ("reason".into(), Value::Str(UNMATCHED.into())),
        ]);
    };
    let (rect, why) = rect_from_gate(gate.box_.as_deref(), window.map(|(w, h)| (w as f64, h as f64)), dpr, frame);
    Value::dict(vec![
        ("source".into(), Value::Str("locator".into())),
        ("moment".into(), Value::Str("gate".into())),
        ("t".into(), t),
        ("rect".into(), rect.unwrap_or(Value::Null)),
        ("reason".into(), why.map_or(Value::Null, |w| Value::Str(w.into()))),
    ])
}

/// Is this ledger step an act step (`st["action"] in actions.ACT_VERBS`)?
#[must_use]
pub fn is_act(step: &CallStep) -> bool {
    crate::act::vocab::ACT_VERBS.contains(&step.action.as_str())
}

/// `len(call["steps"] that are act steps)`.
#[must_use]
pub fn act_count(call: &Call) -> usize {
    call.steps.iter().filter(|st| is_act(st)).count()
}

/// `aligned = len(gates) == len(acts)`: only then is a gate note matched to the act step at its index.
#[must_use]
pub fn aligned(call: &Call) -> bool {
    call.gates.len() == act_count(call)
}

/// `aligned_gates(call)`: the call's gate notes, one per ACT step in order, or none when their number is not the number of act steps.
#[must_use]
pub fn aligned_gates(call: &Call) -> &[GateNote] {
    if aligned(call) {
        &call.gates
    } else {
        &[]
    }
}

/// One stamp of a window: the number it was sent under, its kind, when the host sent it and the relay's frame count then.
#[derive(Clone, Debug, PartialEq)]
pub struct Stamp {
    pub number: i64,
    pub kind: &'static str,
    pub at: f64,
    pub frames: Option<i64>,
}

/// `_own_window(call, k, count, aligned)`: the `act` and `acted` stamps of the `k`-th act step of a batch of `count`, or `None` when the batch cannot give the step a window of its own (its gate notes do
/// not line up with its act steps, or a stamp was never sent). The window is from the step's own gate to the NEXT step's gate; the last step's ends at the call's `acted`. Windows tile, so a cursor
/// event belongs to exactly one step.
#[must_use]
pub fn own_window(call: &Call, k: usize, count: usize, aligned: bool) -> Option<(Stamp, Stamp)> {
    if !aligned {
        return None;
    }
    let sent = |kind: &str| call.sent.iter().find(|(x, _)| x == kind).map(|(_, at)| *at);
    let step = |j: usize| -> Option<Stamp> {
        let key = i64::try_from(j).ok()?;
        let (at, frames) = call.act_steps.get(&key).copied()?;
        Some(Stamp { number: call.c + key * STEP_STRIDE, kind: "act", at, frames: Some(frames) })
    };
    let start = if k == 0 { Stamp { number: call.c, kind: "act", at: sent("act")?, frames: call.frames.get("act").copied() } } else { step(k)? };
    let end = if k + 1 < count { step(k + 1)? } else { Stamp { number: call.c, kind: "acted", at: sent("acted")?, frames: call.frames.get("acted").copied() } };
    Some((start, end))
}

/// What [`assemble`] hands `film_timeline::timeline`.
#[derive(Default)]
pub struct Assembly {
    /// One ledger row per step, in the ledger's order.
    pub ledger: Vec<Value>,
    /// `(call index, step index)` of each ledger row.
    pub owners: Vec<(usize, usize)>,
    /// `(n, kind, host time)` of every stamp a row is joined to.
    pub sent: Vec<(i64, String, f64)>,
    pub frames: HashMap<(i64, String), i64>,
    /// `[n, kind, ms]` or `[n, kind, ms, decoded]` of every stamp the compositor banked.
    pub rows_bank: Vec<Value>,
    /// The steps whose window is the BATCH's (shared): their click moment is not their own.
    pub approx: HashSet<i64>,
}

/// The first half of `live_timeline.timeline`: one ledger row per step of every call (`ledger_row` builds it), and the stamps each step is joined to. A step of a batch of more than one act step
/// takes its OWN `act` and `acted` stamps (from its gate to the next step's gate) when the batch lines up; a step that cannot is in `approx`.
pub fn assemble(calls: &[Call], banked: &HashMap<(i64, String), f64>, decoded: &HashMap<(i64, String), i64>, ledger_row: &dyn Fn(&CallStep) -> Value) -> Assembly {
    let mut out = Assembly::default();
    let bank_row = |n: i64, kind: &str, key: (i64, String)| -> Option<Value> {
        let ms = banked.get(&key)?;
        let mut row = vec![Value::Int(n), Value::Str(kind.to_string()), Value::Float(*ms)];
        if let Some(d) = decoded.get(&key) {
            row.push(Value::Int(*d));
        }
        Some(Value::List(row))
    };
    for (ci, call) in calls.iter().enumerate() {
        let count = act_count(call);
        let lined_up = aligned(call);
        let mut k = 0usize;
        for (si, st) in call.steps.iter().enumerate() {
            out.ledger.push(ledger_row(st));
            out.owners.push((ci, si));
            let mut own: Option<(Stamp, Stamp)> = None;
            if is_act(st) {
                if count > 1 {
                    own = own_window(call, k, count, lined_up);
                    if own.is_none() {
                        out.approx.insert(st.n);
                    }
                }
                k += 1;
            }
            for (kind, at) in &call.sent {
                if own.is_some() && (kind == "act" || kind == "acted") {
                    continue;
                }
                out.sent.push((st.n, kind.clone(), *at));
                if let Some(fr) = call.frames.get(kind) {
                    out.frames.insert((st.n, kind.clone()), *fr);
                }
                if let Some(row) = bank_row(st.n, kind, (call.c, kind.clone())) {
                    out.rows_bank.push(row);
                }
            }
            if let Some((start, end)) = own {
                for (kind, stamp) in [("act", start), ("acted", end)] {
                    out.sent.push((st.n, kind.to_string(), stamp.at));
                    if let Some(fr) = stamp.frames {
                        out.frames.insert((st.n, kind.to_string()), fr);
                    }
                    if let Some(row) = bank_row(st.n, kind, (stamp.number, stamp.kind.to_string())) {
                        out.rows_bank.push(row);
                    }
                }
            }
        }
    }
    out
}

/// The second half of `live_timeline.timeline`, over the dict `film_timeline::timeline` built: every act step's `target` (from the call's ALIGNED gate notes, by the step's index among its call's act
/// steps), `window_approx` on the steps of a shared window, and the clicks of those steps (`approx`, no `point`, `t_basis: "call-window"`, `t` the window's end).
///
/// `window` and `dpr` are the camera's at the finish, the fallback of a call that recorded none.
pub fn finish(tl: &mut Value, calls: &[Call], owners: &[(usize, usize)], approx: &HashSet<i64>, frame: Option<(i64, i64)>, window: Option<(i64, i64)>, dpr: Option<f64>) {
    let Value::Dict(items) = tl else { return };
    if let Some((_, Value::List(rows))) = items.iter_mut().find(|(k, _)| k == "steps") {
        let mut seen: HashMap<i64, usize> = HashMap::new();
        for (row, (ci, si)) in rows.iter_mut().zip(owners) {
            let call = &calls[*ci];
            if !is_act(&call.steps[*si]) {
                continue;
            }
            let k = seen.entry(call.c).or_insert(0);
            let t = row.get("t_action").cloned().unwrap_or(Value::Null);
            let (w, d) = (call.window.or(window), call.dpr.filter(|d| *d != 0.0).or(dpr));
            row.insert("target", target(aligned_gates(call), *k, frame, w, d, t));
            *k += 1;
        }
        for row in rows.iter_mut() {
            if matches!(row.get("n"), Some(Value::Int(n)) if approx.contains(n)) {
                row.insert("window_approx", Value::Bool(true));
            }
        }
    }
    if let Some((_, Value::Dict(cursor))) = items.iter_mut().find(|(k, _)| k == "cursor") {
        if let Some((_, Value::List(clicks))) = cursor.iter_mut().find(|(k, _)| k == "clicks") {
            for click in clicks.iter_mut() {
                if !matches!(click.get("n"), Some(Value::Int(n)) if approx.contains(n)) {
                    continue;
                }
                // A WINDOW SHARED WITH OTHER STEPS cannot say which of them the pointer landed for: the click keeps no point, its moment is the window's end
                click.insert("approx", Value::Bool(true));
                click.insert("point", Value::Null);
                click.insert("t_basis", Value::Str("call-window".into()));
                let end = match click.get("window") {
                    Some(Value::List(w)) if w.len() == 2 && !matches!(w[1], Value::Null) => Some(w[1].clone()),
                    _ => None,
                };
                if let Some(end) = end {
                    click.insert("t", end);
                }
            }
        }
    }
}

/// `jitter(calls, banked)`: the spread (max minus min) of `compositor stamp time - host send time` over EVERY stamp the compositor banked, the stamps of a batch's gates included, or null with fewer than two.
#[must_use]
pub fn jitter(calls: &[Call], banked: Option<&HashMap<(i64, String), f64>>) -> Value {
    let Some(banked) = banked else { return Value::Null };
    let mut lags: Vec<f64> = Vec::new();
    for call in calls {
        for (kind, at) in &call.sent {
            if let Some(ms) = banked.get(&(call.c, kind.clone())) {
                lags.push(ms / 1000.0 - at);
            }
        }
        for (k, (at, _)) in &call.act_steps {
            if let Some(ms) = banked.get(&(call.c + k * STEP_STRIDE, "act".to_string())) {
                lags.push(ms / 1000.0 - at);
            }
        }
    }
    if lags.len() < 2 {
        return Value::Null;
    }
    let hi = lags.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let lo = lags.iter().copied().fold(f64::INFINITY, f64::min);
    f(py_round(hi - lo, 3))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gate(b: Option<[f64; 4]>) -> GateNote {
        GateNote { verb: Some("click".into()), box_: b.map(|b| b.to_vec()), secret: false }
    }

    fn rect(b: Option<&[f64]>, window: Option<(f64, f64)>, dpr: Option<f64>, frame: Option<(i64, i64)>) -> Value {
        rect_from_gate(b, window, dpr, frame).0.expect("a rect")
    }

    fn key<'a>(v: &'a Value, k: &str) -> &'a Value {
        v.get(k).unwrap_or(&Value::Null)
    }

    fn floats(v: &Value) -> Vec<f64> {
        match v {
            Value::List(items) => items.iter().map(|i| if let Value::Float(x) = i { *x } else { f64::NAN }).collect(),
            _ => vec![],
        }
    }

    const W: Option<(f64, f64)> = Some((1280.0, 800.0));
    const FRAME: Option<(i64, i64)> = Some((1280, 800));

    #[test]
    fn a_box_inside_the_viewport_is_placed_whole_and_unclipped() {
        let r = rect(Some(&[900.0, 560.0, 120.0, 44.0]), W, Some(1.0), FRAME);
        assert_eq!(floats(key(&r, "css")), vec![900.0, 560.0, 120.0, 44.0]);
        assert_eq!(floats(key(&r, "fractions")), vec![0.703125, 0.7, 0.09375, 0.055]);
        assert_eq!(key(&r, "clipped"), &Value::Bool(false));
        assert!(r.get("css_unclipped").is_none());
        assert_eq!(key(&r, "scroll"), &Value::Null);
        assert_eq!(key(&r, "scroll_reason").as_str(), Some(SCROLL_REASON));
        assert_eq!(key(key(&r, "viewport_css"), "width"), &Value::Int(1280));
        assert_eq!(key(key(&r, "frame"), "height"), &Value::Int(800));
        assert_eq!(key(&r, "dpr"), &Value::Int(1));
    }

    #[test]
    fn a_box_that_leaves_the_viewport_is_clipped_and_keeps_the_whole_box() {
        // left and top out of the page, right and bottom out of it too
        let r = rect(Some(&[-10.0, -20.0, 1400.0, 900.0]), W, Some(1.0), FRAME);
        assert_eq!(floats(key(&r, "css")), vec![0.0, 0.0, 1280.0, 800.0]);
        assert_eq!(key(&r, "clipped"), &Value::Bool(true));
        assert_eq!(floats(key(&r, "css_unclipped")), vec![-10.0, -20.0, 1400.0, 900.0]);
        assert_eq!(floats(key(&r, "fractions")), vec![0.0, 0.0, 1.0, 1.0]);
        // a box clipped on one side only
        let r = rect(Some(&[1200.0, 100.0, 200.0, 50.0]), W, Some(1.0), FRAME);
        assert_eq!(floats(key(&r, "css")), vec![1200.0, 100.0, 80.0, 50.0]);
        assert_eq!(key(&r, "clipped"), &Value::Bool(true));
        assert_eq!(floats(key(&r, "css_unclipped")), vec![1200.0, 100.0, 200.0, 50.0]);
    }

    #[test]
    fn a_box_touching_the_edge_exactly_is_not_clipped() {
        let r = rect(Some(&[1180.0, 750.0, 100.0, 50.0]), W, Some(1.0), FRAME);
        assert_eq!(key(&r, "clipped"), &Value::Bool(false));
        assert!(r.get("css_unclipped").is_none());
    }

    #[test]
    fn a_box_with_nothing_inside_the_viewport_is_no_rect_and_says_why() {
        for b in [[1300.0, 10.0, 50.0, 50.0], [10.0, 900.0, 50.0, 50.0], [-60.0, 10.0, 50.0, 50.0], [10.0, 10.0, 0.0, 50.0], [10.0, 10.0, 50.0, -1.0], [1280.0, 0.0, 10.0, 10.0]] {
            assert_eq!(rect_from_gate(Some(&b), W, Some(1.0), FRAME), (None, Some(NOTHING_INSIDE)), "{b:?}");
        }
    }

    #[test]
    fn no_box_is_no_rect_and_a_box_that_is_not_four_finite_numbers_is_no_box() {
        assert_eq!(rect_from_gate(None, W, Some(1.0), FRAME), (None, Some(NO_BOX)));
        assert_eq!(rect_from_gate(Some(&[1.0, 2.0, 3.0]), W, Some(1.0), FRAME), (None, Some(NO_BOX)));
        assert_eq!(rect_from_gate(Some(&[1.0, 2.0, 3.0, 4.0, 5.0]), W, Some(1.0), FRAME), (None, Some(NO_BOX)));
        assert_eq!(rect_from_gate(Some(&[1.0, f64::NAN, 3.0, 4.0]), W, Some(1.0), FRAME), (None, Some(NO_BOX)));
        assert_eq!(rect_from_gate(Some(&[1.0, 2.0, f64::INFINITY, 4.0]), W, Some(1.0), FRAME), (None, Some(NO_BOX)));
        // the box is judged before the viewport: both bad says the box
        assert_eq!(rect_from_gate(None, None, None, None), (None, Some(NO_BOX)));
    }

    #[test]
    fn an_unknown_viewport_or_frame_is_named_and_the_viewport_is_judged_first() {
        let b: &[f64] = &[10.0, 10.0, 20.0, 20.0];
        for w in [None, Some((0.0, 800.0)), Some((1280.0, 0.0)), Some((-1.0, 800.0)), Some((f64::NAN, 800.0)), Some((1280.0, f64::INFINITY))] {
            assert_eq!(rect_from_gate(Some(b), w, Some(1.0), FRAME), (None, Some(NO_VIEWPORT)), "{w:?}");
        }
        for fr in [None, Some((0, 800)), Some((1280, 0)), Some((-2, 800))] {
            assert_eq!(rect_from_gate(Some(b), W, Some(1.0), fr), (None, Some(NO_FRAME)), "{fr:?}");
        }
        assert_eq!(rect_from_gate(Some(b), None, Some(1.0), None), (None, Some(NO_VIEWPORT)));
    }

    #[test]
    fn the_dpr_is_one_unless_it_is_a_finite_positive_number_and_a_whole_one_is_an_integer() {
        let b: &[f64] = &[10.0, 10.0, 20.0, 20.0];
        let dpr = |d: Option<f64>| key(&rect(Some(b), W, d, FRAME), "dpr").clone();
        assert_eq!(dpr(None), Value::Int(1));
        assert_eq!(dpr(Some(0.0)), Value::Int(1));
        assert_eq!(dpr(Some(-2.0)), Value::Int(1));
        assert_eq!(dpr(Some(f64::NAN)), Value::Int(1));
        assert_eq!(dpr(Some(f64::INFINITY)), Value::Int(1));
        assert_eq!(dpr(Some(2.0)), Value::Int(2));
        assert_eq!(dpr(Some(2.625)), Value::Float(2.625));
    }

    #[test]
    fn a_fractional_window_keeps_its_fraction_and_the_fractions_are_rounded_to_six_places() {
        let r = rect(Some(&[1.0, 1.0, 100.0, 100.0]), Some((1280.5, 801.0)), Some(1.0), FRAME);
        assert_eq!(key(key(&r, "viewport_css"), "width"), &Value::Float(1280.5));
        assert_eq!(key(key(&r, "viewport_css"), "height"), &Value::Int(801));
        assert_eq!(floats(key(&r, "fractions"))[0], 0.000_781 /* 1 / 1280.5 rounded to six places */);
        assert_eq!(floats(key(&r, "css")), vec![1.0, 1.0, 100.0, 100.0]);
        // a css value is rounded to two places
        let r = rect(Some(&[0.123_456, 0.987_654, 10.555_55, 10.0]), W, Some(1.0), FRAME);
        assert_eq!(floats(key(&r, "css")), vec![0.12, 0.99, 10.56, 10.0]);
    }

    #[test]
    fn every_reason_is_the_frozen_sentence_verbatim() {
        // copied from iris/live_timeline.py, not from the constants above: a reworded reason is a contract break
        assert_eq!(NO_BOX, "the gate measured no box for this target");
        assert_eq!(NO_VIEWPORT, "the viewport's size is not known, so the box cannot be placed on the frame");
        assert_eq!(NO_FRAME, "the film frame's size is not known");
        assert_eq!(NOTHING_INSIDE, "the target's box has nothing inside the viewport");
        assert_eq!(SCROLL_REASON, "the gate reads the box and not the scroll offsets; the box is relative to the viewport");
        assert_eq!(UNMATCHED, "the gate's box was not matched to this step (a batch whose steps and gates do not line up, or a step refused before its gate)");
    }

    #[test]
    fn a_target_is_the_gate_s_box_or_unresolved_with_the_reason_verbatim() {
        let gates = vec![gate(Some([900.0, 560.0, 120.0, 44.0])), gate(None), gate(Some([5000.0, 0.0, 10.0, 10.0]))];
        let t = target(&gates, 0, FRAME, Some((1280, 800)), Some(1.0), Value::Float(1.5));
        assert_eq!((key(&t, "source").as_str(), key(&t, "moment").as_str()), (Some("locator"), Some("gate")));
        assert_eq!(key(&t, "t"), &Value::Float(1.5));
        assert_eq!(key(&t, "reason"), &Value::Null);
        assert_eq!(floats(key(key(&t, "rect"), "css")), vec![900.0, 560.0, 120.0, 44.0]);
        // a gate that measured no box and one that measured a box nothing of which is on the page are LOCATOR reads with a null rect and their reason
        let t = target(&gates, 1, FRAME, Some((1280, 800)), Some(1.0), Value::Float(2.5));
        assert_eq!((key(&t, "source").as_str(), key(&t, "rect"), key(&t, "reason").as_str()), (Some("locator"), &Value::Null, Some(NO_BOX)));
        assert_eq!(key(&t, "t"), &Value::Float(2.5));
        let t = target(&gates, 2, FRAME, Some((1280, 800)), Some(1.0), Value::Float(3.5));
        assert_eq!((key(&t, "rect"), key(&t, "reason").as_str()), (&Value::Null, Some(NOTHING_INSIDE)));
        // no gate at that index: unresolved, with no time
        let t = target(&gates, 3, FRAME, Some((1280, 800)), Some(1.0), Value::Float(4.5));
        assert_eq!((key(&t, "source").as_str(), key(&t, "moment").as_str(), key(&t, "t"), key(&t, "rect"), key(&t, "reason").as_str()), (Some("unresolved"), Some("gate"), &Value::Null, &Value::Null, Some(UNMATCHED)));
        let t = target(&[], 0, FRAME, Some((1280, 800)), Some(1.0), Value::Float(4.5));
        assert_eq!(key(&t, "reason").as_str(), Some(UNMATCHED));
        // the viewport a call recorded decides where the box lands
        let t = target(&gates, 0, FRAME, None, Some(1.0), Value::Null);
        assert_eq!(key(&t, "reason").as_str(), Some(NO_VIEWPORT));
    }

    fn step(n: i64, action: &str) -> CallStep {
        CallStep { n, action: action.into(), state: Some("acted".into()), ..CallStep::default() }
    }

    /// A call of `acts` act steps (and one `observe` first when `observe`), with `gates` notes and the batch stamps of `stamped` of its gates.
    fn call(c: i64, acts: usize, gates: usize, stamped: usize, observe: bool) -> Call {
        let mut steps = Vec::new();
        if observe {
            steps.push(step(100, "observe"));
        }
        for i in 0..acts {
            steps.push(step(101 + i as i64, "click"));
        }
        let mut call = Call { c, tool: "iris_act".into(), steps, ..Call::default() };
        call.sent = vec![("start".into(), 10.0)];
        call.frames.insert("start".into(), 1);
        if gates > 0 {
            call.sent.push(("act".into(), 10.5));
            call.frames.insert("act".into(), 5);
            call.sent.push(("acted".into(), 12.0));
            call.frames.insert("acted".into(), 20);
        }
        call.sent.push(("end".into(), 12.1));
        call.frames.insert("end".into(), 21);
        for k in 0..gates {
            call.gates.push(gate(Some([10.0 * (k as f64 + 1.0), 10.0, 20.0, 20.0])));
        }
        for k in 1..stamped.min(gates) {
            call.act_steps.insert(k as i64, (10.5 + k as f64, 5 + 5 * k as i64));
        }
        call
    }

    #[test]
    fn gates_are_matched_to_steps_only_when_their_number_is_the_number_of_act_steps() {
        let ok = call(1, 3, 3, 3, true);
        assert!(aligned(&ok));
        assert_eq!(aligned_gates(&ok).len(), 3);
        let short = call(2, 3, 2, 2, false);
        assert!(!aligned(&short));
        assert!(aligned_gates(&short).is_empty());
        let long = call(3, 2, 3, 3, false);
        assert!(!aligned(&long));
        assert!(aligned_gates(&long).is_empty());
        // no act step and no gate is aligned and has nothing to match
        let none = call(4, 0, 0, 0, true);
        assert!(aligned(&none));
        assert!(aligned_gates(&none).is_empty());
        // only an ACT verb counts as an act step
        assert_eq!(act_count(&ok), 3);
    }

    #[test]
    fn each_step_of_a_batch_has_a_window_from_its_gate_to_the_next_steps_gate() {
        let c = call(7, 3, 3, 3, false);
        let (s0, e0) = own_window(&c, 0, 3, true).expect("first");
        assert_eq!((s0.number, s0.kind, s0.at, s0.frames), (7, "act", 10.5, Some(5)));
        assert_eq!((e0.number, e0.kind, e0.at), (7 + STEP_STRIDE, "act", 11.5));
        let (s1, e1) = own_window(&c, 1, 3, true).expect("second");
        assert_eq!((s1.number, s1.at), (7 + STEP_STRIDE, 11.5));
        assert_eq!((e1.number, e1.kind, e1.at), (7 + 2 * STEP_STRIDE, "act", 12.5));
        // the last step ends at the call's own `acted`
        let (s2, e2) = own_window(&c, 2, 3, true).expect("last");
        assert_eq!((s2.number, s2.at), (7 + 2 * STEP_STRIDE, 12.5));
        assert_eq!((e2.number, e2.kind, e2.at, e2.frames), (7, "acted", 12.0, Some(20)));
        // the windows tile: one step ends with the stamp the next begins with
        assert_eq!((e0.number, e0.at), (s1.number, s1.at));
        assert_eq!((e1.number, e1.at), (s2.number, s2.at));
    }

    #[test]
    fn a_batch_that_does_not_line_up_or_lacks_a_stamp_has_no_window_of_its_own() {
        let c = call(7, 3, 3, 3, false);
        assert!(own_window(&c, 0, 3, false).is_none(), "gates that do not line up");
        let missing_next = call(7, 3, 3, 2, false); // the third gate's stamp was never sent
        assert!(own_window(&missing_next, 1, 3, true).is_none());
        assert!(own_window(&missing_next, 2, 3, true).is_none());
        assert!(own_window(&missing_next, 0, 3, true).is_some(), "the first step's end is the second gate's stamp, which was sent");
        let mut no_acted = call(7, 2, 2, 2, false);
        no_acted.sent.retain(|(k, _)| k != "acted");
        assert!(own_window(&no_acted, 1, 2, true).is_none());
        let mut no_act = call(7, 2, 2, 2, false);
        no_act.sent.retain(|(k, _)| k != "act");
        assert!(own_window(&no_act, 0, 2, true).is_none());
    }

    fn ledger(st: &CallStep) -> Value {
        Value::dict(vec![("n".into(), Value::Int(st.n))])
    }

    fn bank(calls: &[Call]) -> HashMap<(i64, String), f64> {
        let mut m = HashMap::new();
        for c in calls {
            for (kind, at) in &c.sent {
                m.insert((c.c, kind.clone()), at * 1000.0);
            }
            for (k, (at, _)) in &c.act_steps {
                m.insert((c.c + k * STEP_STRIDE, "act".to_string()), at * 1000.0);
            }
        }
        m
    }

    fn sent_of(a: &Assembly, n: i64, kind: &str) -> Option<f64> {
        a.sent.iter().find(|(x, k, _)| *x == n && k == kind).map(|(_, _, at)| *at)
    }

    #[test]
    fn a_batch_s_steps_are_joined_to_their_own_stamps_and_a_single_act_to_the_calls() {
        let mut calls = vec![call(1, 3, 3, 3, true), call(2, 1, 1, 1, false)];
        calls[1].steps[0].n = 150;
        let banked = bank(&calls);
        let a = assemble(&calls, &banked, &HashMap::new(), &ledger);
        // the observe row keeps the call's own act and acted (it has none: the call's stamps are joined to every step, as the frozen does)
        assert_eq!(a.owners.len(), 5);
        assert_eq!((sent_of(&a, 150, "act"), sent_of(&a, 150, "acted")), (Some(10.5), Some(12.0)));
        assert_eq!(sent_of(&a, 101, "act"), Some(10.5));
        assert_eq!(sent_of(&a, 101, "acted"), Some(11.5));
        assert_eq!(sent_of(&a, 102, "act"), Some(11.5));
        assert_eq!(sent_of(&a, 102, "acted"), Some(12.5));
        assert_eq!(sent_of(&a, 103, "act"), Some(12.5));
        assert_eq!(sent_of(&a, 103, "acted"), Some(12.0));
        // start and end are the call's, for every step of it
        for n in [100, 101, 102, 103] {
            assert_eq!(sent_of(&a, n, "start"), Some(10.0));
            assert_eq!(sent_of(&a, n, "end"), Some(12.1));
        }
        // the observe step is no act step: it has the call's own stamps
        assert_eq!(sent_of(&a, 100, "act"), Some(10.5));
        assert_eq!(sent_of(&a, 100, "acted"), Some(12.0));
        // a call of one act step is not a batch: no own window, no approx
        assert_eq!(sent_of(&a, 150, "start"), Some(10.0));
        assert!(a.approx.is_empty());
        // the bank rows follow the stamps: the second step's `act` is the batch's gate-1 stamp
        let bank_of = |n: i64, kind: &str| a.rows_bank.iter().find_map(|r| match r {
            Value::List(l) if l.first() == Some(&Value::Int(n)) && l.get(1) == Some(&Value::Str(kind.into())) => l.get(2).cloned(),
            _ => None,
        });
        assert_eq!(bank_of(102, "act"), Some(Value::Float(11_500.0)));
        assert_eq!(bank_of(102, "acted"), Some(Value::Float(12_500.0)));
        assert_eq!(a.frames.get(&(102, "act".to_string())), Some(&10));
        assert_eq!(a.frames.get(&(102, "acted".to_string())), Some(&15));
    }

    #[test]
    fn a_batch_whose_gates_do_not_line_up_shares_the_calls_window_and_its_steps_are_approximate() {
        let calls = vec![call(1, 3, 2, 2, false)];
        let banked = bank(&calls);
        let a = assemble(&calls, &banked, &HashMap::new(), &ledger);
        assert_eq!(a.approx, HashSet::from([101, 102, 103]));
        for n in [101, 102, 103] {
            assert_eq!(sent_of(&a, n, "act"), Some(10.5));
            assert_eq!(sent_of(&a, n, "acted"), Some(12.0));
        }
    }

    #[test]
    fn a_batch_with_a_missing_gate_stamp_is_approximate_though_its_gates_line_up() {
        let calls = vec![call(1, 3, 3, 2, false)];
        let a = assemble(&calls, &bank(&calls), &HashMap::new(), &ledger);
        // the first step's window ends at the second gate, which was stamped: it keeps its own; the others lack the stamp their window needs
        assert_eq!(a.approx, HashSet::from([102, 103]));
        assert_eq!(sent_of(&a, 101, "acted"), Some(11.5));
    }

    fn timeline_of(calls: &[Call], a: &Assembly) -> Value {
        let rows: Vec<Value> = a
            .owners
            .iter()
            .map(|(ci, si)| {
                let st = &calls[*ci].steps[*si];
                Value::dict(vec![("n".into(), Value::Int(st.n)), ("t_action".into(), Value::Float(st.n as f64 / 100.0))])
            })
            .collect();
        let clicks: Vec<Value> = a
            .owners
            .iter()
            .map(|(ci, si)| calls[*ci].steps[*si].n)
            .filter(|n| *n > 100)
            .map(|n| {
                Value::dict(vec![
                    ("n".into(), Value::Int(n)),
                    ("t".into(), Value::Float(1.0)),
                    ("t_basis".into(), Value::Str("last-glide-event".into())),
                    ("window".into(), Value::List(vec![Value::Float(0.5), Value::Float(2.5)])),
                    ("point".into(), Value::List(vec![Value::Float(1.0), Value::Float(2.0)])),
                ])
            })
            .collect();
        Value::dict(vec![("steps".into(), Value::List(rows)), ("cursor".into(), Value::dict(vec![("clicks".into(), Value::List(clicks))]))])
    }

    fn rows_of(tl: &Value) -> Vec<Value> {
        match tl.get("steps") {
            Some(Value::List(r)) => r.clone(),
            _ => vec![],
        }
    }

    #[test]
    fn an_aligned_batch_gives_every_act_step_its_own_target_and_a_misaligned_one_gives_none() {
        let lined = call(1, 2, 2, 2, true);
        let mut skewed = call(2, 2, 1, 1, false);
        skewed.steps[0].n = 201;
        skewed.steps[1].n = 202;
        let calls = vec![lined, skewed];
        let a = assemble(&calls, &bank(&calls), &HashMap::new(), &ledger);
        let mut tl = timeline_of(&calls, &a);
        finish(&mut tl, &calls, &a.owners, &a.approx, FRAME, Some((1280, 800)), Some(1.0));
        let rows = rows_of(&tl);
        // the observe row has no target; the two act rows of the aligned call have their own boxes and `t` is the row's `t_action`
        assert!(rows[0].get("target").is_none());
        assert_eq!(floats(key(key(key(&rows[1], "target"), "rect"), "css")), vec![10.0, 10.0, 20.0, 20.0]);
        assert_eq!(floats(key(key(key(&rows[2], "target"), "rect"), "css")), vec![20.0, 10.0, 20.0, 20.0]);
        assert_eq!(key(key(&rows[1], "target"), "t"), &Value::Float(1.01));
        // the call whose gates do not line up has an unresolved target on each act step
        for row in &rows[3..] {
            assert_eq!(key(key(row, "target"), "reason").as_str(), Some(UNMATCHED));
            assert_eq!(key(key(row, "target"), "source").as_str(), Some("unresolved"));
        }
        // window_approx is on the misaligned batch's steps and not the aligned one's
        assert!(rows[1].get("window_approx").is_none() && rows[2].get("window_approx").is_none());
        assert_eq!((rows[3].get("window_approx"), rows[4].get("window_approx")), (Some(&Value::Bool(true)), Some(&Value::Bool(true))));
    }

    #[test]
    fn the_clicks_of_a_shared_window_keep_no_point_and_land_at_the_windows_end() {
        let calls = vec![call(1, 2, 1, 1, false), call(2, 1, 1, 1, false)];
        let mut calls = calls;
        calls[1].steps[0].n = 300;
        calls[0].steps[0].n = 201;
        calls[0].steps[1].n = 202;
        let a = assemble(&calls, &bank(&calls), &HashMap::new(), &ledger);
        let mut tl = timeline_of(&calls, &a);
        finish(&mut tl, &calls, &a.owners, &a.approx, FRAME, Some((1280, 800)), Some(1.0));
        let Some(Value::List(clicks)) = tl.get("cursor").and_then(|c| c.get("clicks")) else { panic!("clicks") };
        let by = |n: i64| clicks.iter().find(|c| c.get("n") == Some(&Value::Int(n))).expect("click");
        for n in [201, 202] {
            let c = by(n);
            assert_eq!(c.get("approx"), Some(&Value::Bool(true)));
            assert_eq!(c.get("point"), Some(&Value::Null));
            assert_eq!(c.get("t_basis").and_then(Value::as_str), Some("call-window"));
            assert_eq!(c.get("t"), Some(&Value::Float(2.5)));
        }
        let own = by(300);
        assert!(own.get("approx").is_none());
        assert_eq!(own.get("t_basis").and_then(Value::as_str), Some("last-glide-event"));
        assert!(matches!(own.get("point"), Some(Value::List(_))));
    }

    #[test]
    fn a_call_s_own_window_and_dpr_win_over_the_finishes_and_a_missing_one_falls_back() {
        let mut c = call(1, 1, 1, 1, false);
        c.window = Some((640, 400));
        c.dpr = Some(2.0);
        let calls = vec![c];
        let a = assemble(&calls, &bank(&calls), &HashMap::new(), &ledger);
        let mut tl = timeline_of(&calls, &a);
        finish(&mut tl, &calls, &a.owners, &a.approx, FRAME, Some((1280, 800)), Some(1.0));
        let r = rows_of(&tl)[0].get("target").and_then(|t| t.get("rect")).cloned().expect("rect");
        assert_eq!(key(key(&r, "viewport_css"), "width"), &Value::Int(640));
        assert_eq!(key(&r, "dpr"), &Value::Int(2));
        // a call that recorded none takes the camera's at the finish, a dpr of zero too
        let mut c = call(1, 1, 1, 1, false);
        c.dpr = Some(0.0);
        let calls = vec![c];
        let a = assemble(&calls, &bank(&calls), &HashMap::new(), &ledger);
        let mut tl = timeline_of(&calls, &a);
        finish(&mut tl, &calls, &a.owners, &a.approx, FRAME, Some((1000, 500)), Some(3.0));
        let r = rows_of(&tl)[0].get("target").and_then(|t| t.get("rect")).cloned().expect("rect");
        assert_eq!(key(key(&r, "viewport_css"), "width"), &Value::Int(1000));
        assert_eq!(key(&r, "dpr"), &Value::Int(3));
    }

    #[test]
    fn the_jitter_counts_the_stamps_of_a_batch_s_gates() {
        let mut c = call(1, 3, 3, 3, false);
        // host 10.0, 10.5, 12.0, 12.1; the batch's two later gates sent at 11.5 and 12.5
        let mut banked = HashMap::new();
        for (kind, at) in c.sent.clone() {
            banked.insert((1, kind), at * 1000.0);
        }
        banked.insert((1 + STEP_STRIDE, "act".to_string()), 11_500.0);
        banked.insert((1 + 2 * STEP_STRIDE, "act".to_string()), 12_500.0 + 40.0);
        assert_eq!(jitter(std::slice::from_ref(&c), Some(&banked)), Value::Float(0.04));
        c.act_steps.clear();
        assert_eq!(jitter(std::slice::from_ref(&c), Some(&banked)), Value::Float(0.0));
        assert_eq!(jitter(&[], Some(&banked)), Value::Null);
        assert_eq!(jitter(std::slice::from_ref(&c), None), Value::Null);
    }

    /// A clock that ticks one second per read of the relay, and a world that accepts every stamp: enough to drive the real `Core`'s `call_begin`, `note_gate` and `call_end`.
    struct Ticking(std::sync::atomic::AtomicI64);

    impl crate::live_shield::Env for Ticking {
        fn now(&self) -> f64 {
            0.0
        }
        fn shield(&self, _: bool, _: Option<&str>) {}
        fn shield_up(&self) -> bool {
            false
        }
        fn send(&self, _: String) -> bool {
            true
        }
        fn relay_now(&self) -> f64 {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst) as f64 + 10.0
        }
        fn frames(&self) -> i64 {
            0
        }
        fn nav_kind(&self, _: &str) -> Option<String> {
            None
        }
        fn entry_of(&self, _: &str) -> Option<i64> {
            None
        }
        fn page_session(&self) -> String {
            "page".into()
        }
        fn window(&self) -> Option<(i64, i64)> {
            Some((800, 600))
        }
        fn dpr(&self) -> Option<f64> {
            Some(2.0)
        }
        fn cursor(&self, _: (f64, f64)) {}
        fn ripple_at(&self, _: (f64, f64)) {}
        fn dialog_held(&self) -> bool {
            false
        }
    }

    fn gate_info(b: [f64; 4]) -> Value {
        Value::dict(vec![
            ("stage".into(), Value::Str("gate".into())),
            ("verb".into(), Value::Str("click".into())),
            ("secret".into(), Value::Bool(false)),
            ("box".into(), Value::List(b.iter().map(|v| Value::Float(*v)).collect())),
        ])
    }

    #[test]
    fn the_cameras_own_notes_of_a_batch_become_one_target_and_one_window_per_act_step() {
        use crate::live_shield::Core;
        let world = Ticking(std::sync::atomic::AtomicI64::new(0));
        let mut core = Core::new(false, 0.0, "tab");
        let args = Value::dict(vec![]);
        // a batch of two clicks: the camera stamps the call's start, each verb's gate, then the call's acted and end
        let shielded = core.call_begin(&world, "iris_act", &args);
        core.note_gate(&world, &gate_info([100.0, 50.0, 40.0, 20.0]));
        core.note_gate(&world, &gate_info([700.0, 500.0, 200.0, 200.0]));
        core.call_end(&world, shielded, None, vec![step(1, "click"), step(2, "click")]);
        let calls = core.calls.clone();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].gates.len(), 2);
        assert_eq!(calls[0].act_steps.keys().copied().collect::<Vec<_>>(), vec![1], "the second gate is stamped under c + STEP_STRIDE");
        assert_eq!((calls[0].window, calls[0].dpr), (Some((800, 600)), Some(2.0)));
        let a = assemble(&calls, &bank(&calls), &HashMap::new(), &ledger);
        assert!(a.approx.is_empty());
        // step 1 runs from its gate to the second gate, step 2 from the second gate to the call's acted
        let (a1, z1, a2, z2) = (sent_of(&a, 1, "act").unwrap(), sent_of(&a, 1, "acted").unwrap(), sent_of(&a, 2, "act").unwrap(), sent_of(&a, 2, "acted").unwrap());
        assert!(a1 < z1 && z1 == a2 && a2 < z2, "{a1} {z1} {a2} {z2}");
        let mut tl = timeline_of(&calls, &a);
        finish(&mut tl, &calls, &a.owners, &a.approx, Some((800, 600)), Some((1280, 800)), Some(1.0));
        let rows = rows_of(&tl);
        // the call's own window and ratio (800 x 600 at 2) place the boxes, and the second is clipped to it
        let r1 = rows[0].get("target").and_then(|t| t.get("rect")).cloned().expect("rect 1");
        assert_eq!(floats(key(&r1, "css")), vec![100.0, 50.0, 40.0, 20.0]);
        assert_eq!((key(&r1, "dpr"), key(key(&r1, "viewport_css"), "width")), (&Value::Int(2), &Value::Int(800)));
        let r2 = rows[1].get("target").and_then(|t| t.get("rect")).cloned().expect("rect 2");
        assert_eq!(floats(key(&r2, "css")), vec![700.0, 500.0, 100.0, 100.0]);
        assert_eq!(key(&r2, "clipped"), &Value::Bool(true));
    }
}
