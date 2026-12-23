//! `iris/direction.py` and `recorder._Direction` (P8-45 stage 2): what the compositor draws on top of the film, and nothing else.
//!
//! A caption and a Ken Burns crop. Every one of them is drawn into the SCRATCH COMPOSITOR, over a frame that has already been relayed out of the page, and the Rust here sends it STRINGS AND NUMBERS
//! ONLY (I-9: Chrome draws and encodes, iris authors neither): a JSON string for the caption, a crop rectangle and a duration for the zoom, both to the already pinned compositor
//! (`rust/crates/iris-js/assets/recorder/COMPOSITOR.js`, `Direction.*.js`). Nothing here touches the page under test but the one read a locator zoom makes of the acted node's box (through iris's
//! isolated world, P6-13), and nothing here reads a verdict or can move one: the compositor lives in a separate CDP target with its own document.
//!
//! THE PLANNING IS HERE AND THE DRAWING IS JAVASCRIPT: the arithmetic that decides a crop is the half that can be wrong in a way nobody sees (an aspect ratio that stretches the picture, a crop that
//! walks off the edge of the frame, a factor that inverts), so it is pure ([`crop_for`]) and held float for float against the frozen `direction.crop_for` by `tests/direction_differential.rs`.
//!
//! **A crop is square in fraction space** (see `docs/gotchas/direction.md`), sized by the factor and grown until it contains the target. A target that does not fit the shot the CALLER asked for
//! (`1 / factor`), one that is not in the frame and one that would be the whole frame are each a refusal with the sentence [`why_no_crop`] says, never a shot.

use iris_script::pyrepr;
use iris_verdict::numeric::{self, Finite, Range};
use iris_verdict::{text, Value};

use crate::act::{Drive, R};
use crate::measure::py_round;
use crate::observe::RefTable;
use crate::presence::display_name;
use crate::regions;
use crate::take::{pump, Budget, SLICE};

/// `direction.CHANGED`: the string `zoom.on` takes to mean "whatever this step changed".
pub const CHANGED: &str = "changed";
/// `direction.MIN_FACTOR`, `MAX_FACTOR`.
pub const MIN_FACTOR: f64 = 1.0;
pub const MAX_FACTOR: f64 = 8.0;
/// `direction.MIN_SECONDS`, `MAX_SECONDS`.
pub const MIN_SECONDS: f64 = 0.0;
pub const MAX_SECONDS: f64 = 30.0;
/// `direction.DEFAULT_FACTOR`.
pub const DEFAULT_FACTOR: f64 = 2.0;
/// `direction.DEFAULT_ZOOM_SECONDS`.
pub const DEFAULT_ZOOM_SECONDS: f64 = 0.6;
/// `direction.MIN_CROP_FRACTION`: `MAX_FACTOR` IS the legibility floor.
pub const MIN_CROP_FRACTION: f64 = 1.0 / MAX_FACTOR;
/// `direction.CAPTION_PLACES`.
pub const CAPTION_PLACES: [&str; 3] = ["top", "bottom", "auto"];
/// `recorder._DECODE_WAIT_MS`: how long the compositor waits for the decode of the frame `changedRect` compares.
pub const DECODE_WAIT_MS: i64 = 600;
/// `visual.DEFAULT_CHANNEL_TOLERANCE`.
pub const CHANNEL_TOLERANCE: i64 = 8;

fn clamp(value: Option<&Value>, low: f64, high: f64, default: f64) -> f64 {
    match (Range::new(low, high), Finite::new(default)) {
        (Some(range), Some(default)) => numeric::clamp_finite(value.unwrap_or(&Value::Null), range, default).get(),
        _ => default,
    }
}

/// Python's `float(v)` for the values a rectangle can hold: a number, a bool or the text of a number. `None` where Python raises.
fn py_float(v: &Value) -> Option<f64> {
    match v {
        Value::Int(n) => Some(*n as f64),
        Value::Float(f) => Some(*f),
        Value::Bool(b) => Some(f64::from(u8::from(*b))),
        Value::BigInt(d) => d.parse::<f64>().ok().filter(|f| f.is_finite()),
        Value::Str(s) => iris_verdict::pystr::float_from_str(s),
        _ => None,
    }
}

/// `"%.{prec}g" % x`, Python's: `prec` significant digits, trailing zeros dropped, an exponent below 1e-4 or from 10^prec.
#[must_use]
pub fn fmt_g(x: f64, prec: usize) -> String {
    if x == 0.0 {
        return if x.is_sign_negative() { "-0".to_string() } else { "0".to_string() };
    }
    if !x.is_finite() {
        return if x.is_nan() { "nan".to_string() } else if x > 0.0 { "inf".to_string() } else { "-inf".to_string() };
    }
    // the exponent AFTER rounding to `prec` digits decides the form, as C's %g does
    let sci = format!("{:.*e}", prec - 1, x);
    let (mantissa, exp) = sci.split_once('e').unwrap_or((&sci, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    if exp < -4 || exp >= prec as i32 {
        let mantissa = if mantissa.contains('.') { mantissa.trim_end_matches('0').trim_end_matches('.') } else { mantissa };
        return format!("{mantissa}e{}{:02}", if exp < 0 { '-' } else { '+' }, exp.abs());
    }
    let decimals = usize::try_from(prec as i32 - 1 - exp).unwrap_or(0);
    let text = format!("{x:.decimals$}");
    if text.contains('.') { text.trim_end_matches('0').trim_end_matches('.').to_string() } else { text }
}

/// `direction.crop_for(rect, factor)`: the crop to draw, in fractions of the frame, `[x, y, w, h]` with `w == h`, or `None` when there is no honest zoom to perform: a rectangle that is not a usable
/// rectangle, a factor of 1 or less, a target that does not fit inside the shot the caller asked for, or a crop that would be the whole frame anyway. A refusal rather than a guess.
#[must_use]
pub fn crop_for(rect: &Value, factor: f64) -> Option<[f64; 4]> {
    let Value::List(items) = rect else { return None };
    if items.len() != 4 {
        return None;
    }
    let mut n = [0.0_f64; 4];
    for (slot, v) in n.iter_mut().zip(items) {
        *slot = numeric::coerce_finite(v)?.get();
    }
    let [x, y, w, h] = n;
    if w <= 0.0 || h <= 0.0 {
        return None;
    }
    // A TARGET THAT IS NOT IN THE FRAME IS REFUSED, never clamped to the edge and reported as a shot
    if x + w <= 0.0 || y + h <= 0.0 || x >= 1.0 || y >= 1.0 {
        return None;
    }
    let factor = clamp(Some(&Value::Float(factor)), MIN_FACTOR, MAX_FACTOR, DEFAULT_FACTOR);
    if factor <= 1.0 {
        return None;
    }
    let (cx, cy) = (x + w / 2.0, y + h / 2.0);
    // A TARGET THAT DOES NOT FIT THE SHOT THE CALLER ASKED FOR IS A REFUSAL, not a shot grown until it does: the threshold is the caller's own number
    let want = 1.0 / factor;
    if py_max(w, h) > want {
        return None;
    }
    let side = py_min(py_max(want, MIN_CROP_FRACTION), 1.0);
    if side >= 0.999 {
        return None;
    }
    let left = py_min(py_max(cx - side / 2.0, 0.0), 1.0 - side);
    let top = py_min(py_max(cy - side / 2.0, 0.0), 1.0 - side);
    Some([py_round(left, 6), py_round(top, 6), py_round(side, 6), py_round(side, 6)])
}

fn py_max(a: f64, b: f64) -> f64 {
    if b > a { b } else { a }
}

fn py_min(a: f64, b: f64) -> f64 {
    if b < a { b } else { a }
}

/// `{"x": .., "y": .., "w": .., "h": ..}`: the crop as the compositor is handed it.
#[must_use]
pub fn crop_value(c: [f64; 4]) -> Value {
    Value::dict(vec![("x".into(), Value::Float(c[0])), ("y".into(), Value::Float(c[1])), ("w".into(), Value::Float(c[2])), ("h".into(), Value::Float(c[3]))])
}

/// What a step's `zoom` asks.
#[derive(Clone, Debug, PartialEq)]
pub enum ZoomOn {
    /// `"changed"`: whatever this step changed.
    Changed,
    /// A locator object: a control the take has already observed.
    Locator(Value),
}

/// `direction.zoom_request(step)`: `(on, factor, seconds)`, both numbers clamped here so nothing downstream has to ask again.
#[derive(Clone, Debug, PartialEq)]
pub struct ZoomAsk {
    pub on: ZoomOn,
    pub factor: f64,
    pub seconds: f64,
}

/// `direction.zoom_request(step)`, or `None` when the step has no zoom.
#[must_use]
pub fn zoom_request(step: &Value) -> Option<ZoomAsk> {
    let zoom = step.get("zoom")?;
    if !matches!(zoom, Value::Dict(_)) {
        return None;
    }
    let on = zoom.get("on").filter(|v| !matches!(v, Value::Null))?;
    let on = match on {
        Value::Str(s) if s == CHANGED => ZoomOn::Changed,
        Value::Dict(_) => ZoomOn::Locator(on.clone()),
        _ => return None,
    };
    Some(ZoomAsk { on, factor: clamp(zoom.get("factor"), MIN_FACTOR, MAX_FACTOR, DEFAULT_FACTOR), seconds: clamp(zoom.get("seconds"), MIN_SECONDS, MAX_SECONDS, DEFAULT_ZOOM_SECONDS) })
}

/// `direction.caption_for(step)`: a step's caption, or `None`. Control characters are stripped: a string that is drawn is a string that is escaped.
#[must_use]
pub fn caption_for(step: &Value) -> Option<String> {
    let mut caption = step.get("caption")?;
    if matches!(caption, Value::Dict(_)) {
        // `{text, place}` (P7-42b): the live band draws the text exactly as it draws a string; `place` is the cut's and never moves the live band
        caption = caption.get("text")?;
    }
    let Value::Str(raw) = caption else { return None };
    let flat = text::flat(raw, None, true).into_string();
    (!flat.is_empty()).then_some(flat)
}

/// `direction.DEFAULT_CARD_SECONDS`, `MAX_CARD_SECONDS`.
pub const DEFAULT_CARD_SECONDS: f64 = 2.0;
pub const MAX_CARD_SECONDS: f64 = 30.0;

/// `direction.cards(record_head)`: `(title, end, seconds)` from a `record` header block. A card is text drawn full-frame before the first navigation and after the last step; either may be present
/// without the other, and their text is flattened as a caption's is. `seconds` is `card_seconds` clamped to 0 to 30 (default 2), finite or not.
#[must_use]
pub fn cards(record_head: &Value) -> (Option<String>, Option<String>, f64) {
    let head = if matches!(record_head, Value::Dict(_)) { record_head.clone() } else { Value::dict(vec![]) };
    let seconds = clamp(head.get("card_seconds"), 0.0, MAX_CARD_SECONDS, DEFAULT_CARD_SECONDS);
    let as_caption = |key: &str| caption_for(&Value::dict(vec![("caption".into(), head.get(key).cloned().unwrap_or(Value::Null))]));
    let (title, end) = (as_caption("title"), as_caption("end_card"));
    if title.is_none() && end.is_none() {
        return (None, None, seconds);
    }
    (title, end, seconds)
}

/// `direction.caption_place_for(step)`: a step's `caption.place` when it is one of [`CAPTION_PLACES`] and the caption has text, else `None`.
#[must_use]
pub fn caption_place_for(step: &Value) -> Option<String> {
    let cap = step.get("caption").filter(|c| matches!(c, Value::Dict(_)))?;
    if !matches!(cap.get("text"), Some(Value::Str(_))) {
        return None;
    }
    match cap.get("place") {
        Some(Value::Str(p)) if CAPTION_PLACES.contains(&p.as_str()) => Some(p.clone()),
        _ => None,
    }
}

/// `recorder._round_or_none(value, places)`: a finite number rounded, else `None` (a zoom row's `factor` and `seconds`).
#[must_use]
pub fn round_or_none(value: &Value, places: usize) -> Value {
    numeric::finite_float(value).map_or(Value::Null, |f| Value::Float(py_round(f.get(), places)))
}

/// `recorder._rect_row(rect)`: `[x, y, w, h]` of four finite numbers (frame fractions, six places), else `None`.
#[must_use]
pub fn rect_row(rect: &Value) -> Value {
    let Value::List(items) = rect else { return Value::Null };
    let vals: Vec<Option<f64>> = items.iter().map(|v| numeric::finite_float(v).map(Finite::get)).collect();
    if vals.len() != 4 || vals.iter().any(Option::is_none) {
        return Value::Null;
    }
    Value::List(vals.into_iter().flatten().map(|v| Value::Float(py_round(v, 6))).collect())
}

/// `recorder._why_no_crop(source, rect, factor)`: the reason `crop_for` gave nothing, and never a cause it did not check. `crop_for` has four refusals and each gets its own sentence.
#[must_use]
pub fn why_no_crop(source: &str, rect: &Value, factor: f64) -> String {
    let parsed: Option<Vec<f64>> = match rect {
        Value::List(items) => items.iter().map(py_float).collect(),
        _ => None,
    };
    let Some([x, y, w, h]) = parsed.as_deref().and_then(|p| <&[f64; 4]>::try_from(p).ok()).copied() else {
        return format!("the {source} gave no rectangle iris could frame a shot on, so nothing was zoomed");
    };
    if factor <= 1.0 {
        return format!("this step asked for a {factor:.1}x zoom, which is not a zoom, so nothing was framed");
    }
    if w <= 0.0 || h <= 0.0 {
        return format!("the {source} has no size on this page ({} by {} of the frame), so there was nothing to frame", fmt_g(w, 4), fmt_g(h, 4));
    }
    if x + w <= 0.0 || y + h <= 0.0 || x >= 1.0 || y >= 1.0 {
        return format!(
            "the {source} is not in the frame at all (it sits at {x:.2}, {y:.2} of a viewport that runs 0 to 1), so a shot of it would be a shot of the edge. A step that scrolls moves its own target, and the rect is read after the step runs."
        );
    }
    format!(
        "the {source} spans {:.0}% of the frame, which does not fit inside the {factor:.1}x shot this step asked for, so nothing was zoomed: a move that shows almost the whole frame reads as a glitch and is reported identically to a real shot. Lower the factor, or zoom on a locator instead of the changed region.",
        py_max(w, h) * 100.0
    )
}

// ---------------------------------------------------------------------------------------------------------------- the observed ref

/// What `_observed_ref` calls the thing that asked, so a zoom's refusal and a region read's say their own words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asker {
    Zoom,
    Region,
    Mark,
}

impl Asker {
    /// `recorder._ASKERS`: (the asker, what it does with the control, who "does not say which").
    fn words(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Asker::Zoom => ("a zoom", "frame", "the zoom"),
            Asker::Region => ("a `rect_of` region", "measure", "the region"),
            Asker::Mark => ("a `mark`", "watch", "the mark"),
        }
    }
}

/// `recorder._observed_ref(refs, on, what)`: `Ok((backend node id, frame))` for the ONE already-observed ref `on` names, else `Err(why)`. Reads `refs` and nothing else: no `observe`, no CDP call, no
/// wait (V-05: a fresh observe on the page under test spends the page's own clock). The newest generation that lists the control wins; two matches in it without an `nth` are ambiguous and are refused.
///
/// # Errors
/// The sentence a region's or a zoom's reason carries.
pub fn observed_ref(refs: &RefTable, on: &Value, what: Asker) -> Result<(i64, bool), String> {
    let (asker, verb, who) = what.words();
    let want_role = on.get("role");
    let want_name = on.get("name");
    let held = refs.observed();
    let rows: Vec<&crate::observe::Ref> = held
        .iter()
        .filter(|r| matches!(want_role, Some(Value::Str(role)) if *role == r.role) && matches!(want_name, Some(Value::Str(name)) if *name == r.name || display_name(&r.name) == *name))
        .collect();
    if rows.is_empty() {
        let newest = held.iter().map(|r| r.generation).max();
        if what != Asker::Zoom {
            // A REGION'S REASON NAMES NO CONTROL THE PAGE CALLED ANYTHING: it lands in the sidecar, a file a renderer reads, so it says how many controls of the asked role the take has seen
            let same_role = held.iter().filter(|r| Some(r.generation) == newest && matches!(want_role, Some(Value::Str(role)) if *role == r.role)).count();
            return Err(format!(
                "iris has not observed it in this take ({asker} reads no fresh copy of the page under test, so it can only {verb} a control an earlier step's reading listed: name the control the step itself acts on, or give it a step of its own first; the latest reading listed {same_role} control(s) of that role and none has that name)"
            ));
        }
        // WHAT WAS LISTED THAT IS NEAR IT (P7-22), from the same table and with no token
        let nodes: Vec<Value> = held
            .iter()
            .filter(|r| Some(r.generation) == newest)
            .map(|r| {
                Value::dict(vec![
                    ("ref".into(), Value::Str(r.token.clone())),
                    ("role".into(), Value::Str(r.role.clone())),
                    ("name".into(), Value::Str(r.name.clone())),
                    ("frame".into(), r.frame.clone().map_or(Value::Null, Value::Str)),
                ])
            })
            .collect();
        let full = |token: &str| refs.lookup(token).1.map(|r| r.name.clone());
        let mut work = crate::locators::Work::default();
        let near = crate::locators::nearest(&nodes, on, &[], false, Some(&full), crate::locators::NEAR_LIMIT, &mut work);
        return Err(format!(
            "iris has not observed it in this take ({asker} reads no fresh copy of the page under test, so it can only {verb} a control an earlier step's reading listed: name the control the step itself acts on, or give it a step of its own first{})",
            crate::locators::near_sentence(&near)
        ));
    }
    let newest = rows.iter().map(|r| r.generation).max().unwrap_or(0);
    let mut rows: Vec<&crate::observe::Ref> = rows.into_iter().filter(|r| r.generation == newest).collect();
    if let Some(nth) = on.get("nth").filter(|v| !matches!(v, Value::Null)) {
        match nth {
            Value::Int(i) if *i >= 0 && (*i as usize) < rows.len() => rows = vec![rows[*i as usize]],
            _ => return Err(format!("iris observed {} such control(s) and none is at position {}", rows.len(), pyrepr::repr_or_big(nth))),
        }
    }
    if rows.len() > 1 {
        return Err(format!("iris observed {} such controls and {who} does not say which (add an `nth`)", rows.len()));
    }
    Ok((rows[0].backend_node_id, rows[0].frame.as_deref().is_some_and(|f| !f.is_empty())))
}

// ---------------------------------------------------------------------------------------------------------------- what the take drew

const SET_CAPTION: &str = include_str!("../../iris-js/assets/recorder/Direction.caption.js");
const SET_CARD: &str = include_str!("../../iris-js/assets/recorder/Direction.card.js");
const SET_VIEW: &str = include_str!("../../iris-js/assets/recorder/Direction.zoom.js");
const RESET_VIEW: &str = include_str!("../../iris-js/assets/recorder/Direction.reset.js");
const CHANGED_RECT: &str = include_str!("../../iris-js/assets/recorder/Direction.zoom_on_change.js");
const MARK: &str = include_str!("../../iris-js/assets/recorder/Direction.mark.js");
const RECT_FN: &str = include_str!("../../iris-js/assets/recorder/RECT_FN.js");

/// `recorder._Direction`'s counters and rows: what the take drew and refused. OFF MEANS NOTHING IS DRAWN, NOTHING IS COUNTED AND NOTHING IS READ: a report of what was drawn has to be a report of
/// what was drawn, and the control has to actually cost nothing or it is not a control.
#[derive(Clone, Debug)]
pub struct Direction {
    pub on: bool,
    /// The relay's frame count when a `changed` zoom's step began (`direct.mark()`).
    pub marked_at_frame: Option<i64>,
    pub captions: i64,
    /// Steps whose caption asked `iris cut` to place it (`caption.place`), counted whether or not direction is on.
    pub place_asked: i64,
    pub zooms: Vec<Value>,
    pub cards: Vec<String>,
    pub caption_up: bool,
}

impl Direction {
    #[must_use]
    pub fn new(on: bool) -> Direction {
        Direction { on, marked_at_frame: None, captions: 0, place_asked: 0, zooms: vec![], cards: vec![], caption_up: false }
    }

    /// `_Direction.report()`.
    #[must_use]
    pub fn report(&self) -> Value {
        let state = |z: &Value| z.get("state").and_then(Value::as_str).map(str::to_string);
        let performed = self.zooms.iter().filter(|z| state(z).as_deref() == Some("zoomed")).count();
        let refused = self.zooms.iter().filter(|z| state(z).as_deref() == Some("refused")).count();
        Value::dict(vec![
            ("on".into(), Value::Bool(self.on)),
            ("captions".into(), Value::Int(self.captions)),
            ("caption_place_asked".into(), Value::Int(self.place_asked)),
            ("cards".into(), Value::List(self.cards.iter().map(|c| Value::Str(c.clone())).collect())),
            ("zooms".into(), Value::List(self.zooms.clone())),
            ("zooms_performed".into(), Value::Int(performed as i64)),
            ("zooms_refused".into(), Value::Int(refused as i64)),
        ])
    }
}

fn fill(template: &str, args: &[&str]) -> String {
    // the assets are Python `%` templates: one `%s`, `%d` or `%.4f` hole each, in order
    let mut out = template.to_string();
    for a in args {
        let at = out.find('%').expect("a hole for each argument");
        let end = out[at..].find(['s', 'd', 'f']).map(|i| at + i + 1).expect("a conversion");
        out.replace_range(at..end, a);
    }
    out
}

/// `"__iris.setCaption(%s)" % json.dumps(text)`: the expression that puts a caption up (or, with `None`, takes the band down).
#[must_use]
pub fn caption_expression(text: Option<&str>) -> String {
    fill(SET_CAPTION, &[&pyrepr::dumps(&text.map_or(Value::Null, |t| Value::Str(t.to_string())))])
}

/// `"__iris.setCard(%s)" % json.dumps(text)`: the expression that puts a header card up (or, with `None`, takes it down). The compositor draws the card (a template hole, I-9): Rust sends a string.
#[must_use]
pub fn card_expression(text: Option<&str>) -> String {
    fill(SET_CARD, &[&pyrepr::dumps(&text.map_or(Value::Null, |t| Value::Str(t.to_string())))])
}

/// `"__iris.setView({x:0,y:0,w:1,h:1}, %.4f)" % max(0.0, seconds)`: the expression that eases back out.
#[must_use]
pub fn reset_expression(seconds: f64) -> String {
    fill(RESET_VIEW, &[&format!("{:.4}", py_max(0.0, seconds))])
}

/// `"__iris.changedRect(%d, %d)" % (visual.DEFAULT_CHANNEL_TOLERANCE, _DECODE_WAIT_MS)`: the one read of the compositor a take makes while it films.
#[must_use]
pub fn changed_rect_expression() -> String {
    fill(CHANGED_RECT, &[&CHANNEL_TOLERANCE.to_string(), &DECODE_WAIT_MS.to_string()])
}

/// `_Direction._refuse(...)`'s row: a zoom that could not be performed, with its reason (and what was asked, when it was known).
#[must_use]
pub fn refused_row(n: i64, why: &str, source: &str, rect: Option<&Value>, factor: Option<f64>, seconds: Option<f64>) -> Value {
    let mut row = Value::dict(vec![
        ("n".into(), Value::Int(n)),
        ("state".into(), Value::Str("refused".into())),
        ("source".into(), Value::Str(source.to_string())),
        ("reason".into(), Value::Str(why.to_string())),
    ]);
    if let Some(f) = factor {
        row.insert("factor", round_or_none(&Value::Float(f), 4));
    }
    if let Some(sec) = seconds {
        row.insert("seconds", round_or_none(&Value::Float(sec), 3));
    }
    if let Some(r) = rect {
        row.insert("rect", rect_row(r));
    }
    row
}

/// `_Direction.zoom(n, rect, factor, seconds, source)` without the sending: `(the expression to push, the row it records)`. A crop that cannot be had is no expression and a refused row.
#[must_use]
pub fn plan_zoom(n: i64, rect: &Value, factor: f64, seconds: f64, source: &str) -> (Option<String>, Value) {
    let Some(crop) = crop_for(rect, factor) else {
        return (None, refused_row(n, &why_no_crop(source, rect, factor), source, Some(rect), Some(factor), Some(seconds)));
    };
    let crop = crop_value(crop);
    let expression = fill(SET_VIEW, &[&pyrepr::dumps(&crop), &format!("{:.4}", py_max(0.0, seconds))]);
    let row = Value::dict(vec![
        ("n".into(), Value::Int(n)),
        ("state".into(), Value::Str("zoomed".into())),
        ("source".into(), Value::Str(source.to_string())),
        ("crop".into(), crop),
        ("seconds".into(), Value::Float(py_round(seconds, 3))),
        ("factor".into(), round_or_none(&Value::Float(factor), 4)),
        ("rect".into(), rect_row(rect)),
    ]);
    (Some(expression), row)
}

impl crate::film_timeline::Stamps<'_> {
    fn push(&self, expression: String) {
        self.relay.send(expression);
    }

    /// `_Direction.caption(text)`: a text goes up (counted, stamped `cap_on`); `None` clears the band (stamped `cap_off` when one was up). Pushed whether or not a caption was up.
    pub(crate) fn put_caption(&mut self, text: Option<&str>) {
        if !self.direct.on {
            return;
        }
        match text {
            Some(t) if !t.is_empty() => {
                self.direct.captions += 1;
                crate::take::Camera::event(self, "cap_on");
                self.direct.caption_up = true;
            }
            _ => {
                if self.direct.caption_up {
                    crate::take::Camera::event(self, "cap_off");
                    self.direct.caption_up = false;
                }
            }
        }
        self.push(caption_expression(text));
    }

    /// `_Direction.card(text)`: a header card goes up (a text, kept in the report's `cards`) or comes down (`None`). With direction off nothing is drawn, counted or stamped: the compositor banks the
    /// card's own transitions (`film_gaps`, `why: card`), so there is no stamp here.
    pub(crate) fn put_card(&mut self, text: Option<&str>) {
        if !self.direct.on {
            return;
        }
        if let Some(t) = text.filter(|t| !t.is_empty()) {
            self.direct.cards.push(t.to_string());
        }
        self.push(card_expression(text));
    }

    /// `_Direction.mark()`: the relay's frame count at the moment a `changed` zoom's step begins.
    pub(crate) fn put_mark(&mut self) {
        if !self.direct.on {
            return;
        }
        self.direct.marked_at_frame = Some(self.relay.frames());
        self.push(MARK.to_string());
    }

    /// `_Direction._wait_for_a_newer_frame(budget, seconds)`: pump until a frame arrives that is NEWER THAN THIS MOMENT. THE BASELINE IS TAKEN HERE, NOT AT THE MARK: an action is a long series of
    /// CDP calls, so frames arrive DURING the glide, and a counter baselined at the mark was already satisfied before the click landed. Bounded, and a timeout is not an error: the refusal that
    /// follows is the honest answer for a page that really did not repaint.
    pub(crate) fn wait_for_a_newer_frame(&self, d: &mut dyn Drive, budget: &Budget, seconds: f64) -> R<()> {
        if self.direct.marked_at_frame.is_none() {
            return Ok(());
        }
        let baseline = self.relay.frames();
        let end = (d.monotonic() + seconds.max(0.0)).min(budget.at());
        while d.monotonic() < end && self.relay.frames() <= baseline {
            let slice = SLICE.min(end - d.monotonic());
            pump(d, slice, budget.at())?;
        }
        Ok(())
    }

    /// `_Direction.reset(seconds)`: ease back out, pushed and never waited on.
    pub(crate) fn put_reset(&mut self, seconds: f64) {
        if !self.direct.on {
            return;
        }
        self.push(reset_expression(seconds));
    }

    /// `_Direction._refuse(n, why, source, rect, factor, seconds)`: a zoom that could not be performed is a row with its reason, never silently dropped. `factor`, `seconds` and `rect` ride on the row too
    /// (P7-43): a cut that fits or insets a zoom the live planner refused needs WHAT was asked.
    pub(crate) fn refuse_zoom(&mut self, n: i64, why: &str, source: &str, rect: Option<&Value>, factor: Option<f64>, seconds: Option<f64>) {
        self.direct.zooms.push(refused_row(n, why, source, rect, factor, seconds));
    }

    /// `_Direction.zoom(n, rect, factor, seconds, source)`: plan the crop and send it. `true` when a shot was taken.
    pub(crate) fn zoom_to(&mut self, n: i64, rect: &Value, factor: f64, seconds: f64, source: &str) -> bool {
        if !self.direct.on {
            return false;
        }
        let (expression, row) = plan_zoom(n, rect, factor, seconds, source);
        let shot = expression.is_some();
        if let Some(e) = expression {
            self.push(e);
            crate::take::Camera::event(self, "zoom");
        }
        self.direct.zooms.push(row);
        shot
    }

    /// `_Direction.zoom_on_change(n, factor, seconds, budget)`: zoom on whatever the step changed, as the compositor compares the frame it holds with the one before the step.
    pub(crate) fn zoom_on_changed(&mut self, d: &mut dyn Drive, budget: &Budget, n: i64, factor: f64, seconds: f64) -> R<bool> {
        if !self.direct.on {
            return Ok(false);
        }
        self.wait_for_a_newer_frame(d, budget, 1.5)?;
        // the compositor reads this AFTER everything queued before it (the `mark`, the stamps), which the Python's one thread gave for free
        self.relay.flush(5.0);
        let read = match self.comp {
            Some(comp) => comp.evaluate(&changed_rect_expression()).map_err(|e| crate::oneshot::py_message(&e)),
            None => Err("no compositor".to_string()),
        };
        let rect = match read {
            Ok(r) => r,
            Err(why) => {
                self.refuse_zoom(n, &format!("iris could not read what changed: {why}"), "changed region", None, Some(factor), Some(seconds));
                return Ok(false);
            }
        };
        let empty = matches!(&rect, Value::Null | Value::Bool(false)) || matches!(&rect, Value::List(l) if l.is_empty());
        if empty {
            // NOTHING CHANGED IS A REFUSAL, NEVER A GUESS
            self.refuse_zoom(n, "nothing on the page changed measurably during this step, so there was no region to zoom on", "changed region", None, Some(factor), Some(seconds));
            return Ok(false);
        }
        Ok(self.zoom_to(n, &rect, factor, seconds, "changed region"))
    }

    /// `_zoom_node` then `_Direction.zoom_on_locator`: the node a locator zoom frames (the step's own when the locator names it, else the one the take already OBSERVED, never a fresh read: V-05), its
    /// rect read AFTER the step through the isolated world (P6-13), and the shot. `false` where there is nothing to frame, with the refusal row.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn zoom_on_node(&mut self, d: &mut dyn Drive, refs: &RefTable, n: i64, on: &Value, step: &Value, own: Option<i64>, factor: f64, seconds: f64) -> bool {
        if !self.direct.on {
            return false;
        }
        let same = matches!(step.get("locator"), Some(loc @ Value::Dict(_)) if iris_script::screenplay::matches_locator(on, &[loc]));
        let node = match own.filter(|_| same) {
            Some(own) => own,
            None => match observed_ref(refs, on, Asker::Zoom) {
                Ok((id, _)) => id,
                Err(why) => {
                    let role = on.get("role").map_or_else(|| "None".to_string(), pyrepr::str_of);
                    let name = on.get("name").map_or_else(|| "None".to_string(), pyrepr::repr_or_big);
                    self.refuse_zoom(n, &format!("the zoom names {role} {name} and {why}, so nothing was zoomed"), "locator", None, None, None);
                    return false;
                }
            },
        };
        // THE RECT IS READ AFTER THE STEP HAS RUN, never before: the act scrolls its target into view, so a rect taken beforehand names where the element WAS
        let rect = match crate::act::readbacks::on_element(d, node, RECT_FN, 10.0, None, false) {
            Ok(r) => r,
            Err(e) if e.is_browser_error() => {
                let said = match &e {
                    crate::act::Raise::Browser { message, .. } => message.clone(),
                    other => other.message(),
                };
                self.refuse_zoom(n, &format!("iris could not measure the zoom target: {said}"), "locator", None, Some(factor), Some(seconds));
                return false;
            }
            Err(e) => {
                self.refuse_zoom(n, &format!("iris could not measure the zoom target: {}", e.class()), "locator", None, Some(factor), Some(seconds));
                return false;
            }
        };
        if matches!(&rect, Value::Null | Value::Bool(false)) || matches!(&rect, Value::List(l) if l.is_empty()) {
            self.refuse_zoom(n, "the zoom target has no box on this page", "locator", None, Some(factor), Some(seconds));
            return false;
        }
        self.zoom_to(n, &rect, factor, seconds, "locator")
    }

    /// `_zoom_crop_of(direct, n)`: the crop step `n`'s zoom took (direction's own record), or `None`.
    pub(crate) fn zoom_crop(&self, n: i64) -> Option<Value> {
        self.direct
            .zooms
            .iter()
            .rev()
            .find(|z| z.get("n") == Some(&Value::Int(n)) && z.get("state").and_then(Value::as_str) == Some("zoomed") && matches!(z.get("crop"), Some(Value::Dict(_))))
            .and_then(|z| z.get("crop").cloned())
    }

    /// `_Stamps.read_regions(b, budget, n, wanted, refs, zoom_crop)`: the `rect_of` regions of step `n`, read once, after its dwell. Never fails.
    ///
    /// A locator is resolved against what the take ALREADY observed (V-05: a fresh observe on the page under test spends the page's own clock) and a `{text}` is one probe in the isolated world.
    /// Nothing is polled. `zoom_crop` is the crop the film is zoomed to while the read is taken (`None`: the whole viewport shows), kept beside each region because its fractions are of the
    /// viewport, not of the cropped frame.
    pub(crate) fn read_regions(&mut self, d: &mut dyn Drive, budget: &Budget, n: i64, wanted: &Value, refs: &RefTable, zoom_crop: Option<&Value>) {
        let Value::Dict(items) = wanted else { return };
        crate::take::Camera::event(self, "read");
        let mut reads: Vec<Value> = Vec::new();
        for (name, want) in items.iter().take(crate::timeline_schema::REGION_NAMES_MAX) {
            let mut read = Value::dict(vec![
                ("name".into(), Value::Str(name.clone())),
                ("source".into(), Value::Str("locator".into())),
                ("moment".into(), Value::Str("after-dwell".into())),
                ("rect".into(), Value::Null),
                ("reason".into(), Value::Null),
                ("zoom_crop".into(), zoom_crop.filter(|c| matches!(c, Value::Dict(_))).cloned().unwrap_or(Value::Null)),
            ]);
            let unresolved = |read: &mut Value, source: &str, why: &str| {
                read.insert("source", Value::Str(source.to_string()));
                read.insert("reason", Value::Str(why.to_string()));
            };
            if !matches!(want, Value::Dict(_)) {
                unresolved(&mut read, "unresolved", "the region names nothing iris can read");
                reads.push(read);
                continue;
            }
            if self.relay.is_shielded() {
                unresolved(&mut read, "unresolved", crate::film_timeline::SHIELD_READ_WHY);
                reads.push(read);
                continue;
            }
            let (allowance, spent) = crate::film_timeline::Stamps::allowance(d, budget);
            if let Some(why) = spent {
                unresolved(&mut read, if want.get("text").is_some() { "text-range" } else { "unresolved" }, why);
                reads.push(read);
                continue;
            }
            if want.get("text").is_some() {
                read.insert("source", Value::Str("text-range".into()));
                let began = d.monotonic();
                let needle = want.get("text").and_then(Value::as_str).unwrap_or("");
                let (rect, why, matches) = regions::read_text(d, needle, want.get("nth"), self.frame, allowance);
                budget.charge(d.monotonic() - began);
                read.insert("rect", rect);
                read.insert("reason", why);
                read.insert("matches", matches);
            } else {
                match observed_ref(refs, want, Asker::Region) {
                    Err(why) => unresolved(&mut read, "unresolved", &why),
                    Ok((_, true)) => unresolved(&mut read, "unresolved", crate::film_timeline::FRAME_READ_WHY),
                    Ok((node, false)) => {
                        let began = d.monotonic();
                        let (rect, why) = regions::read_node(d, node, self.frame, allowance);
                        budget.charge(d.monotonic() - began);
                        read.insert("rect", rect);
                        read.insert("reason", why);
                    }
                }
            }
            reads.push(read);
        }
        self.regions.entry(n).or_default().extend(reads);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn l(v: &[f64]) -> Value {
        Value::List(v.iter().map(|x| Value::Float(*x)).collect())
    }

    #[test]
    fn a_two_times_zoom_on_a_square_target_is_half_the_frame_and_not_0_889() {
        let crop = crop_for(&l(&[0.4, 0.4, 0.1, 0.1]), 2.0).unwrap();
        assert_eq!(crop, [0.2, 0.2, 0.5, 0.5]);
        assert_eq!(crop[2], crop[3], "a crop is square in fraction space");
    }

    #[test]
    fn a_target_off_the_frame_too_big_for_the_shot_or_a_non_zoom_is_a_refusal_with_its_own_sentence() {
        assert_eq!(crop_for(&l(&[1.2, 0.4, 0.05, 0.05]), 4.0), None);
        assert!(why_no_crop("locator", &l(&[1.2, 0.4, 0.05, 0.05]), 4.0).contains("is not in the frame at all (it sits at 1.20, 0.40"));
        assert_eq!(crop_for(&l(&[0.0, 0.0, 0.97, 0.9]), 2.5), None);
        assert!(why_no_crop("changed region", &l(&[0.0, 0.0, 0.97, 0.9]), 2.5).contains("spans 97% of the frame, which does not fit inside the 2.5x shot"));
        assert_eq!(crop_for(&l(&[0.4, 0.4, 0.1, 0.1]), 1.0), None);
        assert!(why_no_crop("locator", &l(&[0.4, 0.4, 0.1, 0.1]), 1.0).starts_with("this step asked for a 1.0x zoom, which is not a zoom"));
        assert!(why_no_crop("locator", &l(&[0.4, 0.4, 0.0, 0.1]), 2.0).contains("(0 by 0.1 of the frame)"));
        assert!(why_no_crop("locator", &Value::Null, 2.0).starts_with("the locator gave no rectangle iris could frame a shot on"));
    }

    #[test]
    fn an_observed_ref_is_the_one_control_a_locator_names_and_every_other_answer_is_a_sentence() {
        // the strings are `recorder._observed_ref`'s own, read from the frozen module over the same table
        let mut refs = RefTable::new(8, false);
        refs.new_generation();
        refs.add(11, "button", "Go", None);
        refs.add(12, "button", "Go", None);
        refs.add(13, "link", "Home", Some("f1"));
        let on = |nth: Option<i64>| {
            let mut d = Value::dict(vec![("role".into(), Value::Str("button".into())), ("name".into(), Value::Str("Go".into()))]);
            if let Some(n) = nth {
                d.insert("nth", Value::Int(n));
            }
            d
        };
        assert_eq!(observed_ref(&refs, &on(None), Asker::Zoom), Err("iris observed 2 such controls and the zoom does not say which (add an `nth`)".to_string()));
        assert_eq!(observed_ref(&refs, &on(None), Asker::Region), Err("iris observed 2 such controls and the region does not say which (add an `nth`)".to_string()));
        assert_eq!(observed_ref(&refs, &on(Some(1)), Asker::Zoom), Ok((12, false)));
        assert_eq!(observed_ref(&refs, &on(Some(2)), Asker::Zoom), Err("iris observed 2 such control(s) and none is at position 2".to_string()));
        let home = Value::dict(vec![("role".into(), Value::Str("link".into())), ("name".into(), Value::Str("Home".into()))]);
        assert_eq!(observed_ref(&refs, &home, Asker::Region), Ok((13, true)));
        let gone = Value::dict(vec![("role".into(), Value::Str("button".into())), ("name".into(), Value::Str("Gone".into()))]);
        assert_eq!(
            observed_ref(&refs, &gone, Asker::Region),
            Err("iris has not observed it in this take (a `rect_of` region reads no fresh copy of the page under test, so it can only measure a control an earlier step's reading listed: name the control the step itself acts on, or give it a step of its own first; the latest reading listed 2 control(s) of that role and none has that name)".to_string())
        );
    }

    #[test]
    fn the_g_format_is_pythons() {
        for (x, want) in [(0.0, "0"), (0.1, "0.1"), (123456.0, "1.235e+05"), (1234.0, "1234"), (12.345678, "12.35"), (1e-5, "1e-05"), (12345678.0, "1.235e+07"), (0.00012345, "0.0001234"), (100.0, "100")] {
            assert_eq!(fmt_g(x, 4), want, "{x}");
        }
    }

    #[test]
    fn a_caption_is_flattened_and_a_place_is_one_of_three() {
        let step = |c: Value| Value::dict(vec![("caption".into(), c)]);
        assert_eq!(caption_for(&step(Value::Str("a\nb\t c".into()))), Some("a b c".into()));
        assert_eq!(caption_for(&step(Value::Str("  \n ".into()))), None);
        let obj = Value::dict(vec![("text".into(), Value::Str("hi".into())), ("place".into(), Value::Str("auto".into()))]);
        assert_eq!(caption_for(&step(obj.clone())), Some("hi".into()));
        assert_eq!(caption_place_for(&step(obj)), Some("auto".into()));
        let bad = Value::dict(vec![("text".into(), Value::Str("hi".into())), ("place".into(), Value::Str("left".into()))]);
        assert_eq!(caption_place_for(&step(bad)), None);
        assert_eq!(caption_place_for(&step(Value::Str("hi".into()))), None);
    }

    #[test]
    fn a_zoom_ask_is_clamped_and_a_zoom_with_no_target_is_no_ask() {
        let step = |z: Value| Value::dict(vec![("zoom".into(), z)]);
        let z = zoom_request(&step(Value::dict(vec![("on".into(), Value::Str("changed".into())), ("factor".into(), Value::Int(99)), ("seconds".into(), Value::Float(-3.0))]))).unwrap();
        assert_eq!((z.on, z.factor, z.seconds), (ZoomOn::Changed, 8.0, 0.0));
        assert_eq!(zoom_request(&step(Value::dict(vec![("factor".into(), Value::Int(2))]))), None);
        assert_eq!(zoom_request(&step(Value::dict(vec![("on".into(), Value::Str("elsewhere".into()))]))), None);
    }
}
