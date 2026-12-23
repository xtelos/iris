//! Where a node IS in the main viewport's own coordinates, and how a frame's document is carried there (P8-30): the subset of `iris/measure.py`
//! the frame survey (`iris/frames.py`) borrows (`context`, `place`, `call_on`, `frame_map` and what they stand on).
//!
//! **WHERE THE NUMBERS COME FROM.** A rect is `DOM.getContentQuads`, the browser's own layout answer in CSS pixels of the MAIN viewport: no page
//! script is involved, so the page cannot move it, and it already folds in every frame offset, scroll and transform. What it does NOT fold in is
//! the zoom a FRAME inherits (`html{zoom:1.5}` or `zoom` on the iframe): Chrome answers a framed node in the frame's own zoomed units, so a framed
//! rect is carried back by the frame's zoom (its `devicePixelRatio` over the top's, read in the isolated world) and then CONFIRMED against the
//! node's own frame-local box carried through the frame map. An answer the two do not agree on (to the slack), or a zoomed frame that is rotated
//! or skewed (no map to confirm against) is a `zoom-mismatch` reason, never a wrong rect.
//!
//! Every page-derived reading runs in iris's isolated world, in the world of the frame the node lives in (a wrapper made in another frame's world
//! has that world's `window`, and a child frame's node would read the top frame's viewport).
//!
//! A failure to ASK (a timeout, a probe that threw, an answer that was not what it should be) is a [`Stop::Fault`], the Python's `BrowserError`;
//! a thing iris asked and could not conclude (a frame with no box, a zoom it cannot confirm) is a [`Stop::Reason`], the Python's `(None, reason)`.
//! The caller names each differently (`frames._describe`).

use std::collections::HashMap;
use std::time::Duration;

use iris_cdp::{codec, Browser, CdpError, Deadline, Page};
use iris_verdict::numeric::finite_float;
use iris_verdict::{pystr, Value};

use crate::{closed, pagejs};

/// `measure.CALL_TIMEOUT`.
pub const CALL_TIMEOUT: f64 = 10.0;
/// `regions.SANE`: a box or viewport larger than this is not a layout.
pub const SANE: f64 = 1.0e7;
/// `measure.MAX_FRAME_DEPTH`: frame nesting followed up from a target.
pub const MAX_FRAME_DEPTH: usize = 8;
/// `measure.TEXT_LIMIT`: what the node read cuts its strings at.
pub const TEXT_LIMIT: i64 = 200;
/// `measure.STYLE_VALUE_LIMIT`: where a computed-style value is cut.
const STYLE_VALUE_LIMIT: usize = 300;
/// `measure.QUADS_KEPT`: how many quads of one node an entry lists.
const QUADS_KEPT: usize = 16;
/// `regions.LINES_SCANNED_MAX`: how many wrapped lines of one element the clip reading follows.
const LINES_SCANNED_MAX: i64 = 64;
const ZOOM_SNAP: f64 = 1e-3;
const ZOOM_MIN: f64 = 1.0 / 64.0;
const ZOOM_MAX: f64 = 64.0;
const SLACK_TOP: f64 = 0.5;
const SLACK_FRAME: f64 = 1.0;

/// Why a measurement stopped.
#[derive(Clone, Debug, PartialEq)]
pub enum Stop {
    /// iris could not ask: the browser did not answer, a probe threw, the answer was not shaped as asked (`BrowserError`).
    Fault(String),
    /// iris asked and could not conclude: the sentence says why (`(None, reason)`).
    Reason(String),
}

impl Stop {
    /// The sentence, whichever it is.
    #[must_use]
    pub fn text(&self) -> &str {
        match self {
            Stop::Fault(s) | Stop::Reason(s) => s,
        }
    }
}

impl From<CdpError> for Stop {
    fn from(e: CdpError) -> Stop {
        Stop::Fault(crate::oneshot::py_message(&e))
    }
}

fn secs(s: f64) -> Deadline {
    Deadline::after(Duration::from_secs_f64(s.max(0.0)))
}

/// `round(x, ndigits)` as Python gives it: the correctly rounded decimal of the exact binary value, ties to even.
#[must_use]
pub fn py_round(x: f64, ndigits: usize) -> f64 {
    if !x.is_finite() {
        return x;
    }
    format!("{x:.ndigits$}").parse().unwrap_or(x)
}

/// `numeric.finite_float` of an optional value.
fn ff(v: Option<&Value>) -> Option<f64> {
    v.and_then(finite_float).map(iris_verdict::numeric::Finite::get)
}

/// `_number_list(values, n)`: `values` as `n` finite floats, or `None`.
fn number_list(v: Option<&Value>, n: usize) -> Option<Vec<f64>> {
    let Some(Value::List(items)) = v else { return None };
    if items.len() != n {
        return None;
    }
    items.iter().map(|x| ff(Some(x))).collect()
}

/// The top frame's viewport.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct View {
    pub vw: f64,
    pub vh: f64,
    pub sx: f64,
    pub sy: f64,
    pub dpr: f64,
}

/// What `place` and `frame_map` take: the frame tree and the viewport as they are now.
#[derive(Clone, Debug)]
pub struct Context {
    pub top: String,
    /// frame id to its parent's id (`None` for the top frame).
    pub parents: HashMap<String, Option<String>>,
    pub view: View,
}

/// `JSON.parse` of the text a probe returned, or a fault naming `what`.
fn parse(raw: &Value, what: &str) -> Result<Value, Stop> {
    let Value::Str(s) = raw else { return Err(Stop::Fault(format!("{what} was not text"))) };
    iris_state::json::loads_probe(s.as_bytes()).map_err(|_| Stop::Fault(format!("{what} could not be parsed")))
}

/// The isolated world of a frame (`None` is the top frame), then `expression` in it, by value, `timeout` for the whole (`worlds.probe(frame_id=)`).
///
/// # Errors
/// A fault: the browser did not answer, the world could not be had, the probe threw.
pub fn probe_in(b: &Browser, page: &Page, frame_id: Option<&str>, expression: &str, timeout: f64) -> Result<Value, CdpError> {
    let end = std::time::Instant::now() + Duration::from_secs_f64(timeout.max(0.0));
    let left = || Deadline::after(end.saturating_duration_since(std::time::Instant::now()).max(Duration::from_millis(50)));
    let frame = match frame_id {
        Some(f) => f.to_string(),
        None => b.top_frame(&page.session, left())?,
    };
    let world = b.world(&page.session, &frame, left())?;
    b.probe_with(&world, expression, false, left())
}

/// `measure._frame_tree`: the top frame's id and `{frame id: parent id}`.
fn frame_tree(b: &Browser, page: &Page) -> Result<(String, HashMap<String, Option<String>>), Stop> {
    let got = b.call(Some(&page.session), "Page.getFrameTree", codec::dict(vec![]), secs(CALL_TIMEOUT))?;
    let tree = got.get("frameTree");
    let mut parents = HashMap::new();
    // iterative: a hostile page nests frames as deep as the browser lets it
    let mut stack: Vec<(&Value, Option<String>)> = tree.map(|t| vec![(t, None)]).unwrap_or_default();
    while let Some((node, parent)) = stack.pop() {
        let fid = node.get("frame").and_then(|f| f.get("id")).and_then(Value::as_str).map(str::to_string);
        if let Some(id) = &fid {
            parents.insert(id.clone(), parent);
        }
        if let Some(Value::List(kids)) = node.get("childFrames") {
            for k in kids.iter().rev() {
                stack.push((k, fid.clone()));
            }
        }
    }
    let top = tree.and_then(|t| t.get("frame")).and_then(|f| f.get("id")).and_then(Value::as_str).map(str::to_string);
    match top {
        Some(t) => Ok((t, parents)),
        None => Err(Stop::Fault("the browser named no top frame".to_string())),
    }
}

/// `measure.context`: the frame tree and the viewport for the page as it is now.
///
/// # Errors
/// A fault when it cannot be asked or the page gave a viewport that is not a layout.
pub fn context(b: &Browser, page: &Page) -> Result<Context, Stop> {
    let (top, parents) = frame_tree(b, page)?;
    let raw = probe_in(b, page, None, pagejs::measure_viewport(), CALL_TIMEOUT)?;
    let vp = parse(&raw, "the viewport")?;
    let g = |k: &str| ff(vp.get(k));
    let (vw, vh) = (g("vw").unwrap_or(0.0), g("vh").unwrap_or(0.0));
    if !(vw != 0.0 && vh != 0.0 && 0.0 < vw && vw <= SANE && 0.0 < vh && vh <= SANE) {
        return Err(Stop::Fault("the page gave a viewport that is not a layout".to_string()));
    }
    // a dpr that could not be read is `None` in the Python and refused where it is used (`_zoom_ratio`); NaN here is the same refusal
    Ok(Context { top, parents, view: View { vw, vh, sx: g("sx").unwrap_or(f64::NAN), sy: g("sy").unwrap_or(f64::NAN), dpr: g("dpr").unwrap_or(f64::NAN) } })
}

/// `measure._call_on`: the JSON object `function` returns with `this` bound to the node, run in the isolated world of ITS frame.
///
/// # Errors
/// A fault: no live object, the read threw, or it did not answer an object.
pub fn call_on(b: &Browser, page: &Page, backend_id: i64, frame_id: Option<&str>, function: &str, args: &[Value], timeout: f64) -> Result<Value, Stop> {
    let end = std::time::Instant::now() + Duration::from_secs_f64(timeout.max(0.0));
    let left = || Deadline::after(end.saturating_duration_since(std::time::Instant::now()).max(Duration::from_millis(50)));
    let frame = match frame_id {
        Some(f) => f.to_string(),
        None => b.top_frame(&page.session, left())?,
    };
    let world = b.world(&page.session, &frame, left())?;
    let resolved = b.call(
        Some(&page.session),
        "DOM.resolveNode",
        codec::dict(vec![("backendNodeId", Value::Int(backend_id)), ("executionContextId", Value::Int(world.context_id()))]),
        left(),
    )?;
    let Some(object_id) = resolved.get("object").and_then(|o| o.get("objectId")).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string) else {
        return Err(Stop::Fault("no live object for the node".to_string()));
    };
    let res = b.call(
        Some(&page.session),
        "Runtime.callFunctionOn",
        codec::dict(vec![
            ("objectId", Value::Str(object_id.clone())),
            ("functionDeclaration", Value::Str(function.to_string())),
            ("arguments", Value::List(args.iter().map(|a| codec::dict(vec![("value", a.clone())])).collect())),
            ("returnByValue", Value::Bool(true)),
        ]),
        left(),
    );
    let _ = b.call(Some(&page.session), "Runtime.releaseObject", codec::dict(vec![("objectId", Value::Str(object_id))]), left());
    let res = res?;
    if let Some(details) = res.get("exceptionDetails") {
        let text = details.get("exception").and_then(|e| e.get("description")).and_then(Value::as_str).or_else(|| details.get("text").and_then(Value::as_str)).unwrap_or("(no text)");
        return Err(Stop::Fault(format!("reading the element threw: {}", iris_verdict::text::printable(text, Some(300)).as_str())));
    }
    let value = res.get("result").and_then(|r| r.get("value")).cloned().unwrap_or(Value::Null);
    let got = match &value {
        Value::Str(s) => iris_state::json::loads_probe(s.as_bytes()).map_err(|_| Stop::Fault("the element read could not be parsed".to_string()))?,
        _ => return Err(Stop::Fault("the element read could not be parsed".to_string())),
    };
    if !matches!(got, Value::Dict(_)) {
        return Err(Stop::Fault("the element read was not an object".to_string()));
    }
    Ok(got)
}

/// `measure._quads`: the content quads of a node, each a list of 8 finite numbers; malformed ones are dropped.
fn quads(b: &Browser, page: &Page, backend_id: i64) -> Result<Vec<[f64; 8]>, Stop> {
    let got = b.call(Some(&page.session), &crate::seam::cdp_method("measure", "DOM.getContentQuads"), codec::dict(vec![("backendNodeId", Value::Int(backend_id))]), secs(CALL_TIMEOUT))?;
    let mut out = Vec::new();
    if let Some(Value::List(qs)) = got.get("quads") {
        for q in qs {
            let Some(v) = number_list(Some(q), 8) else { continue };
            if v.iter().fold(0.0f64, |m, x| m.max(x.abs())) <= SANE {
                out.push([v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]]);
            }
        }
    }
    Ok(out)
}

fn bbox(quads: &[[f64; 8]]) -> [f64; 4] {
    let (mut x0, mut y0, mut x1, mut y1) = (f64::INFINITY, f64::INFINITY, f64::NEG_INFINITY, f64::NEG_INFINITY);
    for q in quads {
        for i in [0, 2, 4, 6] {
            x0 = x0.min(q[i]);
            x1 = x1.max(q[i]);
        }
        for i in [1, 3, 5, 7] {
            y0 = y0.min(q[i]);
            y1 = y1.max(q[i]);
        }
    }
    [x0, y0, x1, y1]
}

/// `measure._axis_aligned`: is a quad an upright rectangle (so a box in its frame's coordinates stays a box)?
fn axis_aligned(q: &[f64; 8]) -> bool {
    let tol = 0.01;
    (q[1] - q[3]).abs() <= tol && (q[0] - q[6]).abs() <= tol && (q[2] - q[4]).abs() <= tol && (q[5] - q[7]).abs() <= tol && q[2] > q[0] && q[5] > q[1]
}

/// `measure._meet`: the overlap of two `[x0, y0, x1, y1]` boxes, or `None`.
#[must_use]
pub fn meet(a: [f64; 4], b: [f64; 4]) -> Option<[f64; 4]> {
    let (x0, y0, x1, y1) = (a[0].max(b[0]), a[1].max(b[1]), a[2].min(b[2]), a[3].min(b[3]));
    (x1 > x0 && y1 > y0).then_some([x0, y0, x1, y1])
}

/// One frame between the target and the top: the frame element's content box and its own reading. `zoom` is the zoom factor of the frame the
/// element sits IN (the parent), already applied to `quad`.
struct Level {
    quad: [f64; 8],
    reading: Value,
    zoom: f64,
}

/// `measure._zoom_ratio`: a frame's zoom factor relative to the top frame's, or `None` when it cannot be read.
fn zoom_ratio(dpr: Option<f64>, top: f64) -> Option<f64> {
    let value = dpr.filter(|v| *v != 0.0)?;
    if top == 0.0 || top.is_nan() || value <= 0.0 || top <= 0.0 {
        return None;
    }
    let ratio = value / top;
    if (ratio - 1.0).abs() < ZOOM_SNAP {
        return Some(1.0);
    }
    (ZOOM_MIN..=ZOOM_MAX).contains(&ratio).then_some(ratio)
}

fn zoom_off(why: &str) -> String {
    format!("zoom-mismatch: {why}")
}

/// `measure._slack`: the CSS pixels two layout answers may differ by for this node.
fn slack(maps: Option<&[[f64; 4]]>, zoom: f64, levels: &[Level]) -> f64 {
    if levels.is_empty() {
        return SLACK_TOP;
    }
    let mut scale = 1.0f64.max(zoom);
    for l in levels {
        scale = scale.max(l.zoom);
    }
    for m in maps.unwrap_or_default() {
        scale = scale.max(m[2].abs()).max(m[3].abs());
    }
    SLACK_FRAME * scale * levels.len() as f64
}

/// `measure._frame_levels`: the chain of frame owners above `frame_id`, nearest first.
fn frame_levels(b: &Browser, page: &Page, frame_id: &str, ctx: &Context) -> Result<Vec<Level>, Stop> {
    let mut levels: Vec<Level> = Vec::new();
    let mut fid = Some(frame_id.to_string());
    while let Some(cur) = fid.clone().filter(|f| *f != ctx.top) {
        if levels.len() >= MAX_FRAME_DEPTH {
            return Err(Stop::Reason(format!("the frame is nested more than {MAX_FRAME_DEPTH} deep")));
        }
        let Some(parent) = ctx.parents.get(&cur).cloned().flatten() else { return Err(Stop::Reason("the frame is not in the frame tree".to_string())) };
        let owner = b.call(Some(&page.session), "DOM.getFrameOwner", codec::dict(vec![("frameId", Value::Str(cur.clone()))]), secs(CALL_TIMEOUT))?;
        let Some(Value::Int(owner)) = owner.get("backendNodeId").cloned() else {
            return Err(Stop::Reason("the browser did not name the element that holds the frame".to_string()));
        };
        let model = b.call(Some(&page.session), "DOM.getBoxModel", codec::dict(vec![("backendNodeId", Value::Int(owner))]), secs(CALL_TIMEOUT))?;
        let quad = model.get("model").and_then(|m| m.get("content"));
        let Some(quad) = number_list(quad, 8) else { return Err(Stop::Reason("the frame element has no box".to_string())) };
        let holder = if parent == ctx.top { None } else { Some(parent.as_str()) };
        let reading = call_on(b, page, owner, holder, &pagejs::measure_node(), &[Value::List(Vec::new()), Value::Int(TEXT_LIMIT)], CALL_TIMEOUT)?;
        let Some(zoom) = zoom_ratio(ff(reading.get("dpr")), ctx.view.dpr) else {
            return Err(Stop::Reason(zoom_off("the pixel ratio of a frame above the target could not be read")));
        };
        let mut q = [0.0; 8];
        for (i, v) in quad.iter().enumerate() {
            q[i] = v * zoom;
        }
        levels.push(Level { quad: q, reading, zoom });
        fid = Some(parent);
    }
    Ok(levels)
}

/// `measure._snap_scale`: a map's scale, with the frame's own zoom where that is all the scale there is.
fn snap_scale(raw: f64, size: f64, zoom: f64) -> f64 {
    if zoom != 0.0 && (raw - zoom).abs() * size <= 0.5 * zoom + 1e-6 {
        zoom
    } else {
        raw
    }
}

/// `measure._frame_maps`: one `(ox, oy, sx, sy)` per frame below the top, nearest first.
fn frame_maps(reading: &Value, levels: &[Level], zoom: f64) -> Result<Vec<[f64; 4]>, String> {
    let mut maps = Vec::new();
    for (i, lvl) in levels.iter().enumerate() {
        let src = if i == 0 { reading } else { &levels[i - 1].reading };
        let (vw, vh) = (ff(src.get("vw")).unwrap_or(0.0), ff(src.get("vh")).unwrap_or(0.0));
        if !axis_aligned(&lvl.quad) || vw == 0.0 || vh == 0.0 || vw <= 0.0 || vh <= 0.0 {
            return Err("the frame is rotated, skewed or has no size, so a clip inside it is not a box".to_string());
        }
        let z = if i == 0 { zoom } else { levels[i - 1].zoom };
        maps.push([lvl.quad[0], lvl.quad[1], snap_scale((lvl.quad[2] - lvl.quad[0]) / vw, vw, z), snap_scale((lvl.quad[5] - lvl.quad[1]) / vh, vh, z)]);
    }
    Ok(maps)
}

/// `measure._zoom_unconfirmed`: `None` when a FRAMED node's corrected box is confirmed, else the `zoom-mismatch` reason.
fn zoom_unconfirmed(reading: &Value, levels: &[Level], zoom: f64, bx: [f64; 4], maps: Option<&[[f64; 4]]>, slack: f64) -> Option<String> {
    let zoomed = zoom != 1.0 || levels.iter().any(|l| l.zoom != 1.0);
    let Some(maps) = maps else {
        return zoomed.then(|| zoom_off("a zoomed frame that is rotated or skewed has no box to confirm the rect against"));
    };
    let Some(local) = number_list(reading.get("bcr"), 4) else {
        return zoomed.then(|| zoom_off("the node's own box could not be read to confirm the rect"));
    };
    let [ox, oy, sx, sy] = maps[0];
    let want = [ox + local[0] * sx, oy + local[1] * sy, ox + (local[0] + local[2]) * sx, oy + (local[1] + local[3]) * sy];
    let worst = want.iter().zip(bx.iter()).fold(0.0f64, |m, (a, c)| m.max((a - c).abs()));
    if worst > slack {
        let f = |v: &[f64; 4]| v.iter().map(|x| format!("{x:.1}")).collect::<Vec<_>>().join(", ");
        return Some(zoom_off(&format!(
            "the browser's box ({}) and the node's own box carried through its frame ({}) differ by {worst:.2} px, so iris will not give a rect it cannot confirm",
            f(&bx),
            f(&want)
        )));
    }
    None
}

/// What `_clip` answers.
enum Clip {
    Box([f64; 4]),
    Away,
    Nothing,
    /// A clip iris cannot reduce to a box, and why.
    Unknown(String),
}

fn carry_box(maps: &[[f64; 4]], bx: [f64; 4], index: usize) -> [f64; 4] {
    match maps.get(index) {
        None => bx,
        Some([ox, oy, sx, sy]) => [ox + bx[0] * sx, oy + bx[1] * sy, ox + bx[2] * sx, oy + bx[3] * sy],
    }
}

fn truthy(v: Option<&Value>) -> bool {
    crate::ax::truthy(v)
}

/// `measure._clip`: the target's clip in main coordinates.
fn clip(reading: &Value, levels: &[Level], zoom: f64) -> Clip {
    let empty = Value::Dict(Vec::new());
    let m = reading.get("m").filter(|m| matches!(m, Value::Dict(_))).unwrap_or(&empty);
    if truthy(m.get("many")) {
        return Clip::Unknown(format!("the element wraps over more than {LINES_SCANNED_MAX} lines"));
    }
    if let Some(why) = m.get("unknown").filter(|u| truthy(Some(u))) {
        return Clip::Unknown(format!("a clip iris cannot reduce to a box ({})", iris_verdict::text::flat(&iris_script::pyrepr::str_of(why), Some(40), false).as_str()));
    }
    let maps = match frame_maps(reading, levels, zoom) {
        Ok(m) => m,
        Err(why) => return Clip::Unknown(why),
    };
    if !truthy(m.get("n")) {
        return Clip::Nothing;
    }
    let Some(own) = number_list(m.get("box"), 4) else { return Clip::Away };
    let mut clip = carry_box(&maps, [own[0], own[1], own[0] + own[2], own[1] + own[3]], 0);
    for (i, lvl) in levels.iter().enumerate() {
        let Some(c) = meet(clip, [lvl.quad[0], lvl.quad[1], lvl.quad[2], lvl.quad[5]]) else { return Clip::Away };
        clip = c;
        let above = lvl.reading.get("m").filter(|m| matches!(m, Value::Dict(_))).unwrap_or(&empty);
        if truthy(above.get("many")) || truthy(above.get("unknown")) {
            return Clip::Unknown("a clip around the frame element that iris cannot reduce to a box".to_string());
        }
        if matches!(above.get("box"), None | Some(Value::Null)) {
            return if truthy(above.get("n")) { Clip::Away } else { Clip::Nothing };
        }
        let Some(ob) = number_list(above.get("box"), 4) else { return Clip::Away };
        let Some(c) = meet(clip, carry_box(&maps, [ob[0], ob[1], ob[0] + ob[2], ob[1] + ob[3]], i + 1)) else { return Clip::Away };
        clip = c;
    }
    Clip::Box(clip)
}

/// A rect as `_rect_of` writes it: `x`, `y`, `width`, `height`, each rounded to two places.
pub type Rect = [f64; 4];

fn rect_of(bx: [f64; 4]) -> Rect {
    [py_round(bx[0], 2), py_round(bx[1], 2), py_round(bx[2] - bx[0], 2), py_round(bx[3] - bx[1], 2)]
}

/// `_rect_of(box)` as the dict an entry carries.
fn rect_value(r: Rect) -> Value {
    Value::Dict(vec![("x".into(), Value::Float(r[0])), ("y".into(), Value::Float(r[1])), ("width".into(), Value::Float(r[2])), ("height".into(), Value::Float(r[3]))])
}

/// What one node's entry carries that the frame survey reads (`measure._measure_node`'s row, with no style asked for).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Fields {
    /// Does it render: its own visibility and that of every frame element above it.
    pub visible: bool,
    pub rect: Option<Rect>,
    pub clip_rect: Option<Rect>,
    /// `None` is the Python's `null` or an absent key.
    pub in_viewport: Option<bool>,
}

/// Everything `_measure_node` answers for one node: [`Fields`] for the frame survey, and `row`, the entry's own keys (everything `iris measure` prints about the
/// node beyond its target).
#[derive(Clone, Debug, PartialEq)]
pub struct NodeRead {
    pub fields: Fields,
    /// The keys `_measure_node` set, in the order it set them, as a dict.
    pub row: Value,
    /// `rect_reason`: why the element has no rect, said on the entry's `reason`.
    pub rect_reason: Option<String>,
}

fn r2(v: f64) -> Value {
    Value::Float(py_round(v, 2))
}

fn printable_or_none(v: Option<&Value>, limit: usize) -> Value {
    let raw = match v {
        Some(Value::Str(s)) => s.clone(),
        None | Some(Value::Null) => String::new(),
        Some(other) => iris_script::pyrepr::str_of(other),
    };
    let shown = iris_verdict::text::printable(&raw, Some(limit)).into_string();
    if shown.is_empty() { Value::Null } else { Value::Str(shown) }
}

/// `measure._measure_node(b, backend_id, frame_id, styles, ctx)`: everything one node's entry carries beyond its target.
///
/// # Errors
/// A [`Stop::Fault`] when the browser cannot be asked; a [`Stop::Reason`] for a rect it cannot confirm.
pub fn measure_node(b: &Browser, page: &Page, backend_id: i64, frame_id: Option<&str>, styles: &[String], ctx: &Context) -> Result<NodeRead, Stop> {
    let frame_id = frame_id.filter(|f| *f != ctx.top);
    let qs = quads(b, page, backend_id)?;
    let mut zoom = 1.0;
    let asked = Value::List(styles.iter().cloned().map(Value::Str).collect());
    let reading = call_on(b, page, backend_id, frame_id, &pagejs::measure_node(), &[asked, Value::Int(TEXT_LIMIT)], CALL_TIMEOUT)?;
    if reading.get("connected") != Some(&Value::Bool(true)) {
        return Err(Stop::Reason("the element is no longer in the document".to_string()));
    }
    let mut levels = Vec::new();
    if let Some(fid) = frame_id {
        levels = frame_levels(b, page, fid, ctx)?;
        match zoom_ratio(ff(reading.get("dpr")), ctx.view.dpr) {
            Some(z) => zoom = z,
            None => return Err(Stop::Reason(zoom_off("the pixel ratio of the target's frame could not be read"))),
        }
    }
    let visible = reading.get("visible") == Some(&Value::Bool(true)) && levels.iter().all(|l| l.reading.get("visible") == Some(&Value::Bool(true)));
    let mut out = Fields { visible, ..Fields::default() };
    let mut row: Vec<(String, Value)> = vec![
        ("tag".into(), printable_or_none(reading.get("tag"), iris_verdict::text::FILE_LIMIT)),
        ("id".into(), printable_or_none(reading.get("id"), iris_verdict::text::FILE_LIMIT)),
        ("class".into(), printable_or_none(reading.get("cls"), iris_verdict::text::FILE_LIMIT)),
        ("visible".into(), Value::Bool(visible)),
        (
            "frame".into(),
            match frame_id {
                None => Value::Null,
                Some(f) => Value::Dict(vec![("id".into(), Value::Str(iris_verdict::text::printable(f, Some(64)).into_string())), ("depth".into(), Value::Int(levels.len() as i64))]),
            },
        ),
    ];
    // the styles the page answered, only those that were asked for
    let mut shown: Vec<(String, Value)> = Vec::new();
    if let Some(Value::Dict(answered)) = reading.get("styles") {
        for (name, value) in answered {
            if styles.contains(name) {
                let v = match value {
                    Value::Null => Value::Null,
                    other => Value::Str(iris_verdict::text::printable(&iris_script::pyrepr::str_of(other), Some(STYLE_VALUE_LIMIT)).into_string()),
                };
                shown.push((name.clone(), v));
            }
        }
    }
    row.push(("styles".into(), Value::Dict(shown)));
    let unknown: Vec<Value> = match reading.get("unknown") {
        Some(Value::List(l)) => l.iter().filter(|n| matches!(n, Value::Str(s) if styles.contains(s))).cloned().collect(),
        _ => Vec::new(),
    };
    row.push(("style_unknown".into(), Value::List(unknown)));
    let mut scroll_frame = Value::Null;
    if frame_id.is_some() {
        if let (Some(sx), Some(sy)) = (ff(reading.get("sx")), ff(reading.get("sy"))) {
            scroll_frame = Value::List(vec![r2(sx), r2(sy)]);
        }
    }
    let mut scroll_container = Value::Null;
    if let Some(cont @ Value::Dict(_)) = reading.get("container") {
        if let (Some(left), Some(top)) = (ff(cont.get("left")), ff(cont.get("top"))) {
            let tag = match cont.get("tag") {
                Some(t) if truthy(Some(t)) => Some(t),
                _ => None,
            };
            scroll_container = Value::Dict(vec![("tag".into(), printable_or_none(tag, iris_verdict::text::FILE_LIMIT)), ("left".into(), r2(left)), ("top".into(), r2(top))]);
        }
    }
    row.push(("scroll".into(), Value::Dict(vec![("frame".into(), scroll_frame), ("container".into(), scroll_container)])));
    if qs.is_empty() {
        return Ok(NodeRead {
            fields: out,
            row: Value::Dict(row),
            rect_reason: Some("the element has no box on this page (display:none, or not laid out), so there is no rect to give".to_string()),
        });
    }
    let qs: Vec<[f64; 8]> = if zoom == 1.0 { qs } else { qs.iter().map(|q| q.map(|v| v * zoom)).collect() };
    let bx = bbox(&qs);
    if bx.iter().fold(0.0f64, |m, v| m.max(v.abs())) > SANE {
        return Err(Stop::Reason("the browser gave a box that is not a layout".to_string()));
    }
    let maps = if frame_id.is_some() { frame_maps(&reading, &levels, zoom).ok() } else { None };
    let slack = slack(maps.as_deref(), zoom, &levels);
    if frame_id.is_some() {
        if let Some(off) = zoom_unconfirmed(&reading, &levels, zoom, bx, maps.as_deref(), slack) {
            return Err(Stop::Reason(off));
        }
    }
    let (vw, vh) = (ctx.view.vw, ctx.view.vh);
    let (w, h) = (bx[2] - bx[0], bx[3] - bx[1]);
    out.rect = Some(rect_of(bx));
    row.push(("rect".into(), rect_value(rect_of(bx))));
    row.push(("quads_total".into(), Value::Int(qs.len() as i64)));
    row.push(("quads".into(), Value::List(qs.iter().take(QUADS_KEPT).map(|q| Value::List(q.iter().map(|v| r2(*v)).collect())).collect())));
    row.push(("fractions".into(), Value::List(vec![Value::Float(py_round(bx[0] / vw, 6)), Value::Float(py_round(bx[1] / vh, 6)), Value::Float(py_round(w / vw, 6)), Value::Float(py_round(h / vh, 6))])));
    let screen = [0.0, 0.0, vw, vh];
    let (mut clipped, mut clip_rect, mut clip_unknown): (Value, Value, Value) = (Value::Null, Value::Null, Value::Null);
    let mut in_viewport = Value::Null;
    match clip(&reading, &levels, zoom) {
        Clip::Box(c) => {
            // The clip is the box's own part that survives: intersect before comparing, and compare to the slack (a frame's contents are pixel-snapped)
            match meet(c, bx) {
                None => {
                    clipped = Value::Bool(true);
                    in_viewport = Value::Bool(false);
                    out.in_viewport = Some(false);
                }
                Some(c) => {
                    out.clip_rect = Some(rect_of(c));
                    clip_rect = rect_value(rect_of(c));
                    clipped = Value::Bool(c.iter().zip(bx.iter()).any(|(a, b)| (a - b).abs() > slack));
                    let seen = meet(c, screen).is_some();
                    in_viewport = Value::Bool(seen);
                    out.in_viewport = Some(seen);
                }
            }
        }
        Clip::Away => {
            clipped = Value::Bool(true);
            in_viewport = Value::Bool(false);
            out.in_viewport = Some(false);
        }
        Clip::Nothing => {
            // nothing with area to clip: a point
            clipped = Value::Bool(false);
            let seen = (0.0..=vw).contains(&bx[0]) && (0.0..=vh).contains(&bx[1]);
            in_viewport = Value::Bool(seen);
            out.in_viewport = Some(seen);
        }
        Clip::Unknown(why) => {
            clip_unknown = Value::Str(iris_verdict::text::printable(&why, Some(200)).into_string());
            if w > 0.0 && h > 0.0 {
                let seen = meet(bx, screen).is_some();
                in_viewport = Value::Bool(seen);
                out.in_viewport = Some(seen);
            }
        }
    }
    row.push(("clip_rect".into(), clip_rect));
    row.push(("clipped".into(), clipped));
    row.push(("clip_unknown".into(), clip_unknown));
    row.push(("in_viewport".into(), in_viewport));
    Ok(NodeRead { fields: out, row: Value::Dict(row), rect_reason: None })
}

/// `measure._measure_node(b, backend_id, frame_id, [], ctx)`, which is `measure.place`.
///
/// # Errors
/// A [`Stop::Fault`] when the browser cannot be asked; a [`Stop::Reason`] for a rect it cannot confirm.
pub fn place(b: &Browser, page: &Page, backend_id: i64, frame_id: Option<&str>, ctx: &Context) -> Result<Fields, Stop> {
    Ok(measure_node(b, page, backend_id, frame_id, &[], ctx)?.fields)
}

/// `measure.frame_map`: `(ox, oy, sx, sy)` carrying a point in `frame_id`'s own document to main-viewport CSS pixels as `(ox + x * sx, oy + y * sy)`.
///
/// # Errors
/// A fault when the browser cannot be asked; a reason for a rotated or skewed frame, a frame with no size, or a zoom iris cannot read.
pub fn frame_map(b: &Browser, page: &Page, frame_id: &str, ctx: &Context) -> Result<[f64; 4], Stop> {
    if frame_id == ctx.top {
        return Ok([0.0, 0.0, 1.0, 1.0]);
    }
    let levels = frame_levels(b, page, frame_id, ctx)?;
    let raw = probe_in(b, page, Some(frame_id), pagejs::measure_viewport(), CALL_TIMEOUT)?;
    let reading = match parse(&raw, "the frame's own viewport") {
        Ok(r @ Value::Dict(_)) => r,
        _ => return Err(Stop::Reason("the frame's own viewport could not be read".to_string())),
    };
    let Some(zoom) = zoom_ratio(ff(reading.get("dpr")), ctx.view.dpr) else {
        return Err(Stop::Reason(zoom_off("the pixel ratio of the frame could not be read")));
    };
    match frame_maps(&reading, &levels, zoom) {
        Ok(maps) => Ok(maps[0]),
        Err(why) => Err(Stop::Reason(why)),
    }
}


// ---------------------------------------------------------------------------------------------------------------------
// `iris measure`: targets, the validation of what a caller chose, and the read
// ---------------------------------------------------------------------------------------------------------------------

/// `measure.MAX_TARGETS`: targets in one call.
pub const MAX_TARGETS: usize = 16;
/// `measure.MATCH_LIMIT`: elements one selector measures.
pub const MATCH_LIMIT: usize = 20;
/// `measure.ENTRY_LIMIT`: entries in one answer.
pub const ENTRY_LIMIT: usize = 40;
/// `measure.STYLES_MAX`, `STYLE_NAME_MAX`, `SELECTOR_MAX`.
pub const STYLES_MAX: usize = 24;
pub const STYLE_NAME_MAX: usize = 64;
pub const SELECTOR_MAX: usize = 512;
/// The size budget of a request (`ENTRY_UNITS` per entry and `STYLE_UNITS` per style asked, against `REQUEST_UNITS_MAX`) and of an answer (`RESULT_CHARS`).
const ENTRY_UNITS: usize = 12;
const STYLE_UNITS: usize = 1;
const REQUEST_UNITS_MAX: usize = 720;
const RESULT_CHARS: usize = 30_000;
/// `measure.DEADLINE`: seconds for the whole call; a target past it is `unverified:measure`.
pub const DEADLINE: f64 = 60.0;
/// `measure.FIND_GROUP`: the object group a selector's matches live in until they are released.
const FIND_GROUP: &str = "iris-measure-find";
pub const MEASURED: &str = "measured";

/// `measure.RESULT_KEYS`.
const RESULT_KEYS: [&str; 15] = ["state", "arm", "reason", "session", "url", "viewport", "dpr", "scroll", "measures", "count", "measured", "closed_roots", "notes", "blackhole", "isolation"];

fn sv(x: &str) -> Value {
    Value::Str(x.to_string())
}

/// `measure.result`: the one shape every outcome has.
#[must_use]
pub fn result(state: &str, reason: &str, extra: Vec<(&str, Value)>) -> Value {
    let mut out = Value::Dict(RESULT_KEYS.iter().map(|k| ((*k).to_string(), Value::Null)).collect());
    for (k, v) in [("state", sv(state)), ("reason", sv(reason)), ("measures", Value::List(vec![])), ("count", Value::Int(0)), ("measured", Value::Int(0)), ("notes", Value::List(vec![]))] {
        out.insert(k, v);
    }
    for (k, v) in extra {
        out.insert(k, v);
    }
    iris_verdict::arms::stamp(&mut out);
    out
}

/// `measure.entry`: one target's answer, every key present on every path.
fn entry(target: Value, state: &str, reason: Option<&str>, extra: Vec<(String, Value)>) -> Value {
    let mut row = Value::Dict(vec![
        ("target".into(), target),
        ("state".into(), sv(state)),
        ("reason".into(), reason.map_or(Value::Null, sv)),
        ("tag".into(), Value::Null),
        ("id".into(), Value::Null),
        ("class".into(), Value::Null),
        ("frame".into(), Value::Null),
        ("rect".into(), Value::Null),
        ("fractions".into(), Value::Null),
        ("quads".into(), Value::List(vec![])),
        ("quads_total".into(), Value::Int(0)),
        ("in_viewport".into(), Value::Null),
        ("clip_rect".into(), Value::Null),
        ("clipped".into(), Value::Null),
        ("clip_unknown".into(), Value::Null),
        ("visible".into(), Value::Null),
        ("styles".into(), Value::Dict(vec![])),
        ("style_unknown".into(), Value::List(vec![])),
        ("scroll".into(), Value::Null),
    ]);
    for (k, v) in extra {
        row.insert(&k, v);
    }
    row
}

/// What a caller asked to measure: a ref, a role and name LOCATOR (resolved through `locators.resolve` into a scratch table, so no ref of the session is burnt), or a CSS selector.
#[derive(Clone, Debug, PartialEq)]
pub enum Target {
    Ref(String),
    Locator(Value),
    Selector(String),
}

/// `measure.NTH_MAX`.
pub const NTH_MAX: i64 = 9999;
/// `measure.NAME_MAX`.
pub const NAME_MAX: usize = 1000;

/// `measure.check_nth(nth)`: `Ok(None)`, `Ok(Some(n))` or the reason.
pub fn check_nth(nth: Option<&Value>) -> Result<Option<i64>, String> {
    let bad = || format!("nth must be a whole number from 0 to {NTH_MAX}");
    match nth {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Int(n)) if (0..=NTH_MAX).contains(n) => Ok(Some(*n)),
        Some(Value::Float(f)) if f.is_finite() && *f == f.trunc() && (0.0..=NTH_MAX as f64).contains(f) => Ok(Some(*f as i64)),
        Some(_) => Err(bad()),
    }
}

/// `measure.check_styles`: the computed-style names asked for, or the reason.
///
/// # Errors
/// The sentence of the first name that is not a property name, or the count past the cap.
pub fn check_styles(styles: &[String]) -> Result<Vec<String>, String> {
    if styles.len() > STYLES_MAX {
        return Err(format!("at most {STYLES_MAX} style names per call (got {})", styles.len()));
    }
    let mut out: Vec<String> = Vec::new();
    for name in styles {
        // `^[a-z-]+$`: `$` also matches before one final newline
        let body = name.strip_suffix('\n').unwrap_or(name);
        let pattern = !body.is_empty() && body.chars().all(|c| c.is_ascii_lowercase() || c == '-');
        if name.is_empty() || pystr::len(name) > STYLE_NAME_MAX || !pattern {
            return Err(format!(
                "style name {} is not a property name: lower-case letters and hyphens only, up to {STYLE_NAME_MAX} characters (e.g. font-size, --brand-color)",
                iris_verdict::text::printable(&iris_session::pyprint::encode_real(name), Some(40)).as_str()
            ));
        }
        if !out.contains(name) {
            out.push(name.clone());
        }
    }
    Ok(out)
}

/// `measure.REF_PATTERN`: `^[A-Za-z0-9][A-Za-z0-9_.-]{0,39}$` (and `$` before one final newline).
fn ref_pattern(token: &str) -> bool {
    let body = token.strip_suffix('\n').unwrap_or(token);
    let mut chars = body.chars();
    let Some(first) = chars.next() else { return false };
    first.is_ascii_alphanumeric() && body.chars().count() <= 40 && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// `measure.targets_from(refs=, selectors=)`: the caller's flags as the one list `read` takes, in the order refs then selectors.
///
/// # Errors
/// The reason a flag cannot be a target.
pub fn targets_from(refs: &[String], selectors: &[String]) -> Result<Vec<Target>, String> {
    targets_from_flags(refs, selectors, None, None, None)
}

/// `measure.targets_from(refs=, selectors=, role=, name=, nth=)`: the same list with the locator a `--role`, `--name` or `--nth` names, in the order refs, locator, selectors.
/// `nth` without a role or a name is a refusal (it would be a target that names nothing).
pub fn targets_from_flags(refs: &[String], selectors: &[String], role: Option<&str>, name: Option<&str>, nth: Option<&Value>) -> Result<Vec<Target>, String> {
    for (key, count) in [("ref", refs.len()), ("selector", selectors.len())] {
        if count > MAX_TARGETS {
            return Err(format!("at most {MAX_TARGETS} {key}s per call (got {count})"));
        }
    }
    let mut out = Vec::new();
    for token in refs {
        if !ref_pattern(token) {
            return Err(format!("a ref is a short token from iris observe (e.g. e7), not {}", iris_verdict::text::printable(token, Some(40)).as_str()));
        }
        out.push(Target::Ref(token.clone()));
    }
    if role.is_some() || name.is_some() || nth.is_some_and(|n| !matches!(n, Value::Null)) {
        if role.is_none() && name.is_none() {
            return Err("nth needs a role or a name to count among".to_string());
        }
        if role.is_some_and(|r| pystr::len(r) > 64 || r.contains('\0')) {
            return Err("role must be text of up to 64 characters".to_string());
        }
        if name.is_some_and(|n| pystr::len(n) > NAME_MAX || n.contains('\0')) {
            return Err(format!("name must be text of up to {NAME_MAX} characters"));
        }
        let index = check_nth(nth)?;
        out.push(Target::Locator(crate::locators::locator(&role.map_or(Value::Null, sv), &name.map_or(Value::Null, sv), index, None)));
    }
    for sel in selectors {
        if sel.chars().all(pystr::is_space) || sel.contains('\0') {
            return Err("a selector must be non-empty text".to_string());
        }
        if pystr::len(sel) > SELECTOR_MAX {
            return Err(format!("a selector is at most {SELECTOR_MAX} characters"));
        }
        out.push(Target::Selector(sel.clone()));
    }
    if out.is_empty() {
        return Err("name at least one target: a ref, a role/name locator or a CSS selector".to_string());
    }
    if out.len() > MAX_TARGETS {
        return Err(format!("at most {MAX_TARGETS} targets per call (got {})", out.len()));
    }
    Ok(out)
}

/// `measure.check_size`: `None`, or the reason a request is too large to answer within the budget (`refused:too-large`).
#[must_use]
pub fn check_size(targets: &[Target], styles: &[String]) -> Option<String> {
    let entries = ENTRY_LIMIT.min(targets.iter().map(|t| if matches!(t, Target::Selector(_)) { MATCH_LIMIT } else { 1 }).sum());
    let per_entry = ENTRY_UNITS + styles.len() * STYLE_UNITS;
    let units = entries * per_entry;
    if units <= REQUEST_UNITS_MAX {
        return None;
    }
    Some(format!(
        "this request can produce up to {entries} entries (a selector counts as up to {MATCH_LIMIT}) of {per_entry} units each ({ENTRY_UNITS} plus {STYLE_UNITS} per style name), {units} units against a limit of {REQUEST_UNITS_MAX} (about {RESULT_CHARS} characters of answer, under the 40000 the MCP guard allows). Ask for fewer targets or fewer styles, or split the call"
    ))
}

/// `measure._describe_target`: the target as an entry names it, selector escaped and bounded.
fn describe_target(spec: &Target, index: Option<usize>) -> Value {
    let mut out = match spec {
        Target::Ref(t) => vec![("ref".to_string(), sv(t))],
        Target::Locator(loc) => {
            let name = match loc.get("name") {
                Some(Value::Str(n)) => Value::Str(iris_verdict::text::printable(n, Some(iris_verdict::text::FILE_LIMIT)).into_string()),
                _ => Value::Null,
            };
            vec![("locator".to_string(), Value::Dict(vec![("role".into(), loc.get("role").cloned().unwrap_or(Value::Null)), ("name".into(), name), ("nth".into(), loc.get("nth").cloned().unwrap_or(Value::Null))]))]
        }
        Target::Selector(sel) => vec![("selector".to_string(), Value::Str(iris_verdict::text::printable(sel, Some(SELECTOR_MAX)).into_string()))],
    };
    if let Some(i) = index {
        out.push(("index".to_string(), Value::Int(i as i64)));
    }
    Value::Dict(out)
}

/// `_text.flat(str(exc), 160)`.
fn flat160(text: &str) -> String {
    iris_verdict::text::flat(text, Some(160), false).into_string()
}

/// `measure._is_bad_selector`: did the search throw the browser's own `SyntaxError` DOMException? `exceptionDetails.text` is Chrome's constant `Uncaught`
/// for every throw, so it can never say; the class and description of the thrown object do. The caller's selector is never echoed.
fn is_bad_selector(details: &Value) -> bool {
    let Some(thrown @ Value::Dict(_)) = details.get("exception") else { return false };
    let class = thrown.get("className").and_then(Value::as_str);
    matches!(class, Some("DOMException" | "SyntaxError")) && thrown.get("description").and_then(Value::as_str).is_some_and(|d| d.starts_with("SyntaxError"))
}

/// What a selector search came to: the nodes (a backend id each), whether the list was cut, or the `(state, reason)` it stopped at.
type Found = Result<(Vec<i64>, bool), (String, String)>;

/// `measure._selector_nodes`: the document and its open and closed shadow roots searched by the isolated world's own `querySelectorAll`.
fn selector_nodes(b: &Browser, page: &Page, selector: &str, closed: &closed::ClosedRoots) -> Result<Found, CdpError> {
    let end = std::time::Instant::now() + Duration::from_secs_f64(CALL_TIMEOUT);
    let left = || Deadline::after(end.saturating_duration_since(std::time::Instant::now()).max(Duration::from_millis(50)));
    // a world that cannot be had is a fault of THIS target (`WorldUnavailable` is a `BrowserError` outside the Python's own try)
    let frame = b.top_frame(&page.session, left())?;
    let world = b.world(&page.session, &frame, left())?;
    let mut arguments = vec![codec::dict(vec![("value", sv(selector))]), codec::dict(vec![("value", Value::Int(MATCH_LIMIT as i64))])];
    arguments.extend(closed.object_ids.iter().map(|o| codec::dict(vec![("objectId", sv(o))])));
    let params = codec::dict(vec![
        ("functionDeclaration", Value::Str(pagejs::measure_find_fn())),
        ("returnByValue", Value::Bool(false)),
        ("objectGroup", sv(FIND_GROUP)),
        ("arguments", Value::List(arguments)),
        ("executionContextId", Value::Int(world.context_id())),
    ]);
    let res = match b.call(Some(&page.session), "Runtime.callFunctionOn", params, secs(CALL_TIMEOUT)) {
        Ok(r) => r,
        Err(e) => return Ok(Err(("unverified:measure".to_string(), format!("iris could not search the page: {}", flat160(&crate::oneshot::py_message(&e)))))),
    };
    let release = || {
        let _ = b.call(Some(&page.session), "Runtime.releaseObjectGroup", codec::dict(vec![("objectGroup", sv(FIND_GROUP))]), secs(CALL_TIMEOUT));
    };
    if let Some(details) = res.get("exceptionDetails") {
        release();
        return Ok(Err(if is_bad_selector(details) {
            ("refused:selector".to_string(), "the selector is not valid CSS".to_string())
        } else {
            ("unverified:measure".to_string(), "the page search threw".to_string())
        }));
    }
    let Some(array) = res.get("result").and_then(|r| r.get("objectId")).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string) else {
        release();
        return Ok(Err(("unverified:measure".to_string(), "the search gave no list".to_string())));
    };
    let mut nodes: Vec<i64> = Vec::new();
    let read = (|| -> Result<(), CdpError> {
        let props = b.call(Some(&page.session), "Runtime.getProperties", codec::dict(vec![("objectId", sv(&array)), ("ownProperties", Value::Bool(true))]), secs(CALL_TIMEOUT))?;
        let Some(Value::List(props)) = props.get("result") else { return Ok(()) };
        for p in props {
            let digits = p.get("name").map(iris_script::pyrepr::str_of).is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()));
            if !matches!(p, Value::Dict(_)) || !digits {
                continue;
            }
            let Some(oid) = p.get("value").and_then(|v| v.get("objectId")).and_then(Value::as_str).filter(|s| !s.is_empty()) else { continue };
            let node = b.call(Some(&page.session), "DOM.describeNode", codec::dict(vec![("objectId", sv(oid))]), secs(CALL_TIMEOUT))?;
            if let Some(Value::Int(id)) = node.get("node").and_then(|n| n.get("backendNodeId")) {
                nodes.push(*id);
            }
        }
        Ok(())
    })();
    release();
    if let Err(e) = read {
        return Ok(Err(("unverified:measure".to_string(), format!("iris could not read the matches: {}", flat160(&crate::oneshot::py_message(&e))))));
    }
    let truncated = nodes.len() > MATCH_LIMIT;
    nodes.truncate(MATCH_LIMIT);
    Ok(Ok((nodes, truncated)))
}

/// `measure._node_entry`: measure one node and make its entry.
fn node_entry(b: &Browser, page: &Page, spec: &Target, index: Option<usize>, backend: i64, frame: Option<&str>, styles: &[String], ctx: &Context) -> Value {
    let target = describe_target(spec, index);
    match measure_node(b, page, backend, frame, styles, ctx) {
        Err(Stop::Fault(why)) => entry(target, "unverified:measure", Some(&format!("iris could not measure it: {}", flat160(&why))), vec![]),
        Err(Stop::Reason(why)) => entry(target, "unverified:measure", Some(&why), vec![]),
        Ok(read) => {
            let Value::Dict(row) = read.row else { return entry(target, MEASURED, None, vec![]) };
            entry(target, MEASURED, read.rect_reason.as_deref(), row)
        }
    }
}

/// `measure._one_ref`: a ref of the table the call was given, re-read before it is believed. In a one-shot the table is empty, so every ref is one iris never issued.
fn one_ref(b: &Browser, page: &Page, refs: &crate::observe::RefTable, spec: &Target, token: &str, styles: &[String], ctx: &Context) -> Vec<Value> {
    let target = describe_target(spec, None);
    let got = crate::observe::resolve(b, page, refs, token, CALL_TIMEOUT);
    if got.get("state").and_then(Value::as_str) != Some("current") {
        let reason = got.get("reason").and_then(Value::as_str).unwrap_or("").to_string();
        return vec![entry(target, "unverified:stale-ref", Some(&reason), vec![])];
    }
    let r = got.get("ref");
    let backend = match r.and_then(|r| r.get("backend_node_id")) {
        Some(Value::Int(n)) => *n,
        _ => return vec![entry(target, "unverified:measure", Some("the ref carries no node"), vec![])],
    };
    // a ref in a frame names it; one in the top document does not
    let frame = r.and_then(|r| r.get("frame")).and_then(Value::as_str).map(str::to_string);
    vec![node_entry(b, page, spec, None, backend, frame.as_deref(), styles, ctx)]
}

/// `measure._one_locator`: a role and name resolved through `locators.resolve` into a SCRATCH table, as `assertions.check` does, so no ref of the session is burnt. A `fail:locator` over an
/// incomplete listing is `unverified:locator` (iris could not see everything, so it cannot say the node is absent).
fn one_locator(b: &Browser, page: &Page, refs: &mut crate::observe::RefTable, spec: &Target, styles: &[String], ctx: &Context, settle: f64) -> Vec<Value> {
    let Target::Locator(loc) = spec else { return vec![] };
    let target = describe_target(spec, None);
    let mut scratch = crate::observe::RefTable::new(crate::observe::KEEP_GENERATIONS, false);
    let out = crate::locators::resolve(b, page, &mut scratch, loc, crate::observe::DEFAULT_BUDGET, settle, true, false, None, None);
    refs.carry_change_from(&scratch);
    if out.get("state").and_then(Value::as_str) != Some("located") {
        let mut state = out.get("state").and_then(Value::as_str).unwrap_or("").to_string();
        if state == "fail:locator" && out.get("complete") == Some(&Value::Bool(false)) {
            state = "unverified:locator".to_string();
        }
        let reason = out.get("reason").and_then(Value::as_str).unwrap_or("").to_string();
        return vec![entry(target, &state, Some(&reason), vec![])];
    }
    let r = out.get("ref");
    let backend = match r.and_then(|r| r.get("backend_node_id")) {
        Some(Value::Int(n)) => *n,
        _ => return vec![entry(target, "unverified:measure", Some("the located row carries no node"), vec![])],
    };
    let frame = match r.and_then(|r| r.get("frame")) {
        Some(Value::Str(f)) if !f.is_empty() => Some(f.clone()),
        Some(Value::Dict(d)) => d.iter().find(|(k, _)| k == "id").and_then(|(_, v)| v.as_str()).filter(|f| !f.is_empty()).map(str::to_string),
        _ => None,
    };
    vec![node_entry(b, page, spec, None, backend, frame.as_deref(), styles, ctx)]
}

/// `measure._one_selector`.
fn one_selector(b: &Browser, page: &Page, spec: &Target, selector: &str, styles: &[String], ctx: &Context, closed: &closed::ClosedRoots) -> Result<Vec<Value>, CdpError> {
    let target = describe_target(spec, None);
    let (nodes, truncated) = match selector_nodes(b, page, selector, closed)? {
        Err((state, reason)) => return Ok(vec![entry(target, &state, Some(&reason), vec![])]),
        Ok(found) => found,
    };
    if nodes.is_empty() {
        if !closed.readable() {
            let clause = closed::clause(Some(&closed.summary()));
            let clause = if clause.is_empty() { "a closed shadow root was unread".to_string() } else { clause };
            return Ok(vec![entry(target, "unverified:unread", Some(&format!("the selector matched nothing iris could read, and {clause}")), vec![])]);
        }
        return Ok(vec![entry(
            target,
            "fail:locator",
            Some("the selector matched nothing in the document or its shadow roots (a frame's own document is not searched: reach a target inside one by ref or locator)"),
            vec![],
        )]);
    }
    let mut rows: Vec<Value> = nodes.iter().enumerate().map(|(i, backend)| node_entry(b, page, spec, Some(i), *backend, None, styles, ctx)).collect();
    if truncated {
        if let Some(last) = rows.last_mut() {
            let was = last.get("reason").and_then(Value::as_str).filter(|r| !r.is_empty()).map(|r| format!("{r}; ")).unwrap_or_default();
            last.insert("reason", Value::Str(format!("{was}the selector matched more than {MATCH_LIMIT} elements and only the first {MATCH_LIMIT} are measured")));
        }
    }
    Ok(rows)
}

/// `measure._fit`: how many leading entries fit `RESULT_CHARS` (at least one: a single entry is far under it).
fn fit(rows: &[Value]) -> usize {
    let mut total = 0;
    for (i, row) in rows.iter().enumerate() {
        total += pagejs::dumps(row).chars().count();
        if total > RESULT_CHARS {
            return i.max(1);
        }
    }
    rows.len()
}

/// `measure._aggregate`: the top-level state: `measured` only when EVERY target was; else the first non-measured word. A result CUT at its entry or size
/// limit is never `measured`: the targets past the cut were not read.
fn aggregate(rows: &[Value], measured: usize, notes: &[String], cut: bool) -> (String, String) {
    if cut {
        let last = notes.last().map_or("", String::as_str);
        return ("unverified:measure".to_string(), format!("{} of the requested targets are in `measures` and the result was cut ({})", rows.len(), flat160(last)));
    }
    if !rows.is_empty() && measured == rows.len() {
        return (MEASURED.to_string(), format!("{measured} target(s) measured; this is a reading, not a verdict"));
    }
    if rows.is_empty() {
        return ("unverified:measure".to_string(), "nothing was measured".to_string());
    }
    let state_of = |r: &Value| r.get("state").and_then(Value::as_str).unwrap_or("").to_string();
    let first = rows.iter().find(|r| state_of(r) != MEASURED).unwrap_or(&rows[0]);
    let lead = rows.iter().find(|r| state_of(r).starts_with("fail:")).unwrap_or(first);
    let why = match lead.get("reason") {
        Some(Value::Str(s)) if !s.is_empty() => s.clone(),
        _ => state_of(lead),
    };
    (state_of(lead), format!("{measured} of {} target(s) measured; the rest are in `measures` (first: {})", rows.len(), flat160(&why)))
}

/// `measure.read(b, refs, targets, styles=, settle=)`: measure every target. Returns the `result` mapping; never fails on a page's account. `refs` is the
/// session's table (or a fresh one for a one-shot): a ref is only READ, and a locator resolves into a scratch table that ages the session's refs when it shows the page changed.
#[must_use]
pub fn read(b: &Browser, page: &Page, refs: &mut crate::observe::RefTable, targets: &[Target], styles: &[String], settle: f64, deadline: f64) -> Value {
    let began = std::time::Instant::now();
    let mut rows: Vec<Value> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let ctx = match context(b, page) {
        Ok(c) => c,
        Err(Stop::Fault(why) | Stop::Reason(why)) => return result("unverified:measure", &format!("iris could not read the page's viewport: {}", flat160(&why)), vec![]),
    };
    let view = ctx.view;
    let mut closed: Option<closed::ClosedRoots> = None;
    let mut closed_summary: Option<Value> = None;
    let mut cut = false;
    for (position, spec) in targets.iter().enumerate() {
        if began.elapsed().as_secs_f64() > deadline {
            rows.push(entry(describe_target(spec, None), "unverified:measure", Some("the call ran out of time before this target"), vec![]));
            continue;
        }
        let got: Result<Vec<Value>, CdpError> = match spec {
            Target::Ref(token) => Ok(one_ref(b, page, refs, spec, token, styles, &ctx)),
            Target::Locator(_) => Ok(one_locator(b, page, refs, spec, styles, &ctx, settle)),
            Target::Selector(sel) => {
                if closed.is_none() {
                    let found = closed::discover(b, page);
                    closed_summary = Some(found.summary());
                    closed = Some(found);
                }
                one_selector(b, page, spec, sel, styles, &ctx, closed.as_ref().expect("discovered above"))
            }
        };
        match got {
            Ok(more) => rows.extend(more),
            Err(e) => rows.push(entry(describe_target(spec, None), "unverified:measure", Some(&format!("iris could not measure it: {}", flat160(&crate::oneshot::py_message(&e)))), vec![])),
        }
        if rows.len() > ENTRY_LIMIT || (rows.len() == ENTRY_LIMIT && position + 1 < targets.len()) {
            notes.push(format!("the result stops at {ENTRY_LIMIT} entries"));
            rows.truncate(ENTRY_LIMIT);
            cut = true;
            break;
        }
        let kept = fit(&rows);
        if kept < rows.len() {
            notes.push(format!("the result stops at {kept} entries: the answer would pass its size budget of {RESULT_CHARS} characters. Ask for fewer targets or styles"));
            rows.truncate(kept);
            cut = true;
            break;
        }
    }
    if let Some(c) = closed.as_mut() {
        c.release(b, page);
        let clause = closed::clause(closed_summary.as_ref());
        if !clause.is_empty() {
            notes.push(format!("the page {clause}"));
        }
    }
    let measured = rows.iter().filter(|r| r.get("state").and_then(Value::as_str) == Some(MEASURED)).count();
    let (state, reason) = aggregate(&rows, measured, &notes, cut);
    let num = |v: f64| if v.is_finite() { r2(v) } else { r2(0.0) };
    result(
        &state,
        &reason,
        vec![
            ("viewport", Value::Dict(vec![("width".into(), r2(view.vw)), ("height".into(), r2(view.vh))])),
            ("dpr", if view.dpr.is_finite() { Value::Float(view.dpr) } else { Value::Null }),
            ("scroll", Value::Dict(vec![("x".into(), num(view.sx)), ("y".into(), num(view.sy))])),
            ("count", Value::Int(rows.len() as i64)),
            ("measured", Value::Int(measured as i64)),
            ("measures", Value::List(rows)),
            ("closed_roots", closed_summary.unwrap_or(Value::Null)),
            ("notes", Value::List(notes.iter().map(|n| sv(n)).collect())),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_is_pythons_not_a_multiply_and_a_round() {
        assert_eq!(py_round(2.675, 2), 2.67);
        assert_eq!(py_round(0.125, 2), 0.12);
        assert_eq!(py_round(0.375, 2), 0.38);
        assert_eq!(py_round(1234.5678, 2), 1234.57);
        assert_eq!(py_round(0.00004999, 4), 0.0);
    }

    #[test]
    fn a_zoom_is_the_ratio_of_the_two_pixel_ratios() {
        assert_eq!(zoom_ratio(Some(2.0), 2.0), Some(1.0));
        assert_eq!(zoom_ratio(Some(3.0), 2.0), Some(1.5));
        assert_eq!(zoom_ratio(None, 2.0), None);
        assert_eq!(zoom_ratio(Some(0.0), 2.0), None);
        assert_eq!(zoom_ratio(Some(1000.0), 1.0), None);
        assert_eq!(zoom_ratio(Some(1.0004), 1.0), Some(1.0));
    }

    #[test]
    fn a_box_meets_another_or_nothing() {
        assert_eq!(meet([0.0, 0.0, 10.0, 10.0], [5.0, 5.0, 20.0, 20.0]), Some([5.0, 5.0, 10.0, 10.0]));
        assert_eq!(meet([0.0, 0.0, 10.0, 10.0], [10.0, 0.0, 20.0, 10.0]), None);
    }
}
