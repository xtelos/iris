//! A picture an agent can aim at: a grid, and a labelled box on every ref (`iris/look.py`, P8-35).
//!
//! IRIS DRAWS AND THE AGENT READS. Nothing here returns a verdict or feeds one, and iris never claims to have understood the picture: it says where the boxes are
//! and what the grid means, and the reading is the caller's. THE DRAWING HAPPENS IN A SCRATCH TARGET, OVER THE PNG, never in the page under test: an overlay in the
//! page would change what iris just photographed. THE GRID IS IN CSS PIXELS OF THE LAYOUT VIEWPORT, the coordinate space `act --at` takes, so a number read off it
//! can be typed straight into `--at`.
//!
//! A node with no rect is DROPPED rather than drawn at the origin; a node in a FRAME is dropped and counted (its rect is relative to the frame's own document, so a box
//! drawn from it would sit somewhere the control is not); a box outside the capture is counted separately; every ref that got no box is named with its reason.
//!
//! `describe_at` (`look --at`) is the read-only twin of `act --at` (P8-36): the same reading (`pixel._AT_POINT`, shared with the act), no mouse moved.

use std::time::Duration;

use iris_cdp::{codec, Browser, CdpError, Deadline, Page};
use iris_verdict::numeric::finite_float;
use iris_verdict::Value;

use crate::{closed, emulation, pagejs, visual};

/// `look.GRID`: grid spacing in CSS pixels.
pub const GRID: i64 = 100;
/// `look.MAX_BOXES`: how many boxes to draw.
pub const MAX_BOXES: usize = 60;
/// `look.MIN_GRID` and `MAX_GRID`.
pub const MIN_GRID: i64 = 4;
pub const MAX_GRID: i64 = 4000;
/// `rects_for`'s per-node timeout and `look`'s default.
pub const TIMEOUT: f64 = 15.0;

/// `look.RESULT_KEYS`.
const RESULT_KEYS: [&str; 16] = ["state", "arm", "reason", "out", "url", "boxes", "drawn", "omitted", "counts", "observation", "grid", "dpr", "viewport", "legend", "blackhole", "isolation"];

fn sv(x: &str) -> Value {
    Value::Str(x.to_string())
}

/// `look.result`: the one shape every outcome has.
#[must_use]
pub fn result(state: &str, reason: &str, extra: Vec<(&str, Value)>) -> Value {
    let mut out = Value::Dict(RESULT_KEYS.iter().map(|k| ((*k).to_string(), Value::Null)).collect());
    for (k, v) in [("state", sv(state)), ("reason", sv(reason)), ("boxes", Value::List(vec![])), ("drawn", Value::Int(0)), ("omitted", Value::Int(0)), ("counts", Value::Dict(vec![])), ("grid", Value::Int(GRID))] {
        out.insert(k, v);
    }
    for (k, v) in extra {
        out.insert(k, v);
    }
    iris_verdict::arms::stamp(&mut out);
    out
}

/// What the overlay counts about the refs it was given.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub drawn: usize,
    pub capped: usize,
    pub in_a_frame: usize,
    pub outside_the_capture: usize,
    pub unmeasured: usize,
}

impl Counts {
    fn to_value(self) -> Value {
        let n = |v: usize| Value::Int(v as i64);
        Value::Dict(vec![
            ("capped".into(), n(self.capped)),
            ("drawn".into(), n(self.drawn)),
            ("in_a_frame".into(), n(self.in_a_frame)),
            ("outside_the_capture".into(), n(self.outside_the_capture)),
            ("unmeasured".into(), n(self.unmeasured)),
        ])
    }

    /// `look.omitted_of`: every ref that got NO box: the cap, a frame, outside the capture, unmeasured. `drawn + omitted` is every ref the caller handed in.
    #[must_use]
    pub fn omitted(self) -> usize {
        self.capped + self.in_a_frame + self.outside_the_capture + self.unmeasured
    }
}

/// `{backend_node_id: [x, y, w, h, vw, vh]}` for as many as could be read.
pub type Rects = Vec<(i64, Vec<Value>)>;

fn float_of(v: Option<&Value>) -> Option<f64> {
    v.and_then(finite_float).map(iris_verdict::numeric::Finite::get)
}

fn round1(x: f64) -> f64 {
    crate::measure::py_round(x, 1)
}

/// `look.boxes_for(nodes, rects, limit, shot)`: the boxes for the overlay and the counts. Pure. A node with no rect is DROPPED, a node in a frame is dropped and
/// COUNTED, a box outside the capture is counted separately.
#[must_use]
pub fn boxes_for(nodes: &[Value], rects: &Rects, limit: usize, shot: Option<(f64, f64)>) -> (Vec<Value>, Counts) {
    let mut boxes: Vec<Value> = Vec::new();
    let (mut framed, mut offscreen, mut unmeasured) = (0, 0, 0);
    for node in nodes {
        if node.get("frame").is_some_and(|f| crate::ax::truthy(Some(f))) {
            framed += 1;
            continue;
        }
        let backend = match node.get("backend_node_id") {
            Some(Value::Int(n)) => Some(*n),
            _ => None,
        };
        let rect = backend.and_then(|b| rects.iter().find(|(k, _)| *k == b)).map(|(_, r)| r);
        let Some(rect) = rect.filter(|r| !r.is_empty()) else {
            unmeasured += 1;
            continue;
        };
        let get = |i: usize| float_of(rect.get(i));
        let (Some(x), Some(y), Some(w), Some(h)) = (get(0), get(1), get(2), get(3)) else {
            unmeasured += 1;
            continue;
        };
        if !(w > 0.0 && h > 0.0) {
            unmeasured += 1;
            continue;
        }
        if let Some((vw, vh)) = shot.filter(|(vw, vh)| *vw != 0.0 && *vh != 0.0) {
            if x >= vw || y >= vh || x + w <= 0.0 || y + h <= 0.0 {
                offscreen += 1;
                continue;
            }
        }
        let reference = node.get("ref").cloned().unwrap_or(Value::Null);
        let label = match &reference {
            Value::Str(s) if !s.is_empty() => reference.clone(),
            _ => sv("?"),
        };
        boxes.push(Value::Dict(vec![
            ("ref".into(), reference),
            ("label".into(), label),
            ("role".into(), node.get("role").cloned().unwrap_or(Value::Null)),
            ("name".into(), node.get("name").cloned().unwrap_or(Value::Null)),
            ("x".into(), Value::Float(round1(x))),
            ("y".into(), Value::Float(round1(y))),
            ("w".into(), Value::Float(round1(w))),
            ("h".into(), Value::Float(round1(h))),
            ("centre".into(), Value::List(vec![Value::Int((x + w / 2.0) as i64), Value::Int((y + h / 2.0) as i64)])),
        ]));
    }
    let drawn = boxes.len().min(limit);
    let capped = boxes.len().saturating_sub(limit);
    boxes.truncate(limit);
    (boxes, Counts { drawn, capped, in_a_frame: framed, outside_the_capture: offscreen, unmeasured })
}

/// `look.legend`: the sentence that goes with the picture. Never a verdict. EVERY REF THAT DID NOT GET A BOX IS NAMED, with the reason.
#[must_use]
pub fn legend(counts: Counts, grid: i64, observation: Option<&str>) -> String {
    let mut bits = vec![format!("{} ref(s) boxed", counts.drawn)];
    if counts.capped > 0 {
        bits.push(format!("{} more not drawn (the overlay caps at {MAX_BOXES}, and a picture nobody can read is worse than a shorter one)", counts.capped));
    }
    if counts.in_a_frame > 0 {
        bits.push(format!(
            "{} ref(s) live inside a frame and iris CANNOT place them in this picture: their rects are relative to the frame's own document, so a box drawn from one would sit somewhere the control is not",
            counts.in_a_frame
        ));
    }
    if counts.outside_the_capture > 0 {
        bits.push(format!("{} ref(s) are outside the captured viewport, so they have no box here; scroll and look again", counts.outside_the_capture));
    }
    if counts.unmeasured > 0 {
        bits.push(format!("{} ref(s) could not be measured at all", counts.unmeasured));
    }
    if let Some(o) = observation.filter(|o| !o.is_empty() && *o != "observed") {
        bits.push(format!("the observation behind these refs was {}, so the LISTING itself may be short of what is on the page", iris_verdict::pystr::str_repr(o)));
    }
    bits.push(format!("grid every {grid}px in CSS pixels of the layout viewport, which is the space `act --at x,y` takes"));
    bits.push("iris drew this and has NOT read it: the boxes say where the refs are, and what the picture means is yours".to_string());
    bits.join("; ")
}

/// `actions._on_element(b, backend, fn, timeout)`: a function run with `this` bound to the node, resolved INTO iris's isolated world (top frame), its JSON answer.
fn on_element(b: &Browser, page: &Page, backend: i64, function: &str, timeout: f64) -> Result<Value, CdpError> {
    let end = std::time::Instant::now() + Duration::from_secs_f64(timeout.max(0.0));
    let left = || Deadline::after(end.saturating_duration_since(std::time::Instant::now()).max(Duration::from_millis(50)));
    let frame = b.top_frame(&page.session, left())?;
    let world = b.world(&page.session, &frame, left())?;
    let node = b.call(Some(&page.session), "DOM.resolveNode", codec::dict(vec![("backendNodeId", Value::Int(backend)), ("executionContextId", Value::Int(world.context_id()))]), left())?;
    let Some(object_id) = node.get("object").and_then(|o| o.get("objectId")).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string) else {
        return Err(CdpError::Refused(format!("no live object for backendNodeId {backend}")));
    };
    let res = b.call(
        Some(&page.session),
        "Runtime.callFunctionOn",
        codec::dict(vec![("objectId", sv(&object_id)), ("functionDeclaration", sv(function)), ("returnByValue", Value::Bool(true))]),
        left(),
    );
    let _ = b.call(Some(&page.session), "Runtime.releaseObject", codec::dict(vec![("objectId", sv(&object_id))]), left());
    let res = res?;
    if res.get("exceptionDetails").is_some() {
        return Err(CdpError::Refused("reading the element threw".to_string()));
    }
    match res.get("result").and_then(|r| r.get("value")) {
        Some(Value::Str(raw)) => iris_state::json::loads_probe(raw.as_bytes()).map_err(|_| CdpError::Refused("the page returned an unreadable state".to_string())),
        _ => Err(CdpError::Refused("the page returned an unreadable state".to_string())),
    }
}

/// `look.rects_for(b, nodes)`: `{backend_node_id: [x, y, w, h, vw, vh]}` for as many as can be read. ONE `Runtime.callFunctionOn` per node, which is N round trips and
/// the honest cost: a page-wide sweep would return the DOM's idea of what is actionable rather than the ACCESSIBILITY TREE's, which is the set the refs came from.
/// A node iris cannot measure is ABSENT rather than zero.
#[must_use]
pub fn rects_for(b: &Browser, page: &Page, nodes: &[Value], timeout: f64) -> Rects {
    let mut out: Rects = Vec::new();
    for node in nodes {
        let Some(Value::Int(backend)) = node.get("backend_node_id") else { continue };
        if let Ok(Value::List(rect)) = on_element(b, page, *backend, pagejs::look_rects(), timeout) {
            if rect.len() >= 6 {
                match out.iter_mut().find(|(k, _)| k == backend) {
                    Some(slot) => slot.1 = rect,
                    None => out.push((*backend, rect)),
                }
            }
        }
    }
    out
}

/// `look.draw(b, png, boxes, grid, timeout, scale)`: the capture with the overlay on it, base64, or `None`. IN A SCRATCH TARGET, OVER THE PNG. `scale` IS THE DEVICE
/// PIXEL RATIO AND IT IS NOT OPTIONAL: boxes and the grid are in CSS pixels and the capture is CSS pixels TIMES the ratio.
#[must_use]
pub fn draw(b: &Browser, png: &[u8], boxes: &[Value], grid: i64, timeout: f64, scale: f64) -> Option<String> {
    if png.is_empty() {
        return None;
    }
    let ratio = if scale.is_finite() && scale > 0.0 { scale } else { 1.0 };
    let scratch = visual::Scratch::open(b, timeout).ok()?;
    let expression = pagejs::look_draw(&visual::data_url(png), &Value::List(boxes.to_vec()), grid, ratio);
    match scratch.evaluate(&expression) {
        Ok(Value::Str(s)) => Some(s),
        _ => None,
    }
}

/// `look._scale(b, timeout, png)`: `(device scale, [vw, vh])`, or `(None, None)` when the viewport could not be read. THE SCALE IS NOT THE PAGE'S WORD (T-12): it
/// is the capture's width over the window iris set, so a page that redefines `devicePixelRatio` cannot move a box. The viewport is read from the page IN IRIS'S
/// ISOLATED WORLD.
fn scale(b: &Browser, page: &Page, timeout: f64, png: &[u8]) -> (Option<f64>, Option<Vec<Value>>) {
    match closed::probe_top(b, page, pagejs::look_scale(), timeout) {
        Ok(Value::List(got)) if got.len() == 2 => (emulation::scale_of(b, page, Some(png)), Some(got)),
        _ => (None, None),
    }
}

/// `look._sane_grid`: a grid iris can actually draw. A negative or zero step never terminates the draw loop.
fn sane_grid(grid: i64) -> bool {
    (MIN_GRID..=MAX_GRID).contains(&grid)
}

/// The refusal of a grid iris cannot draw (`look.look`'s first check), `grid` being the integer as the caller wrote it: an `Int`, or the `BigInt` of one past 64 bits, which the Python's
/// unbounded integer prints back digit for digit (P8-48c stage 4).
#[must_use]
pub fn refused_grid(grid: &Value, url: Option<&str>) -> Value {
    result(
        "unverified:no-target",
        &format!(
            "a grid of {} is not one iris can draw: it has to be a whole number of CSS pixels between {MIN_GRID} and {MAX_GRID}. A negative or zero step never terminates the draw loop.",
            iris_script::pyrepr::str_of(grid)
        ),
        vec![("url", url.map_or(Value::Null, sv)), ("grid", grid.clone())],
    )
}

/// `look.look(b, nodes, png, url, grid, limit, timeout, observation, rects)`: compose the overlay. Every outcome is a named state: `looked` (a picture was
/// composed) or `unverified:look` (iris could not draw one, which is never a claim about the page).
#[must_use]
pub fn look(b: &Browser, page: &Page, nodes: &[Value], png: &[u8], url: Option<&str>, grid: i64, observation: Option<&str>, rects: &Rects) -> Value {
    let url_v = url.map_or(Value::Null, sv);
    if !sane_grid(grid) {
        // REFUSED BEFORE A BROWSER IS DRIVEN: a value iris cannot read does not become readable by driving a browser first
        return refused_grid(&Value::Int(grid), url);
    }
    let (dpr, viewport) = scale(b, page, TIMEOUT, png);
    let shot = viewport.as_ref().and_then(|v| Some((float_of(v.first())?, float_of(v.get(1))?)));
    let (boxes, counts) = boxes_for(nodes, rects, MAX_BOXES, shot);
    let text = legend(counts, grid, observation);
    let composed = draw(b, png, &boxes, grid, TIMEOUT.max(30.0), dpr.unwrap_or(1.0));
    let observation_v = observation.map_or(Value::Null, sv);
    let dpr_v = dpr.map_or(Value::Null, Value::Float);
    let viewport_v = viewport.map_or(Value::Null, Value::List);
    match composed {
        None => result(
            "unverified:look",
            "iris could not compose the overlay, so there is no picture to look at. That says nothing about the page.",
            vec![
                ("url", url_v),
                ("boxes", Value::List(boxes)),
                ("drawn", Value::Int(counts.drawn as i64)),
                ("omitted", Value::Int(counts.omitted() as i64)),
                ("counts", counts.to_value()),
                ("observation", observation_v),
                ("grid", Value::Int(grid)),
                ("dpr", dpr_v),
                ("viewport", viewport_v),
            ],
        ),
        Some(out) => result(
            "looked",
            &text,
            vec![
                ("url", url_v),
                ("boxes", Value::List(boxes)),
                ("drawn", Value::Int(counts.drawn as i64)),
                ("omitted", Value::Int(counts.omitted() as i64)),
                ("counts", counts.to_value()),
                ("observation", observation_v),
                ("grid", Value::Int(grid)),
                ("dpr", dpr_v),
                ("viewport", viewport_v),
                ("legend", sv(&text)),
                ("out", Value::Str(out)),
            ],
        ),
    }
}


/// `look._SCALE_WHY`.
const SCALE_WHY: &str = "iris could not read the page scale this device shows the page at, so it cannot say where a CSS pixel falls in the picture and drew nothing. That is not a claim about the page.";

/// `look.describe_at(b, x, y, timeout)`: what sits under a point. DISPATCHES NOTHING. Never raises. The read-only twin of `act --at`, and the reason it is separate rather than a flag:
/// a tool that changes anything claims nothing, and the inverse is worth having too. `describe --at` moves no mouse, so the page it reports is the page as it was, which `act --at`
/// measurably cannot promise (iris's own `mouseMoved` can reveal an overlay, which is why that path reads the point twice).
#[must_use]
pub fn describe_at(b: &Browser, page: &Page, x: &Value, y: &Value, timeout: f64) -> Value {
    use crate::act::pixel::{describe, point, point_text};
    let Some(at) = point(x, y) else {
        return result(
            "unverified:no-target",
            &format!("iris could not read ({}, {}) as a point on the screen; both have to be finite numbers", iris_script::pyrepr::repr_or_big(x), iris_script::pyrepr::repr_or_big(y)),
            vec![],
        );
    };
    // the point as the Python's unbounded integers print it (`at` itself saturates at the 64-bit bounds, far past any viewport)
    let (tx, ty) = point_text(x, y).unwrap_or_else(|| (at.0.to_string(), at.1.to_string()));
    let js = pagejs::pixel_at_point(at.0, at.1);
    let Some(expression) = emulation::picture_js(b, page, &js).ok().flatten() else {
        emulation::skip(b, "describe", SCALE_WHY);
        return result("unverified:device", SCALE_WHY, vec![]);
    };
    // the conformance seam of the forced `look.py` edit (`expression + ")"`): a script Chrome cannot parse, so no reading comes back
    let expression = if crate::seam::look_probe_unparseable() { format!("{expression})") } else { expression };
    let reading = match closed::probe_top(b, page, &expression, timeout) {
        Ok(Value::Str(raw)) => iris_state::json::loads_probe(raw.as_bytes()).ok(),
        _ => None,
    };
    let Some(reading) = reading.filter(|r| matches!(r, Value::Dict(_))) else {
        return result("unverified:look", &format!("iris could not look at ({tx}, {ty})"), vec![]);
    };
    let Some(scale) = emulation::scale_of(b, page, None) else {
        emulation::skip(b, "describe", SCALE_WHY);
        return result("unverified:device", SCALE_WHY, vec![]);
    };
    let (vw, vh) = (reading.get("vw").cloned().unwrap_or(Value::Null), reading.get("vh").cloned().unwrap_or(Value::Null));
    if !reading.get("hit").is_some_and(crate::act::truthy) {
        let inside = matches!((&vw, &vh), (Value::Int(w), Value::Int(h)) if (0..*w).contains(&at.0) && (0..*h).contains(&at.1));
        let reason = if inside {
            format!("nothing is under ({tx}, {ty}) on this page")
        } else {
            format!("({tx}, {ty}) is outside the {}x{} viewport", iris_script::pyrepr::str_of(&vw), iris_script::pyrepr::str_of(&vh))
        };
        return result(if inside { "unverified:no-target" } else { "unverified:offscreen" }, &reason, vec![("viewport", Value::List(vec![vw, vh])), ("dpr", Value::Float(scale))]);
    }
    let under = describe(&reading);
    result(
        "looked",
        &under,
        vec![
            (
                "boxes",
                Value::List(vec![Value::Dict(vec![
                    ("x".to_string(), Value::Int(at.0)),
                    ("y".to_string(), Value::Int(at.1)),
                    ("under".to_string(), sv(&under)),
                    ("addressable".to_string(), Value::Bool(reading.get("addressable").is_some_and(crate::act::truthy))),
                    ("frame".to_string(), Value::Bool(reading.get("frame").is_some_and(crate::act::truthy))),
                ])]),
            ),
            ("drawn", Value::Int(1)),
            ("viewport", Value::List(vec![vw, vh])),
            ("dpr", Value::Float(scale)),
        ],
    )
}

/// `cli._parse_point(text)`: `"640,320"` to `(640, 320)`, or the usable sentence. PARSED BEFORE ANYTHING IS DISPATCHED.
pub fn parse_point(text: &str) -> Result<(i64, i64), String> {
    let parts: Vec<&str> = text.split(',').map(|p| p.trim_matches(iris_verdict::pystr::is_space)).collect();
    if parts.len() != 2 {
        return Err(format!("--at takes x,y in CSS pixels, e.g. 640,320; got {}", iris_verdict::pystr::str_repr(text)));
    }
    let mut out = [0i64; 2];
    for (i, part) in parts.iter().enumerate() {
        out[i] = crate::act::pacing_int(part).ok_or_else(|| format!("--at takes whole numbers of CSS pixels, got {}", iris_verdict::pystr::str_repr(part)))?;
    }
    Ok((out[0], out[1]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(reference: &str, backend: i64, frame: Option<&str>) -> Value {
        Value::Dict(vec![
            ("ref".into(), sv(reference)),
            ("backend_node_id".into(), Value::Int(backend)),
            ("role".into(), sv("button")),
            ("name".into(), sv("Save")),
            ("frame".into(), frame.map_or(Value::Null, sv)),
        ])
    }

    fn rect(v: [f64; 4]) -> Vec<Value> {
        v.iter().map(|x| Value::Float(*x)).chain([Value::Int(1280), Value::Int(800)]).collect()
    }

    #[test]
    fn a_framed_ref_a_missing_rect_an_empty_box_and_an_offscreen_one_are_each_counted_and_never_drawn() {
        let nodes = vec![node("e1", 1, None), node("e2", 2, Some("f")), node("e3", 3, None), node("e4", 4, None), node("e5", 5, None), node("e6", 6, None)];
        let rects: Rects = vec![(1, rect([8.0, 80.84, 48.0, 21.0])), (3, rect([0.0, 0.0, 0.0, 10.0])), (4, rect([5000.0, 10.0, 20.0, 20.0])), (5, rect([10.0, 900.0, 20.0, 20.0]))];
        let (boxes, counts) = boxes_for(&nodes, &rects, MAX_BOXES, Some((1280.0, 800.0)));
        assert_eq!(counts, Counts { drawn: 1, capped: 0, in_a_frame: 1, outside_the_capture: 2, unmeasured: 2 });
        assert_eq!(counts.omitted(), 5, "drawn plus omitted is every ref handed in");
        let Value::Dict(b) = &boxes[0] else { panic!() };
        assert_eq!(b.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(), ["ref", "label", "role", "name", "x", "y", "w", "h", "centre"]);
        assert_eq!(boxes[0].get("y"), Some(&Value::Float(80.8)));
        assert_eq!(boxes[0].get("centre"), Some(&Value::List(vec![Value::Int(32), Value::Int(91)])));
    }

    #[test]
    fn the_cap_is_counted_and_a_legend_names_every_part() {
        let nodes: Vec<Value> = (0..65).map(|i| node(&format!("e{i}"), i, None)).collect();
        let rects: Rects = (0..65).map(|i| (i, rect([1.0, 1.0, 5.0, 5.0]))).collect();
        let (boxes, counts) = boxes_for(&nodes, &rects, MAX_BOXES, None);
        assert_eq!((boxes.len(), counts.drawn, counts.capped), (60, 60, 5));
        let said = legend(counts, 100, Some("observed-partial"));
        assert_eq!(
            said,
            "60 ref(s) boxed; 5 more not drawn (the overlay caps at 60, and a picture nobody can read is worse than a shorter one); the observation behind these refs was 'observed-partial', so the LISTING itself may be short of what is on the page; grid every 100px in CSS pixels of the layout viewport, which is the space `act --at x,y` takes; iris drew this and has NOT read it: the boxes say where the refs are, and what the picture means is yours"
        );
        assert!(!legend(counts, 100, Some("observed")).contains("the observation behind"));
    }

    #[test]
    fn a_grid_a_caller_chose_is_drawn_only_between_four_and_four_thousand() {
        for (g, ok) in [(-50, false), (0, false), (3, false), (4, true), (100, true), (4000, true), (4001, false)] {
            assert_eq!(sane_grid(g), ok, "{g}");
        }
    }

    #[test]
    fn the_draw_script_is_filled_by_name() {
        let js = pagejs::look_draw("data:image/png;base64,AA==", &Value::List(vec![]), 40, 1.0);
        assert!(js.contains("var boxes = [], step = 40, scale = 1.000000;"));
        assert!(js.contains("img.src = \"data:image/png;base64,AA==\";"));
        assert!(!js.contains("%("));
    }
}
