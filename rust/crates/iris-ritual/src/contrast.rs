//! Text nobody can read, judged against somebody else's threshold (`iris/contrast.py`, P8-29).
//!
//! THE THRESHOLD IS NOT IRIS'S, AND THAT IS THE ENTIRE DEFENCE OF THIS ARM: WCAG 2.2 SC 1.4.3, 4.5:1 for normal text and 3:1 for large text
//! (18pt, or 14pt bold), cited in every reason. It is measured against what is PAINTED, never against a declared `background-color`: the
//! backdrop comes out of the CAPTURE (the modal colour of the pixels behind the text, read by Chrome in a scratch `about:blank` target over the
//! PNG bytes), and what iris cannot measure it says it did not (`unmeasured`, a backdrop that is not flat, text under a partly transparent
//! ancestor, text outside the capture, a colour the pixels do not show, a clip it cannot reduce to a box, a node that moved while it was
//! photographed): never a pass, never a guess.
//!
//! THE WITNESS ONLY EVER WITHHOLDS A PASS: a claim that already fails the bar is a fail whatever the pixels paint, and a claim that passes
//! while the ink falls short of it is measured from the pixels where the ink is solid and is `unmeasured` otherwise ([`judge_node`]).
//!
//! The harvest (a walk of the page's text nodes, in iris's isolated world) is taken just before the capture and just after it, node to node, and
//! a node that is not in the same place on both sides is refused ([`bracket`]). Frames are the survey's (P8-30): a top-document reading.

use std::collections::HashMap;

use iris_cdp::{Browser, Page};
use iris_script::pyrepr;
use iris_verdict::{pystr, text, Value};

use crate::readings::{count, num, probe_json, ptxt, thousands};
use crate::visual::{self, Scratch};
use crate::{ax, pagejs};

pub const NORMAL_MINIMUM: f64 = 4.5;
pub const LARGE_MINIMUM: f64 = 3.0;
pub const LARGE_PX: f64 = 24.0;
pub const LARGE_BOLD_PX: f64 = 18.66;
pub const BOLD_WEIGHT: i64 = 700;
pub const STANDARD: &str = "WCAG 2.2 SC 1.4.3 (Contrast Minimum)";
pub const FLAT_BACKDROP_FRACTION: f64 = 0.5;
pub const MAX_NAMED: usize = 4;
pub const COLOUR_NAMED_LIMIT: usize = 80;
pub const SCAN_LIMIT: i64 = 600;
pub const PIXEL_TOLERANCE: i64 = 12;
pub const PIXEL_ALPHA_SOLID: f64 = 0.9;
pub const INK_MIN: i64 = 3;
pub const MOVED_TOLERANCE: f64 = 1.0;

fn clip_why(kind: &str) -> Option<&'static str> {
    match kind {
        "clip-path" => Some("an ancestor clips this text with a clip-path that is not an inset(), so which part of it is painted is not known to iris"),
        "clip" => Some("an ancestor clips this text with a legacy `clip` rectangle iris does not intersect, so which part of it is painted is not known"),
        "rotated" => Some("a rotated or skewed ancestor clips this text, so the painted area is not an axis-aligned box iris can intersect"),
        "svg" => Some("an SVG viewport that iris cannot intersect (a nested <svg>, or a clipping SVG element other than the outermost one) clips this text"),
        _ => None,
    }
}

/// `minimum_for(size, weight)`: the bar that applies to text of this size and weight.
#[must_use]
pub fn minimum_for(size: Option<&Value>, weight: Option<&Value>) -> f64 {
    let size = match size {
        Some(Value::Int(n)) => *n as f64,
        Some(Value::Float(f)) => *f,
        Some(Value::Str(s)) => match pystr::float_from_str(s) {
            Some(f) => f,
            None => return NORMAL_MINIMUM,
        },
        _ => return NORMAL_MINIMUM,
    };
    let weight = match weight {
        Some(Value::Int(n)) => *n,
        Some(Value::Float(f)) => *f as i64,
        Some(Value::Str(s)) => match s.trim().parse::<i64>() {
            Ok(n) => n,
            Err(_) => return NORMAL_MINIMUM,
        },
        _ => return NORMAL_MINIMUM,
    };
    if size >= LARGE_PX || (weight >= BOLD_WEIGHT && size >= LARGE_BOLD_PX) { LARGE_MINIMUM } else { NORMAL_MINIMUM }
}

/// `_rgb(css)`: an opaque `rgb()` / `rgba()` colour as `[r, g, b]`, or `None` (a name, a function the browser must parse, a translucent one).
#[must_use]
pub fn rgb_of(css: Option<&Value>) -> Option<[i64; 3]> {
    let Some(Value::Str(css)) = css else { return None };
    let body = css.trim_matches(|c: char| pystr::is_space(c));
    if !body.starts_with("rgb") {
        return None;
    }
    let open = body.find('(').map_or(0, |i| i + 1);
    let close = body.rfind(')').unwrap_or(body.len());
    let inner = if open <= close { &body[open..close] } else { "" };
    let parts: Vec<String> = inner.replace('/', ",").split(',').map(|p| p.trim_matches(|c: char| pystr::is_space(c)).to_string()).filter(|p| !p.is_empty()).collect();
    let nums: Vec<f64> = parts.iter().take(4).map(|p| pystr::float_from_str(p)).collect::<Option<Vec<_>>>()?;
    if nums.len() < 3 || (nums.len() > 3 && nums[3] < 1.0) {
        return None;
    }
    Some([nums[0].round_ties_even() as i64, nums[1].round_ties_even() as i64, nums[2].round_ties_even() as i64])
}

/// `harvest`: every text node the capture could show, with its rect, its glyph boxes and the colour it is painted in. `None` when it could not run.
pub fn harvest(b: &Browser, page: &Page, timeout: f64, survey: Option<&mut crate::frames::Survey>) -> Option<Value> {
    // UNDER A DEVICE THE VISIBLE AREA IS THE PICTURE'S, NOT THE LAYOUT VIEWPORT'S (P6-28 review round 3): a page wider than the 980 default is shown shrunk to
    // fit, so text at x 1000 is IN the capture while `clientWidth` says 980. `picture_js` puts `css_size` there; `None` is a page scale iris could not read,
    // and nothing is harvested.
    let expression = crate::emulation::picture_js(b, page, &pagejs::contrast_harvest()).ok()??;
    let mut got = probe_json(b, page, &expression, timeout)?;
    if !matches!(got, Value::Dict(_)) {
        return None;
    }
    // THE FRAMES (P6-30): the text of every same-origin frame it can read, carried into the main viewport's coordinates
    if let Some(sv) = survey.filter(|sv| !sv.readable().is_empty()) {
        if matches!(got.get("nodes"), Some(Value::List(_))) {
            crate::frame_reads::contrast_add_frames(b, page, &mut got, sv, timeout);
        }
    }
    Some(got)
}

fn moved(a: &Value, b: &Value) -> bool {
    let (Some(Value::List(ra)), Some(Value::List(rb))) = (a.get("rect"), b.get("rect")) else { return true };
    let empty: Vec<Value> = Vec::new();
    let ga = match a.get("glyphs") {
        Some(Value::List(l)) => l,
        Some(Value::Null) | None => &empty,
        _ => return true,
    };
    let gb = match b.get("glyphs") {
        Some(Value::List(l)) => l,
        Some(Value::Null) | None => &empty,
        _ => return true,
    };
    if ra.len() != rb.len() || ga.len() != gb.len() {
        return true;
    }
    let mut pairs: Vec<(&Value, &Value)> = ra.iter().zip(rb.iter()).collect();
    for (x, y) in ga.iter().zip(gb.iter()) {
        match (x, y) {
            (Value::List(x), Value::List(y)) => pairs.extend(x.iter().zip(y.iter())),
            _ => return true,
        }
    }
    pairs.iter().any(|(x, y)| match (num(Some(x)), num(Some(y))) {
        (Some(x), Some(y)) => (x - y).abs() > MOVED_TOLERANCE,
        _ => true,
    })
}

/// A hashable key for an `idx` (a number or a string, as the page sent it).
fn key(v: Option<&Value>) -> String {
    pagejs::dumps(v.unwrap_or(&Value::Null))
}

/// `_bracket(pre, post)`: `{idx: why}` for each node that is not in the same place on both sides of the capture.
fn bracket(pre: &Value, post: &Value) -> HashMap<String, &'static str> {
    let mut out = HashMap::new();
    let nodes = |v: &Value| match v.get("nodes") {
        Some(Value::List(l)) => l.clone(),
        _ => Vec::new(),
    };
    if pre.get("window") != post.get("window") {
        for nd in nodes(post) {
            out.insert(key(nd.get("idx")), "the window changed between the harvest before the capture and the one after it (scroll position, size or pixel ratio), so which layout the PNG shows is not known");
        }
        return out;
    }
    let before: HashMap<String, Value> = nodes(pre).into_iter().map(|n| (key(n.get("idx")), n)).collect();
    for nd in nodes(post) {
        let k = key(nd.get("idx"));
        if before.get(&k).is_none_or(|was| moved(was, &nd)) {
            out.insert(k, "this text moved or changed while the capture was taken (its place differs between the harvest before the shot and the one after it), so the pixels may not be where its rect is");
        }
    }
    out
}

fn with(nd: &Value, extra: Vec<(&str, Value)>) -> Value {
    let mut out = nd.clone();
    for (k, v) in extra {
        out.insert(k, v);
    }
    out
}

fn framed(nd: &Value, mut entry: Value) -> Value {
    if let Some(f) = nd.get("frame").filter(|f| crate::ax::truthy(Some(f))) {
        entry.insert("frame", f.clone());
    }
    entry
}

/// The outcome of judging one measured node.
#[derive(Debug, PartialEq)]
enum Judged {
    Pass,
    Failing(Value),
    Unmeasured(String),
}

/// `_judge(nd, got, floor)`.
fn judge_node(nd: &Value, got: &Value, floor: f64) -> Judged {
    let claim = num(got.get("ratio")).unwrap_or(f64::NAN);
    let s = |k: &str| nd.get(k).cloned().unwrap_or(Value::Null);
    if claim < floor {
        return Judged::Failing(framed(
            nd,
            Value::Dict(vec![
                ("name".into(), s("name")),
                ("text".into(), s("text")),
                ("ratio".into(), got.get("ratio").cloned().unwrap_or(Value::Null)),
                ("minimum".into(), Value::Float(floor)),
                ("color".into(), s("color")),
                ("bg".into(), got.get("bg").cloned().unwrap_or(Value::Null)),
                ("size".into(), s("size")),
                ("weight".into(), s("weight")),
            ]),
        ));
    }
    let (ink_ratio, alpha) = (num(got.get("ink_ratio")), num(got.get("alpha")));
    let Some(ink_ratio) = ink_ratio.filter(|r| *r < floor) else { return Judged::Pass };
    if alpha.is_some_and(|a| a >= PIXEL_ALPHA_SOLID) {
        let ink: Vec<i64> = got.get("ink").map(pyrepr::str_of).unwrap_or_default().split(',').filter_map(|v| v.trim().parse().ok()).collect();
        let c = |i: usize| ink.get(i).copied().unwrap_or(0);
        return Judged::Failing(framed(
            nd,
            Value::Dict(vec![
                ("name".into(), s("name")),
                ("text".into(), s("text")),
                ("ratio".into(), Value::Float(ink_ratio)),
                ("minimum".into(), Value::Float(floor)),
                ("color".into(), Value::Str(format!("rgb({}, {}, {})", c(0), c(1), c(2)))),
                ("claimed".into(), s("color")),
                ("measured_from".into(), Value::Str("pixels".to_string())),
                ("bg".into(), got.get("bg").cloned().unwrap_or(Value::Null)),
                ("size".into(), s("size")),
                ("weight".into(), s("weight")),
            ]),
        ));
    }
    let of = alpha.map_or_else(|| "some".to_string(), |a| format!("{}%", (100.0 * a).round_ties_even() as i64));
    let bg = got.get("bg").and_then(Value::as_str).unwrap_or("").replace(',', ", ");
    let ink = got.get("ink").and_then(Value::as_str).unwrap_or("").replace(',', ", ");
    Judged::Unmeasured(format!(
        "the page claims a colour that passes ({} is {claim:.2}:1 against a minimum of {floor:.1}) but the pixels do not reach it: the glyph pixel furthest from the backdrop rgb({bg}) is rgb({ink}), {of} of the way to the claim and {ink_ratio:.2}:1, so a veil, a filter or a stroke thinner than a pixel is in the way and iris does not guess which, and does not pass it",
        text::printable(&nd.get("color").map(pyrepr::str_of).unwrap_or_default(), Some(COLOUR_NAMED_LIMIT)).as_str()
    ))
}

/// `read(b, png, pre, post)`: per-text-node contrast against the PAINTED backdrop, or `None` when it could not be measured.
///
/// `window` is the browser window the capture was taken at (`b.window`): the size the CSS-pixel rects are in.
pub fn read(b: &Browser, page: &Page, png: &[u8], window: (i64, i64), timeout: f64, pre: Option<&Value>, post: Option<Value>) -> Option<Value> {
    if png.is_empty() {
        return None;
    }
    let harvested = match post {
        Some(p) => p,
        None => harvest(b, page, timeout, None)?,
    };
    if !matches!(harvested, Value::Dict(_)) {
        return None;
    }
    let Some(Value::List(win)) = harvested.get("window") else { return None };
    if win.len() < 4 {
        return None;
    }
    // UNDER A NAMED DEVICE THE WINDOW IS NOT THE LAYOUT (P6-28): a page with no viewport meta is laid out at 980 CSS px and shown scaled to fit, so the
    // picture holds `window / page scale` CSS pixels (`css_size`); `None` is "the page scale could not be read": the caller reads nothing, never a wrong place.
    let inner = if b.emulated().device.is_some() {
        let (w, h) = crate::emulation::css_size(b, page)?;
        [Value::Float(w), Value::Float(h)]
    } else {
        [Value::Int(window.0), Value::Int(window.1)]
    };
    let held = pre.filter(|p| matches!(p, Value::Dict(_))).map(|p| bracket(p, &harvested)).unwrap_or_default();
    let nodes_in: Vec<Value> = match harvested.get("nodes") {
        Some(Value::List(l)) => l.iter().map(|nd| held.get(&key(nd.get("idx"))).map_or_else(|| nd.clone(), |why| with(nd, vec![("refused", Value::Str((*why).to_string()))]))).collect(),
        _ => Vec::new(),
    };
    let truthy = |nd: &Value, k: &str| ax::truthy(nd.get(k));
    let clip_of = |nd: &Value| nd.get("clip").and_then(Value::as_str).and_then(clip_why);
    let live: Vec<&Value> = nodes_in.iter().filter(|nd| !truthy(nd, "faded") && !truthy(nd, "refused") && clip_of(nd).is_none()).collect();
    let mut pending: Vec<String> = live.iter().filter(|nd| rgb_of(nd.get("color")).is_none()).filter_map(|nd| nd.get("color").and_then(Value::as_str).map(str::to_string)).collect();
    pending.sort();
    pending.dedup();
    let mut unmeasured: Vec<Value> = Vec::new();
    let scratch = if live.is_empty() { None } else { Some(Scratch::open(b, timeout).ok()?) };
    // the colours the page named in a form iris will not parse itself are parsed by the browser
    let mut parsed: HashMap<String, Value> = HashMap::new();
    if let (Some(sc), false) = (&scratch, pending.is_empty()) {
        if let Ok(Value::List(got)) = sc.json_call(pagejs::contrast_parse(), &[Value::List(pending.iter().cloned().map(Value::Str).collect())]) {
            if got.len() == pending.len() {
                parsed = pending.iter().cloned().zip(got).collect();
            }
        }
    }
    let mut nodes: Vec<Value> = Vec::new();
    for nd in &nodes_in {
        let rgb = rgb_of(nd.get("color"));
        if let Some(r) = nd.get("refused").filter(|r| ax::truthy(Some(r))) {
            unmeasured.push(with(nd, vec![("why", r.clone())]));
            continue;
        }
        if truthy(nd, "faded") {
            unmeasured.push(with(nd, vec![("why", Value::Str("a partially transparent ancestor makes the painted colour a blend iris has not computed".to_string()))]));
            continue;
        }
        if let Some(why) = clip_of(nd) {
            unmeasured.push(with(nd, vec![("why", Value::Str(why.to_string()))]));
            continue;
        }
        let label = match nd.get("src").and_then(Value::as_str) {
            Some(s @ ("fill" | "-webkit-text-fill-color")) => s,
            _ => "colour",
        };
        if let Some(op) = num(nd.get("fillop")).filter(|o| *o < 1.0) {
            let shown = text::printable(&pystr::float_repr(op), Some(COLOUR_NAMED_LIMIT)).into_string();
            let shown = match nd.get("fillop") {
                Some(Value::Int(n)) => n.to_string(),
                _ => shown,
            };
            unmeasured.push(with(nd, vec![("why", Value::Str(format!("this text's fill-opacity ({shown}) makes it translucent, so what is painted is a blend iris has not computed")))]));
            continue;
        }
        let rgb = match rgb {
            Some(r) => Value::List(r.iter().map(|v| Value::Int(*v)).collect()),
            None => {
                let answer = nd.get("color").and_then(Value::as_str).and_then(|c| parsed.get(c));
                if let Some(Value::List(a)) = answer.and_then(|a| a.get("rgb")) {
                    Value::List(a.clone())
                } else {
                    let shown = text::printable(&nd.get("color").map(pyrepr::str_of).unwrap_or_else(|| "None".to_string()), Some(COLOUR_NAMED_LIMIT)).into_string();
                    let why = if answer.and_then(|a| a.get("why")).and_then(Value::as_str) == Some("translucent") {
                        format!("this text's {label} ({shown}) is translucent, so what is painted is a blend iris has not computed")
                    } else {
                        format!("iris could not read this text's {label} ({shown}), even by asking the browser to parse it")
                    };
                    unmeasured.push(with(nd, vec![("why", Value::Str(why))]));
                    continue;
                }
            }
        };
        nodes.push(with(nd, vec![("rgb", rgb)]));
    }
    let readings: Vec<Value> = if nodes.is_empty() {
        Vec::new()
    } else {
        let sc = scratch.as_ref()?;
        let args = [
            Value::Str(visual::data_url(png)),
            Value::List(nodes.clone()),
            Value::Float(FLAT_BACKDROP_FRACTION),
            inner[0].clone(),
            inner[1].clone(),
            Value::Int(PIXEL_TOLERANCE),
            Value::Int(INK_MIN),
        ];
        match sc.json_call(pagejs::contrast_measure(), &args) {
            Ok(Value::List(l)) => l,
            Ok(_) => Vec::new(),
            Err(_) => return None,
        }
    };
    drop(scratch);
    let (mut failing, mut measured): (Vec<Value>, i64) = (Vec::new(), 0);
    for (nd, got) in nodes.iter().zip(readings.iter()) {
        let measurable = matches!(got, Value::Dict(_)) && got.get("ratio").is_some_and(|r| *r != Value::Null);
        if !measurable {
            let why = match got {
                Value::Dict(_) => got.get("why").cloned().unwrap_or_else(|| Value::Str("unreadable".to_string())),
                _ => Value::Str("unreadable".to_string()),
            };
            unmeasured.push(with(nd, vec![("why", why)]));
            continue;
        }
        let floor = minimum_for(nd.get("size"), nd.get("weight"));
        match judge_node(nd, got, floor) {
            Judged::Unmeasured(why) => unmeasured.push(with(nd, vec![("why", Value::Str(why))])),
            Judged::Pass => measured += 1,
            Judged::Failing(f) => {
                measured += 1;
                failing.push(f);
            }
        }
    }
    let cap = MAX_NAMED * 4;
    let candidates = count(harvested.get("candidates"));
    Some(Value::Dict(vec![
        ("failing".into(), Value::List(failing.iter().take(cap).cloned().collect())),
        ("failing_total".into(), Value::Int(failing.len() as i64)),
        ("measured".into(), Value::Int(measured)),
        ("unmeasured".into(), Value::Int(unmeasured.len() as i64)),
        (
            "unmeasured_nodes".into(),
            Value::List(
                unmeasured
                    .iter()
                    .take(cap)
                    .map(|u| framed(u, Value::Dict(vec![("name".into(), u.get("name").cloned().unwrap_or(Value::Null)), ("text".into(), u.get("text").cloned().unwrap_or(Value::Null)), ("why".into(), u.get("why").cloned().unwrap_or(Value::Null))])))
                    .collect(),
            ),
        ),
        ("not_measured".into(), Value::Int((candidates - measured - unmeasured.len() as i64).max(0))),
        ("candidates".into(), Value::Int(candidates)),
        ("harvested".into(), Value::Int(nodes_in.len() as i64)),
        ("unexamined".into(), Value::Int(count(harvested.get("unexamined")))),
        ("walk_truncated".into(), Value::Bool(truthy(&harvested, "walk_truncated"))),
        ("truncated".into(), Value::Bool(truthy(&harvested, "truncated"))),
        ("standard".into(), Value::Str(STANDARD.to_string())),
        ("minimum_normal".into(), Value::Float(NORMAL_MINIMUM)),
        ("minimum_large".into(), Value::Float(LARGE_MINIMUM)),
    ]))
}

/// `failing(reading)`.
#[must_use]
pub fn failing(r: Option<&Value>) -> bool {
    r.is_some_and(|r| ax::truthy(Some(r)) && ax::truthy(r.get("failing")))
}

/// `reason(reading)`: the sentence a caller quotes. It names the standard, because the defence of the arm is that the number is not iris's.
#[must_use]
pub fn reason(r: &Value) -> String {
    let bad: &[Value] = match r.get("failing") {
        Some(Value::List(l)) => l,
        _ => &[],
    };
    let total_bad = match r.get("failing_total") {
        Some(Value::Int(n)) => *n,
        _ => bad.len() as i64,
    };
    let named = bad
        .iter()
        .take(MAX_NAMED)
        .map(|e| {
            let frame = if ax::truthy(e.get("frame")) { format!(" in the frame {}", ptxt(e.get("frame"), Some(80))) } else { String::new() };
            format!(
                "{} ({}){frame} is {:.2}:1 against a minimum of {:.1}, {} on {}",
                ptxt(e.get("name"), None),
                pystr::str_repr(&ptxt(e.get("text"), None)),
                num(e.get("ratio")).unwrap_or(f64::NAN),
                num(e.get("minimum")).unwrap_or(f64::NAN),
                ptxt(e.get("color"), Some(COLOUR_NAMED_LIMIT)),
                e.get("bg").map_or_else(|| "None".to_string(), pyrepr::str_of)
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    let more = if total_bad <= MAX_NAMED as i64 { String::new() } else { format!(" and {} more", total_bad - MAX_NAMED as i64) };
    let head = format!(
        "{total_bad} of {} measured text node(s) fall below {STANDARD}: {named}{more}. iris measured each against the backdrop actually PAINTED behind it, not a declared background colour. {} node(s) reached the pixels and could not be measured there, and a further {} of {} candidate(s) never reached them at all (invisible, tiny, clipped away, or outside the capture)",
        count(r.get("measured")),
        count(r.get("unmeasured")),
        count(r.get("not_measured")),
        count(r.get("candidates"))
    );
    let note = truncation_note(Some(r));
    if note.is_empty() { head } else { format!("{head}; {note}") }
}

/// `truncation_note(reading)`: a pass over a capped harvest says so.
#[must_use]
pub fn truncation_note(r: Option<&Value>) -> String {
    let Some(r) = r.filter(|r| matches!(r, Value::Dict(_)) && ax::truthy(r.get("truncated"))) else { return String::new() };
    let mut parts: Vec<String> = Vec::new();
    let harvested = match r.get("harvested") {
        Some(Value::Int(n)) => *n,
        _ => SCAN_LIMIT,
    };
    let left = count(r.get("unexamined"));
    if left != 0 {
        let (measured, unmeasured) = (r.get("measured"), r.get("unmeasured"));
        let mut said = format!("contrast harvested {harvested} text nodes in the capture");
        match (measured, unmeasured) {
            (Some(Value::Int(m)), Some(Value::Int(u))) if *u != 0 => said.push_str(&format!(", measured {m} and could not measure {u}")),
            (Some(Value::Int(m)), _) => said.push_str(&format!(" and measured {m}")),
            _ => {}
        }
        said.push_str(&format!("; up to {left} more past its {SCAN_LIMIT}-node cap were not examined"));
        if let Some(Value::Int(u)) = unmeasured.filter(|u| **u != Value::Int(0)) {
            said.push_str(&format!(", and neither were the {u} it could not measure"));
        }
        parts.push(format!("{said}, so low-contrast text among them is not ruled out"));
    }
    if ax::truthy(r.get("walk_truncated")) {
        parts.push(format!("contrast stopped walking the page after {} elements, so text past that point was not examined", thousands(pagejs::WALK_LIMIT)));
    }
    if parts.is_empty() {
        parts.push("contrast was cut short, so text past the cut was not examined".to_string());
    }
    parts.join("; and ")
}
