//! `iris/stills.py` (P8-45 stage 3): `still`, a PNG of the page taken once per step after the step's effect and dwell.
//!
//! WHAT A STILL IS, AND IS NOT. IT IS NEVER EVIDENCE: each one carries `evidence: false`, no verdict reads it, it is no baseline and no contact-sheet frame, and no arm looks at the picture. IT IS THE
//! PAGE ONLY, taken from the page under test with the browser's own capture and never from the film compositor, so the caption band, the zoom, the cursor and the ripple are not in it. A page that
//! CURRENTLY HOLDS TEXT in a rendered credential field (`secret_held`, the shared `irisSecretField` predicate) gets no picture at all: `still: null` and a reason, never a PNG. The probe runs in iris's
//! isolated world (P6-13, `worlds::probe`), never the page's. IT IS TAKEN AT THE MOMENT THE `rect_of` REGIONS ARE READ, once the step's dwell is over, nothing is polled and nothing is captured mid-dwell.
//!
//! iris authors no encoder in any language (I-9): the PNG is Chrome's own (`Page.captureScreenshot`), checked before it is believed (a PNG, no bigger than the cap in bytes or in pixels, whatever size
//! it really is) and never decoded or re-encoded here.

use iris_verdict::numeric::is_finite_number;
use iris_verdict::Value;

use crate::act::{Drive, Raise};
use crate::direction::fmt_g;
use crate::scripts::expand;

/// `timeline_schema.STILL_SCALES`.
pub const SCALES: [i64; 3] = [1, 2, 3];
/// `timeline_schema.STILL_DEFAULT_SCALE`.
pub const DEFAULT_SCALE: i64 = 2;
/// `timeline_schema.STILL_PIXELS_MAX`.
pub const PIXELS_MAX: i128 = crate::timeline_schema::STILL_PIXELS_MAX;
/// `timeline_schema.STILL_DPR_MAX`.
pub const DPR_MAX: f64 = crate::timeline_schema::STILL_DPR_MAX;
/// `stills.PNG_BYTES_MAX` (`timeline_schema.STILL_BYTES_MAX`, 24 MiB): a PNG over it is dropped.
pub const PNG_BYTES_MAX: usize = iris_script::screenplay::STILL_BYTES_MAX as usize;
/// `stills.TAKE_BYTES_MAX` (`timeline_schema.STILLS_BYTES_MAX`, 128 MiB): all the pictures of one take.
pub const TAKE_BYTES_MAX: usize = 128 << 20;
/// `stills.COUNT_MAX` (`timeline_schema.STILLS_MAX`, 64).
pub const COUNT_MAX: usize = iris_script::screenplay::STILLS_MAX;
/// `timeline_schema.STILL_ID_MAX`.
pub const ID_MAX: usize = crate::timeline_schema::STILL_ID_MAX;
/// `timeline_schema.STILL_DIR_SUFFIX`.
pub const DIR_SUFFIX: &str = ".stills";
/// `stills.CALL_TIMEOUT_MAX` and `CALL_TIMEOUT_MIN`: the most a capture's two calls may take together, and the least.
pub const CALL_TIMEOUT_MAX: f64 = 6.0;
pub const CALL_TIMEOUT_MIN: f64 = 1.0;
/// `stills.SECRET_NODES_MAX`.
pub const SECRET_NODES_MAX: i64 = 20000;

/// `stills.DERIVED_FROM`.
pub const DERIVED_FROM: &str = "a Page.captureScreenshot of the page under test, taken once after the step's effect and dwell at the moment its rect_of regions were read, at clip.scale over the window; the page only (no caption, zoom or cursor from the film); a derived image for marketing, never evidence: no verdict, baseline or contact sheet reads it";

/// `stills._CANNOT_TELL`.
fn cannot_tell(why: &str) -> String {
    format!("iris could not tell whether a password field holds text on this page ({why}), so it took no picture")
}

/// `stills.HELD_WHY`.
pub const HELD_WHY: &str = "a password field holds text on this page, so iris took no picture (a still shows whatever the page paints)";

const SECRET_EXPR_SOURCE: &str = include_str!("../../iris-js/assets/stills/SECRET_EXPR.js");

/// `stills._SECRET_EXPR`: `jsprelude.expand(literal)` with its one hole filled by `.replace`, as the Python does.
#[must_use]
pub fn secret_expr() -> String {
    expand(SECRET_EXPR_SOURCE).replace("@@MAX@@", &SECRET_NODES_MAX.to_string())
}

/// `stills.ask(value)`: the scale a step's `still` key asks for, or `None` where it asks for nothing usable. `true` is the default scale; `{"scale": 1|2|3}` names one; `{}` is the default too.
#[must_use]
pub fn ask(value: &Value) -> Option<i64> {
    iris_script::screenplay::still_ask(value)
}

/// `stills.file_name(n, ident)`: `<NN>-<id>.png` for step `n`: the position first (unique whatever two ids look like once cut, and never `.` or `..`), then the id cut to `A-Za-z0-9_-` and `STILL_ID_MAX`
/// characters. A name nobody can steer out of the directory. A position that is not a non-negative int is 0.
#[must_use]
pub fn file_name(n: i64, ident: Option<&str>) -> String {
    let safe: String = match ident {
        Some(id) => id.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' }).take(ID_MAX).collect(),
        None => String::new(),
    };
    let num = if n >= 0 { n } else { 0 };
    format!("{num:02}-{safe}.png")
}

/// `stills.dir_name(film_name)`: `<film file name>.stills`, beside the film. The whole name, extension kept.
#[must_use]
pub fn dir_name(film_name: &str) -> String {
    format!("{film_name}{DIR_SUFFIX}")
}

/// `stills.clip_problem(width, height, scale, dpr)`: why a still of a `width` by `height` CSS-pixel window at `scale` on a device ratio `dpr` must not be attempted, or `None`.
#[must_use]
pub fn clip_problem(width: i64, height: i64, scale: i64, dpr: f64) -> Option<String> {
    if !(width > 0 && height > 0) {
        return Some("the window's size is unknown, so there is no clip to capture".to_string());
    }
    let per_side = scale as f64 * dpr;
    let pixels = crate::measure::py_round((width as f64 * height as f64) * (per_side * per_side), 0) as i128;
    if pixels > PIXELS_MAX {
        return Some(format!(
            "a {width} by {height} window at {scale}x on a device pixel ratio of {} is {pixels} pixels, over the {PIXELS_MAX} a still may have, so none was captured (a smaller window or scale takes one)",
            fmt_g(dpr, 6)
        ));
    }
    None
}

fn number(v: Option<&Value>) -> Option<f64> {
    let v = v?;
    if !is_finite_number(v) {
        return None;
    }
    match v {
        Value::Int(i) => Some(*i as f64),
        Value::Float(f) => Some(*f),
        _ => None,
    }
}

/// `stills.ratio_of(metrics)`: the device pixel ratio a `Page.getLayoutMetrics` answer implies, or `None`: the visual viewport in device pixels over the same viewport in CSS pixels. Read from the
/// browser and not assumed, so a caller's own launch is believed.
#[must_use]
pub fn ratio_of(metrics: &Value) -> Option<f64> {
    let Value::Dict(_) = metrics else { return None };
    let part = |k: &str| -> Option<Option<f64>> {
        match metrics.get(k) {
            None | Some(Value::Null) => Some(None),
            Some(v @ Value::Dict(_)) => Some(number(v.get("clientWidth"))),
            Some(Value::Bool(false)) => Some(None),
            Some(Value::Int(0)) => Some(None),
            Some(Value::Str(s)) if s.is_empty() => Some(None),
            Some(Value::List(l)) if l.is_empty() => Some(None),
            // a value that is truthy and not a dict: `.get` raises AttributeError, which the Python reads as no answer
            Some(_) => None,
        }
    };
    let device = part("visualViewport")??;
    let css = part("cssVisualViewport")??;
    if !(css > 0.0 && device > 0.0) {
        return None;
    }
    let ratio = crate::measure::py_round(device / css, 4);
    (0.0 < ratio && ratio <= DPR_MAX).then_some(ratio)
}

/// `stills.secret_held(b, timeout)`: `(Some(true), None)` when a rendered credential field holds text, `(Some(false), None)` when none does, `(None, Some(reason))` when iris could not tell. NEVER FAILS,
/// and an answer it cannot read is not a pass. One probe in the isolated world, read-only, bounded by `timeout`.
pub fn secret_held(d: &mut dyn Drive, timeout: f64) -> (Option<bool>, Option<String>) {
    let raw = match d.probe(&secret_expr(), timeout.max(0.05), false) {
        Ok(v) => v,
        Err(Raise::Dialog { .. }) => return (None, Some(cannot_tell("a JavaScript dialog was open"))),
        Err(e) => return (None, Some(cannot_tell(e.class()))),
    };
    let got = match &raw {
        Value::Str(s) => iris_state::json::loads_probe(s.as_bytes()).ok(),
        other => Some(other.clone()),
    };
    let held = match got.as_ref().and_then(|g| g.get("held")) {
        Some(Value::Bool(b)) => *b,
        _ => return (None, Some(cannot_tell("the page's answer could not be read"))),
    };
    if held {
        return (Some(true), None);
    }
    match got.as_ref().and_then(|g| g.get("stopped")) {
        Some(Value::Bool(false)) => (Some(false), None),
        _ => (None, Some(cannot_tell("the page has more elements than iris reads"))),
    }
}

/// `stills.call_timeout(left)`: seconds one capture call may take given `left` of the take's allowance: a third of it, between [`CALL_TIMEOUT_MIN`] and [`CALL_TIMEOUT_MAX`]. A `left` that is not a
/// finite number is the minimum.
#[must_use]
pub fn call_timeout(left: Option<f64>) -> f64 {
    match left {
        Some(x) if x.is_finite() => CALL_TIMEOUT_MAX.min(CALL_TIMEOUT_MIN.max(x / 3.0)),
        _ => CALL_TIMEOUT_MIN,
    }
}

/// `base64.b64decode(data, validate=True)`: the alphabet only, padding only at the end, and the quad rules of CPython's `a2b_base64`; `None` where Python raises.
#[must_use]
pub fn b64_strict(data: &str) -> Option<Vec<u8>> {
    if !data.is_ascii() {
        return None;
    }
    let bytes = data.as_bytes();
    let pads = bytes.iter().rev().take_while(|c| **c == b'=').count();
    if pads > 2 {
        return None;
    }
    let body = &bytes[..bytes.len() - pads];
    if !body.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'+' || *c == b'/') {
        return None;
    }
    match body.len() % 4 {
        1 => return None,
        2 if pads < 2 => return None,
        3 if pads < 1 => return None,
        _ => {}
    }
    let sextet = |c: u8| -> u32 {
        match c {
            b'A'..=b'Z' => u32::from(c - b'A'),
            b'a'..=b'z' => u32::from(c - b'a') + 26,
            b'0'..=b'9' => u32::from(c - b'0') + 52,
            b'+' => 62,
            _ => 63,
        }
    };
    let mut out = Vec::with_capacity(body.len() / 4 * 3 + 3);
    for chunk in body.chunks(4) {
        let acc = chunk.iter().fold(0_u32, |a, c| (a << 6) | sextet(*c)) << (6 * (4 - chunk.len()));
        let n = chunk.len() * 6 / 8;
        out.extend_from_slice(&acc.to_be_bytes()[1..=n]);
    }
    Some(out)
}

/// What [`capture`] hands back: the PNG, or the reason there is none, and the device ratio it read (for the caller to record).
pub struct Captured {
    pub png: Option<Vec<u8>>,
    pub why: Option<String>,
    pub dpr: Option<f64>,
}

/// `stills.capture(b, width, height, scale, timeout, report)`: the page's viewport at `scale`, the window's size at the scroll offset. NEVER FAILS; a reason is an iris sentence and quotes nothing
/// the page wrote.
///
/// Two browser-side calls and nothing that runs in the page: `Page.getLayoutMetrics` for the visual viewport's offset into the document (the clip is in document coordinates) and for the device ratio
/// the picture will be drawn at, then, if the picture is inside the pixel bound AT THAT RATIO, one `Page.captureScreenshot` (`captureBeyondViewport` off, the setting that WOULD resize the page).
/// `timeout` is the whole of both. The answer is checked before it is believed.
pub fn capture(d: &mut dyn Drive, width: i64, height: i64, scale: i64, timeout: f64) -> Captured {
    let none = |why: String, dpr: Option<f64>| Captured { png: None, why: Some(why), dpr };
    if let Some(why) = clip_problem(width, height, scale, 1.0) {
        return none(why, None);
    }
    let end = d.monotonic() + timeout.max(0.05);
    let mut dpr: Option<f64> = None;
    let got = (|| -> Result<Value, String> {
        let left = (end - d.monotonic()).max(0.05);
        let metrics = d.call("Page.getLayoutMetrics", None, Some(left), &[]).map_err(|e| raised(&e))?;
        if !matches!(metrics, Value::Dict(_)) {
            return Err("iris could not capture the page (AttributeError)".to_string());
        }
        let view = ["cssVisualViewport", "cssLayoutViewport"].iter().find_map(|k| metrics.get(k).filter(|v| crate::act::truthy(v)).cloned()).unwrap_or(Value::Dict(vec![]));
        if !matches!(view, Value::Dict(_)) {
            return Err("iris could not capture the page (AttributeError)".to_string());
        }
        let no_clip = || "the browser did not say where the viewport sits on the page, so there was no clip".to_string();
        let (Some(x), Some(y)) = (number(view.get("pageX")), number(view.get("pageY"))) else { return Err(no_clip()) };
        if !(0.0 <= x && x <= 1e7 && 0.0 <= y && y <= 1e7) {
            return Err(no_clip());
        }
        let Some(ratio) = ratio_of(&metrics) else {
            return Err("the browser did not say its device pixel ratio, so iris could not tell how big the picture would be and took none".to_string());
        };
        dpr = Some(ratio);
        if let Some(why) = clip_problem(width, height, scale, ratio) {
            return Err(why);
        }
        let params = Value::dict(vec![
            ("format".into(), Value::Str("png".into())),
            ("fromSurface".into(), Value::Bool(true)),
            ("captureBeyondViewport".into(), Value::Bool(false)),
            (
                "clip".into(),
                Value::dict(vec![
                    ("x".into(), Value::Float(x)),
                    ("y".into(), Value::Float(y)),
                    ("width".into(), Value::Float(width as f64)),
                    ("height".into(), Value::Float(height as f64)),
                    ("scale".into(), Value::Float(scale as f64)),
                ]),
            ),
        ]);
        let left = (end - d.monotonic()).max(0.05);
        d.call("Page.captureScreenshot", Some(params), Some(left), &[]).map_err(|e| raised(&e))
    })();
    let answer = match got {
        Ok(v) => v,
        Err(why) => return none(why, dpr),
    };
    let data = match answer.get("data") {
        Some(Value::Str(s)) if !s.is_empty() => s.clone(),
        _ => return none("the browser answered the capture with no image".to_string(), dpr),
    };
    let over = format!("the picture is over the {PNG_BYTES_MAX} bytes a still may have, so it was dropped");
    if data.len() > PNG_BYTES_MAX * 4 / 3 + 8 {
        return none(over, dpr);
    }
    let Some(png) = b64_strict(&data) else { return none("the browser's image was not valid base64".to_string(), dpr) };
    let Some((w, h)) = crate::emulation::png_size(&png) else { return none("the browser's image was not a PNG".to_string(), dpr) };
    if png.len() > PNG_BYTES_MAX {
        return none(over, dpr);
    }
    if i128::from(w) * i128::from(h) > PIXELS_MAX {
        return none(format!("the picture is {w} by {h}, {} pixels, over the {PIXELS_MAX} a still may have, so it was dropped", i128::from(w) * i128::from(h)), dpr);
    }
    Captured { png: Some(png), why: None, dpr }
}

/// The sentence a failed browser call becomes in [`capture`]: a dialog has its own, anything else names its class.
fn raised(e: &Raise) -> String {
    match e {
        Raise::Dialog { .. } => "a JavaScript dialog was open, so the page could not be captured".to_string(),
        other => format!("iris could not capture the page ({})", other.class()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_base64_is_pythons_validate_mode() {
        assert_eq!(b64_strict("QUJD"), Some(b"ABC".to_vec()));
        assert_eq!(b64_strict("QUI="), Some(b"AB".to_vec()));
        assert_eq!(b64_strict("QQ=="), Some(b"A".to_vec()));
        assert_eq!(b64_strict(""), Some(vec![]));
        assert_eq!(b64_strict("QQ="), None);
        assert_eq!(b64_strict("QQ"), None);
        assert_eq!(b64_strict("Q"), None);
        assert_eq!(b64_strict("QU JD"), None);
        assert_eq!(b64_strict("QUJD\n"), None);
        assert_eq!(b64_strict("QQ===" ), None);
        assert_eq!(b64_strict("QUJ\u{e9}"), None);
    }

    #[test]
    fn a_file_name_is_a_position_and_a_cut_id() {
        assert_eq!(file_name(3, Some("a b/../c")), "03-a_b____c.png");
        assert_eq!(file_name(-1, Some("x")), "00-x.png");
        assert_eq!(file_name(7, None), "07-.png");
        assert_eq!(file_name(123, Some(&"x".repeat(60))), format!("123-{}.png", "x".repeat(48)));
    }
}
