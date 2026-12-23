//! Did the page actually change? Measured in pixels, beside the step that acted (`iris/effect.py`).
//!
//! THE DOM FINGERPRINT IS NOT ENOUGH: a `hidden` toggle, a canvas repaint, a class or style change and a scroll all move no count and no text length. This measures the OTHER half.
//! IT IS EVIDENCE, NOT A VERDICT: a step that changed no pixels is not a failed step (a `hover` on something with no hover style legitimately changes nothing), so this never moves a
//! state and rides on its own key. It is measured at `visual.DEFAULT_CHANNEL_TOLERANCE`, iris's own threshold, and the captures are the VIEWPORT, so a change below the fold is
//! invisible here and the reading says so. The comparison runs in a scratch document (`baseline::diff_with`), never in the page under test.

use iris_cdp::{Browser, Page};
use iris_verdict::{numeric, Value};

use super::vs;
use crate::baseline::{self, DEFAULT_CHANNEL_TOLERANCE};
use crate::{measure::py_round, visual};

/// `effect.RESULT_KEYS`.
pub const RESULT_KEYS: [&str; 13] = ["state", "reason", "changed_pixels", "changed_css_pixels", "total_pixels", "fraction", "bbox", "bbox_css", "dpr", "tolerance", "before_bytes", "after_bytes", "dimensions"];
/// `effect.STILL_PIXELS`.
pub const STILL_PIXELS: i64 = 40;

/// `effect.result(state, reason, **extra)`.
#[must_use]
pub fn result(state: &str, reason: &str, extra: Vec<(&str, Value)>) -> Value {
    let mut out = Value::Dict(RESULT_KEYS.iter().map(|k| ((*k).to_string(), Value::Null)).collect());
    out.insert("state", vs(state));
    out.insert("reason", vs(reason));
    out.insert("tolerance", Value::Int(DEFAULT_CHANNEL_TOLERANCE));
    for (k, v) in extra {
        out.insert(k, v);
    }
    out
}

/// `effect.capture(b, timeout)`: a PNG of the viewport, or `None`. Never raises.
#[must_use]
pub fn capture(b: &Browser, page: &Page, timeout: f64) -> Option<Vec<u8>> {
    visual::screenshot(b, page, timeout).ok()
}

/// `effect.compare(b, before, after, timeout, dpr)`: what changed between two captures. Never raises; never a verdict. `moved`, `still` (fewer than [`STILL_PIXELS`] CSS pixels),
/// or `unmeasured`, which is never a claim that nothing happened. `dpr` `None` is `scale_of` saying the page scale under a device could not be read: the changed pixels cannot be
/// put in CSS pixels, so the answer is `unmeasured`, never a count at an assumed 1.0.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn compare(b: &Browser, before: Option<&[u8]>, after: Option<&[u8]>, timeout: f64, dpr: Option<f64>) -> Value {
    let (nb, na) = (before.map_or(0, <[u8]>::len) as i64, after.map_or(0, <[u8]>::len) as i64);
    let sizes = || vec![("before_bytes", Value::Int(nb)), ("after_bytes", Value::Int(na))];
    let Some(dpr) = dpr else {
        return result(
            "unmeasured",
            "iris could not read the device's page scale, so it cannot put the changed pixels in CSS pixels and cannot say whether anything changed. That is not a claim that nothing did.",
            sizes(),
        );
    };
    let (Some(before), Some(after)) = (before.filter(|p| !p.is_empty()), after.filter(|p| !p.is_empty())) else {
        let which = if before.is_none_or(<[u8]>::is_empty) { "before" } else { "after" };
        return result("unmeasured", &format!("iris could not photograph the page {which} the step, so it cannot say whether anything changed. That is not a claim that nothing did."), sizes());
    };
    let got = match baseline::diff_with(b, before, after, DEFAULT_CHANNEL_TOLERANCE, false, timeout.max(0.0)) {
        Ok(g) => g,
        Err(e) => return result("unmeasured", &format!("iris could not compare the two captures ({}), so it cannot say whether anything changed", crate::oneshot::py_message(&e)), sizes()),
    };
    if !matches!(got, Value::Dict(_)) {
        return result("unmeasured", "the pixel comparison returned nothing iris could read", sizes());
    }
    let num = |k: &str| got.get(k).cloned().unwrap_or(Value::Null);
    if got.get("size_mismatch").is_some_and(super::truthy) {
        return result(
            "unmeasured",
            &format!(
                "the two captures are different sizes ({}x{} before, {}x{} after), so iris cannot compare them pixel for pixel and cannot say whether anything changed. Something resized the window or its device metrics between the two photographs; iris does not know what, and a page cannot do it to itself.",
                iris_script::pyrepr::str_of(&num("baseline_width")),
                iris_script::pyrepr::str_of(&num("baseline_height")),
                iris_script::pyrepr::str_of(&num("width")),
                iris_script::pyrepr::str_of(&num("height"))
            ),
            vec![("before_bytes", Value::Int(nb)), ("after_bytes", Value::Int(na)), ("dpr", Value::Float(dpr)), ("dimensions", Value::List(vec![num("width"), num("height")]))],
        );
    }
    let Some(Value::Int(changed)) = got.get("changed").cloned() else {
        return result("unmeasured", "the pixel comparison returned no count", sizes());
    };
    let total = match got.get("total") {
        Some(Value::Int(t)) => *t,
        _ => 0,
    };
    let fraction = if total != 0 { changed as f64 / total as f64 } else { 0.0 };
    let fraction = if fraction.is_finite() { fraction } else { 0.0 };
    let ratio = if numeric::is_finite_number(&Value::Float(dpr)) && dpr > 0.0 { dpr } else { 1.0 };
    let css_changed = (changed as f64 / (ratio * ratio)).round_ties_even() as i64;
    let bbox = match got.get("bbox") {
        Some(Value::List(l)) if l.len() == 4 => Some(l.clone()),
        _ => None,
    };
    let bbox_css: Option<Vec<i64>> = bbox.as_ref().map(|b| {
        b.iter()
            .map(|v| match v {
                Value::Int(n) => (*n as f64 / ratio).round_ties_even() as i64,
                Value::Float(f) => (f / ratio).round_ties_even() as i64,
                _ => 0,
            })
            .collect()
    });
    let common = vec![
        ("changed_pixels", Value::Int(changed)),
        ("changed_css_pixels", Value::Int(css_changed)),
        ("total_pixels", Value::Int(total)),
        ("fraction", Value::Float(py_round(fraction, 6))),
        ("bbox", bbox.clone().map_or(Value::Null, Value::List)),
        ("bbox_css", bbox_css.clone().map_or(Value::Null, |b| Value::List(b.into_iter().map(Value::Int).collect()))),
        ("dpr", Value::Float(ratio)),
        ("before_bytes", Value::Int(nb)),
        ("after_bytes", Value::Int(na)),
        ("dimensions", Value::List(vec![num("width"), num("height")])),
    ];
    if css_changed < STILL_PIXELS {
        return result(
            "still",
            &format!(
                "the viewport is unchanged: {css_changed} CSS pixel(s) of {total} differ at iris's own channel tolerance of {DEFAULT_CHANNEL_TOLERANCE}, which is under the {STILL_PIXELS} it takes to call something movement. A step that changes nothing is not a failed step, and a change BELOW THE FOLD would not appear here at all: the captures are the viewport."
            ),
            common,
        );
    }
    let within = match &bbox_css {
        None => String::new(),
        Some(b) => format!(", within CSS-pixel box [{}]", b.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")),
    };
    result(
        "moved",
        &format!(
            "{css_changed} CSS pixel(s) of {total} changed ({fraction:.4} of the viewport){within}. This is evidence about the step, not a verdict: iris does not judge whether that was the RIGHT change, and on a page carrying any idle animation it does not distinguish the step's effect from the animation at all (a 40x40 CSS spinner alone measures 486 to 532 changed pixels). The bbox is where to look."
        ),
        common,
    )
}
