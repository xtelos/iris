//! The small readers and geometry helpers of `cut.py` section 1 (`_box`, `_centre`, `_viewport`, `_steps_of`, `_minus_spans`, `_px`, ...): pure, over the timeline as a [`Value`].

use iris_verdict::Value;

use super::consts::{MAX_STEPS, ZOOM_SECONDS_MAX};
use super::util::{d, f, ff, fl, fo, is_dict, items, pmax, pmin, round_to, fv};
use super::CutRefused;

/// `_box(crop)`: `(x, y, w, h)` of a zoom crop that is a real box inside the unit square.
#[must_use]
pub fn zbox(crop: Option<&Value>) -> Option<[f64; 4]> {
    let crop = crop?;
    if !matches!(crop, Value::Dict(_)) {
        return None;
    }
    let mut vals = [0.0; 4];
    for (i, k) in ["x", "y", "w", "h"].iter().enumerate() {
        vals[i] = ff(crop.get(k))?;
    }
    let [x, y, w, h] = vals;
    if x < 0.0 || y < 0.0 || w <= 0.0 || h <= 0.0 || x + w > 1.0 + 1e-6 || y + h > 1.0 + 1e-6 {
        return None;
    }
    Some([x, y, w, h])
}

/// `[fv(v) for v in list]` of exactly `n` entries that are all finite.
fn four(v: Option<&Value>, n: usize) -> Option<Vec<f64>> {
    let Some(Value::List(l)) = v else { return None };
    if l.len() != n {
        return None;
    }
    l.iter().map(fv).collect()
}

/// `_centre(rect)`: the centre of a rect object as frame fractions.
#[must_use]
pub fn centre(rect: Option<&Value>) -> Option<(f64, f64)> {
    let rect = rect?;
    if !matches!(rect, Value::Dict(_)) {
        return None;
    }
    let vals = four(rect.get("fractions"), 4)?;
    let c: Vec<f64> = vals.iter().map(|v| pmin(1.0, pmax(0.0, *v))).collect();
    let (x, y, w, h) = (c[0], c[1], c[2], c[3]);
    Some((pmin(1.0, x + w / 2.0), pmin(1.0, y + h / 2.0)))
}

/// `_viewport(steps)`: `(width, height)` in CSS pixels from the first rect that says it.
#[must_use]
pub fn viewport(steps: &[&Value]) -> Option<(f64, f64)> {
    for row in steps {
        let mut reads: Vec<Option<&Value>> = vec![row.get("target")];
        reads.extend(items(row.get("regions")).iter().filter(|r| matches!(r, Value::Dict(_))).map(Some));
        for read in reads {
            let rect = read.and_then(|r| if matches!(r, Value::Dict(_)) { r.get("rect") } else { None });
            let vp = rect.and_then(|r| if matches!(r, Value::Dict(_)) { r.get("viewport_css") } else { None });
            if let Some(vp @ Value::Dict(_)) = vp {
                let (w, h) = (ff(vp.get("width")), ff(vp.get("height")));
                // `if w and h and w > 0 and h > 0`: a zero is falsy, and `w > 0` is the rest of it
                if let (Some(w), Some(h)) = (w, h) {
                    if w != 0.0 && h != 0.0 && w > 0.0 && h > 0.0 {
                        return Some((w, h));
                    }
                }
            }
        }
    }
    None
}

/// `_steps_of(timeline)`: the step rows that are dicts. More than `MAX_STEPS` is a refusal, never a truncation.
pub fn steps_of(timeline: &Value) -> Result<Vec<&Value>, CutRefused> {
    let Some(Value::List(steps)) = timeline.get("steps") else {
        return Err(CutRefused::new("refused:timeline", "the timeline's steps are not a list"));
    };
    if steps.len() > MAX_STEPS {
        return Err(CutRefused::new(
            "refused:too-many-steps",
            &format!("the timeline has {} steps and iris cuts at most {}; none is dropped silently, so the cut is refused", steps.len(), MAX_STEPS),
        ));
    }
    Ok(steps.iter().filter(|r| matches!(r, Value::Dict(_))).collect())
}

/// One settled zoom window: `(t_in, t_out, box)`, keyed by the step's index.
#[derive(Clone, Copy, Debug)]
pub struct ZoomWindow {
    pub index: usize,
    pub t_in: f64,
    pub t_out: f64,
    pub boxed: [f64; 4],
}

/// `_zoom_windows(steps)`: the windows (in step order) and the number of zooms ignored because their crop was not a box.
#[must_use]
pub fn zoom_windows(steps: &[&Value]) -> (Vec<ZoomWindow>, i64) {
    let mut windows = Vec::new();
    let mut ignored = 0;
    for (index, row) in steps.iter().enumerate() {
        let zoom = row.get("zoom");
        let Some(zoom) = zoom.filter(|z| is_dict(Some(z)) && z.get("state") == Some(&Value::Str("zoomed".into()))) else { continue };
        let boxed = zbox(zoom.get("crop"));
        let start = ff(zoom.get("start"));
        let end = ff(row.get("end"));
        let secs = ff(zoom.get("seconds"));
        let (Some(boxed), Some(start), Some(end)) = (boxed, start, end) else {
            ignored += 1;
            continue;
        };
        let t_in = start + pmin(ZOOM_SECONDS_MAX, pmax(0.0, secs.unwrap_or(0.0)));
        if end > t_in {
            windows.push(ZoomWindow { index, t_in, t_out: end, boxed });
        }
    }
    (windows, ignored)
}

/// `_into_zoom(fx, fy, box)`.
#[must_use]
pub fn into_zoom(fx: f64, fy: f64, b: [f64; 4]) -> (f64, f64) {
    let [x, y, w, h] = b;
    (pmin(1.0, pmax(0.0, (fx - x) / w)), pmin(1.0, pmax(0.0, (fy - y) / h)))
}

/// `_frac_box(rect)`: `(x, y, w, h)` frame fractions of a rect object, clamped into [0, 1].
#[must_use]
pub fn frac_box(rect: Option<&Value>) -> Option<[f64; 4]> {
    let rect = rect?;
    if !matches!(rect, Value::Dict(_)) {
        return None;
    }
    let vals = four(rect.get("fractions"), 4)?;
    Some([pmin(1.0, pmax(0.0, vals[0])), pmin(1.0, pmax(0.0, vals[1])), pmin(1.0, pmax(0.0, vals[2])), pmin(1.0, pmax(0.0, vals[3]))])
}

/// `_pair(value)`: `(x, y)` of two finite numbers.
#[must_use]
pub fn pair(v: Option<&Value>) -> Option<(f64, f64)> {
    let Some(Value::List(l)) = v else { return None };
    if l.len() != 2 {
        return None;
    }
    Some((fv(&l[0])?, fv(&l[1])?))
}

/// `_rects_overlap(a, b)` over `[x, y, w, h]`.
#[must_use]
pub fn rects_overlap(a: &[f64; 4], b: &[f64; 4]) -> bool {
    a[0] < b[0] + b[2] && b[0] < a[0] + a[2] && a[1] < b[1] + b[3] && b[1] < a[1] + a[3]
}

/// `_minus_spans(a, b, spans)`: `[a, b]` with each of `spans` taken out, as `[[t0, t1]]` rounded to a millisecond.
#[must_use]
pub fn minus_spans(a: f64, b: f64, spans: &[(f64, f64)]) -> Vec<(f64, f64)> {
    let mut pieces = vec![(a, b)];
    for &(s0, s1) in spans {
        let mut nxt = Vec::new();
        for &(p0, p1) in &pieces {
            if s1 <= p0 || s0 >= p1 {
                nxt.push((p0, p1));
                continue;
            }
            if p0 < s0 {
                nxt.push((p0, s0));
            }
            if s1 < p1 {
                nxt.push((s1, p1));
            }
        }
        pieces = nxt;
    }
    pieces.into_iter().filter(|(p0, p1)| p1 - p0 > 1e-6).map(|(p0, p1)| (round_to(p0, 3), round_to(p1, 3))).collect()
}

/// A span list as the value the sidecar holds: `[[t0, t1], ...]`.
#[must_use]
pub fn pairs_value(rows: &[(f64, f64)]) -> Value {
    Value::List(rows.iter().map(|(a, b)| fl(&[*a, *b])).collect())
}

/// `_px(rect_px, size)`: `{"px": [...2 places], "fractions": [...6 places]}`.
#[must_use]
pub fn px(rect_px: &[f64; 4], size: (f64, f64)) -> Value {
    let (w, h) = size;
    d(vec![
        ("px", fl(&rect_px.iter().map(|v| round_to(*v, 2)).collect::<Vec<_>>())),
        ("fractions", fl(&[round_to(rect_px[0] / w, 6), round_to(rect_px[1] / h, 6), round_to(rect_px[2] / w, 6), round_to(rect_px[3] / h, 6)])),
    ])
}

/// `{"t0": a, "t1": b}` with each an optional float.
#[must_use]
pub fn span_row(a: Option<f64>, b: Option<f64>) -> Value {
    d(vec![("t0", fo(a)), ("t1", fo(b))])
}

/// A float value (shorthand used across the modules).
#[must_use]
pub fn fval(x: f64) -> Value {
    f(x)
}
