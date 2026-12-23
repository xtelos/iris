//! `cut.py` 325-640 and 3189-3298: the output size, the [`Plan`] and `plan()`, a pure function of a timeline, an aspect and a flag set: no browser, no clock, no file.

use iris_verdict::Value;
use iris_verdict::pystr;

use super::consts::{ASPECTS, HIDE_PLANNER, MAX_FILM_SECONDS, PLANNER, RAMP_PLANNER, REAL_TIME_BOUND, EASE_TAU_S, MAX_SPEED_CROPS_PER_S, PLAN_HZ};
use super::draw;
use super::geom::{pairs_value, steps_of};
use super::ramps::{place_badges, ramp_spans, speed_label, Ramp};
use super::trim::{self, fit_rect, fit_spans, focus_points, follow, hidden_spans, inside, kept, merged, settle_hidden, trim_spans, HiddenRow, Removed};
use super::util::{d, f, ff, items, n, printable, round_to, s, sv};
use super::{check_cursor_style, CutRefused};

/// `output_size(aspect, source_w, source_h)`: the largest `(w, h)` of the exact `aspect`, both sides even, inside the source; `None` when none fits.
#[must_use]
pub fn output_size(aspect: &str, source_w: i64, source_h: i64) -> Option<(i64, i64)> {
    let (aw, ah) = ASPECTS.iter().find(|(name, _)| *name == aspect).map(|(_, wh)| *wh)?;
    if source_w < 1 || source_h < 1 {
        return None;
    }
    let mut k = (source_w.div_euclid(aw)).min(source_h.div_euclid(ah));
    while k >= 1 {
        if (aw * k) % 2 == 0 && (ah * k) % 2 == 0 {
            return Some((aw * k, ah * k));
        }
        k -= 1;
    }
    None
}

/// One stretch of a kept span at one speed: `{t0, t1, speed, ramp}`.
#[derive(Clone, Copy, Debug)]
pub struct Seg {
    pub t0: f64,
    pub t1: f64,
    pub speed: f64,
    pub ramp: Option<usize>,
}

impl Seg {
    #[must_use]
    pub fn value(&self) -> Value {
        d(vec![("t0", f(self.t0)), ("t1", f(self.t1)), ("speed", f(self.speed)), ("ramp", self.ramp.map_or(Value::Null, |j| n(j as i64)))])
    }
}

/// What the cut will do, decided before any browser exists.
#[derive(Clone, Debug)]
pub struct Plan {
    pub aspect: String,
    pub source_size: (i64, i64),
    pub output_size: (i64, i64),
    pub follow: bool,
    pub duration_s: f64,
    /// `[[t, x, y]]`: the crop's top-left in SOURCE pixels, whole numbers.
    pub waypoints: Vec<trim::Waypoint>,
    pub kept: Vec<(f64, f64)>,
    pub removed: Vec<Removed>,
    pub trim_refused: Vec<Value>,
    pub crop_math: Value,
    pub fit_spans: Vec<(f64, f64)>,
    pub fit_rect: Option<[i64; 4]>,
    /// What the page is given to DRAW (`caps`, `cur`, `rip`, `hide`, ...): an empty dict when nothing is asked.
    pub draw_cfg: Value,
    pub drawn: Vec<Value>,
    pub drawing: Option<Value>,
    pub hidden_steps: Vec<HiddenRow>,
    pub kept_hidden: Vec<Value>,
    pub ramps: Vec<Ramp>,
    pub ramps_refused: Vec<Value>,
    pub ramp_badge: bool,
    pub planner: String,
}

/// `round(sum(...), 3)` where an empty sum is the int 0 (Python's `sum([])`), else a float summed from 0.0.
fn rounded_sum(terms: &[f64]) -> Value {
    if terms.is_empty() {
        return n(0);
    }
    let mut acc = 0.0;
    for t in terms {
        acc += t;
    }
    f(round_to(acc, 3))
}

impl Plan {
    /// `Plan.warnings`: the plan's own warnings (a fit whose crop drops or slices the take's own live caption band).
    #[must_use]
    pub fn warnings(&self) -> Vec<Value> {
        let block = self.drawing.as_ref().and_then(|d| d.get("zoom_fit"));
        match block.and_then(|b| b.get("warnings")) {
            Some(Value::List(l)) => l.clone(),
            _ => Vec::new(),
        }
    }

    /// `Plan.kept_seconds()`.
    #[must_use]
    pub fn kept_seconds(&self) -> Value {
        rounded_sum(&self.kept.iter().map(|(a, b)| b - a).collect::<Vec<_>>())
    }

    /// `Plan.segments()`: each kept span cut at the edges of the ramp pieces inside it.
    #[must_use]
    pub fn segments(&self) -> Vec<Vec<Seg>> {
        let mut out = Vec::new();
        for &(k0, k1) in &self.kept {
            let mut segs = Vec::new();
            let mut at = k0;
            for (j, r) in self.ramps.iter().enumerate() {
                if r.take_t0 < k0 - 1e-6 || r.take_t1 > k1 + 1e-6 {
                    continue;
                }
                if r.take_t0 > at + 1e-9 {
                    segs.push(Seg { t0: round_to(at, 3), t1: r.take_t0, speed: 1.0, ramp: None });
                }
                segs.push(Seg { t0: r.take_t0, t1: r.take_t1, speed: r.speed, ramp: Some(j) });
                at = r.take_t1;
            }
            if k1 > at + 1e-9 {
                segs.push(Seg { t0: round_to(at, 3), t1: k1, speed: 1.0, ramp: None });
            }
            out.push(segs);
        }
        out
    }

    /// `Plan.output_seconds()`.
    #[must_use]
    pub fn output_seconds(&self) -> Value {
        let terms: Vec<f64> = self.segments().iter().flat_map(|segs| segs.iter().map(|g| (g.t1 - g.t0) / g.speed)).collect();
        rounded_sum(&terms)
    }

    /// `Plan.output_clock()`: the PLANNED output clock, one row per kept span.
    #[must_use]
    pub fn output_clock(&self) -> Vec<Value> {
        let mut rows = Vec::new();
        let mut at = 0.0_f64;
        for ((k0, k1), segs) in self.kept.iter().zip(self.segments()) {
            let length = k1 - k0;
            if self.ramps.is_empty() {
                rows.push(d(vec![("t0", f(*k0)), ("t1", f(*k1)), ("out_t0", f(round_to(at, 3))), ("out_t1", f(round_to(at + length, 3)))]));
                at += length;
                continue;
            }
            let mut here = at;
            let mut rows_ = Vec::new();
            for g in &segs {
                let span = (g.t1 - g.t0) / g.speed;
                let mut row = g.value();
                row.insert("out_t0", f(round_to(here, 3)));
                row.insert("out_t1", f(round_to(here + span, 3)));
                rows_.push(row);
                here += span;
            }
            rows.push(d(vec![
                ("t0", f(*k0)),
                ("t1", f(*k1)),
                ("out_t0", f(round_to(at, 3))),
                ("out_t1", f(round_to(here, 3))),
                ("linear", Value::Bool(segs.iter().all(|g| g.speed == 1.0))),
                ("segments", Value::List(rows_)),
            ]));
            at = here;
        }
        rows
    }

    /// `crop_at(plan, t)`: `(x, y)` of the crop's top-left at film time `t`.
    #[must_use]
    pub fn crop_at(&self, t: f64) -> (i64, i64) {
        let pts = &self.waypoints;
        if t <= pts[0].0 {
            return (pts[0].1, pts[0].2);
        }
        let last = pts[pts.len() - 1];
        if t >= last.0 {
            return (last.1, last.2);
        }
        let (mut lo, mut hi) = (0usize, pts.len() - 1);
        while hi - lo > 1 {
            let mid = (lo + hi) / 2;
            if pts[mid].0 <= t {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        let fr = (t - pts[lo].0) / (pts[hi].0 - pts[lo].0);
        let (x0, y0, x1, y1) = (pts[lo].1 as f64, pts[lo].2 as f64, pts[hi].1 as f64, pts[hi].2 as f64);
        (((x0 + (x1 - x0) * fr + 0.5).floor()) as i64, ((y0 + (y1 - y0) * fr + 0.5).floor()) as i64)
    }

    /// `Plan.waypoints_sha256()`: the hash of `json.dumps(waypoints, separators=(",", ":"))`.
    #[must_use]
    pub fn waypoints_sha256(&self) -> String {
        let mut body = String::from("[");
        for (i, w) in self.waypoints.iter().enumerate() {
            if i > 0 {
                body.push(',');
            }
            body.push_str(&format!("[{},{},{}]", pystr::float_repr(w.0), w.1, w.2));
        }
        body.push(']');
        iris_ritual::graduation::sha256_hex(body.as_bytes())
    }

    /// `Plan.summary()`: the JSON-able record of the plan (no waypoint list: its hash and count stand for it).
    #[must_use]
    pub fn summary(&self) -> Value {
        d(vec![
            ("aspect", s(&self.aspect)),
            ("source_size", Value::List(vec![n(self.source_size.0), n(self.source_size.1)])),
            ("output_size", Value::List(vec![n(self.output_size.0), n(self.output_size.1)])),
            ("follow", Value::Bool(self.follow)),
            ("duration_s", f(self.duration_s)),
            ("kept", Value::List(self.kept.iter().map(|(a, b)| d(vec![("t0", f(*a)), ("t1", f(*b))])).collect())),
            ("removed", Value::List(self.removed.iter().map(Removed::value).collect())),
            ("trim_refused", Value::List(self.trim_refused.clone())),
            ("crop_math", self.crop_math.clone()),
        ])
    }

    /// `real_time_bound(the_plan)`: the sentence `timing.real_time_bound` carries.
    #[must_use]
    pub fn real_time_bound(&self) -> String {
        if self.ramps.is_empty() {
            return REAL_TIME_BOUND.to_string();
        }
        let mut speeds: Vec<f64> = Vec::new();
        for r in &self.ramps {
            if !speeds.contains(&r.speed) {
                speeds.push(r.speed);
            }
        }
        speeds.sort_by(|a, b| super::util::cmp_f(*a, *b));
        let list = speeds.iter().map(|v| speed_label(Some(*v))).collect::<Vec<_>>().join(", ");
        format!("the output's length (`output_clock.seconds_expected`) plus the same 70 to 110 ms (measured on cuts without a ramp): the pass plays the take once, at 1x outside its ramps and faster inside them ({list}), so it takes less than the film by what the ramps save")
    }
}

/// `list(trim or [])`: a list's items, a dict's keys and a string's characters (what Python iterates), nothing for a falsy value. A number is not iterable, and the frozen planner raises on it, so
/// no corpus holds one.
fn trim_items(trim: &Value) -> Vec<Value> {
    match trim {
        Value::List(l) => l.clone(),
        Value::Dict(items) => items.iter().map(|(k, _)| Value::Str(k.clone())).collect(),
        Value::Str(text) => text.chars().map(|c| Value::Str(c.to_string())).collect(),
        _ => Vec::new(),
    }
}

/// What a caller may ask of [`plan`] besides the timeline and the aspect.
#[derive(Clone, Debug)]
pub struct PlanOptions {
    /// `source_size`: `(w, h)` in film pixels; `None` reads `timeline.frame`.
    pub source_size: Option<(i64, i64)>,
    /// `trim`: a list of `{t0, t1, why, step}` spans a caller wants removed (a list value, or null).
    pub trim: Value,
    /// `cursor_style`: null or one of `CURSOR_STYLES`.
    pub cursor_style: Value,
    pub zoom_fit: bool,
    pub ramps: bool,
    pub ramp_badge: bool,
}

impl Default for PlanOptions {
    fn default() -> Self {
        PlanOptions { source_size: None, trim: Value::Null, cursor_style: Value::Null, zoom_fit: false, ramps: true, ramp_badge: true }
    }
}

/// `plan(timeline, aspect, source_size, trim, cursor_style, zoom_fit, ramps, ramp_badge)`: the [`Plan`] for cutting a take with this `timeline` to `aspect`. Pure.
pub fn plan(timeline: &Value, aspect: &Value, opts: &PlanOptions) -> Result<Plan, CutRefused> {
    let cursor_style = check_cursor_style(&opts.cursor_style)?;
    let aspect_name = match aspect {
        Value::Str(a) if ASPECTS.iter().any(|(name, _)| name == a) => a.clone(),
        other => {
            let shown = match other {
                Value::Str(a) => iris_script::pyrepr::str_repr(&printable(a, 40)),
                o => iris_script::pyrepr::repr_or_big(o),
            };
            let names: Vec<&str> = ASPECTS.iter().map(|(name, _)| *name).collect();
            return Err(CutRefused::new("refused:aspect", &format!("aspect {shown} is not one of {}", names.join(", "))));
        }
    };
    if !matches!(timeline, Value::Dict(_)) {
        return Err(CutRefused::new("refused:timeline", "the timeline is not an object"));
    }
    let film = timeline.get("film");
    let seconds = match film {
        Some(fm @ Value::Dict(_)) => ff(fm.get("seconds")),
        _ => None,
    };
    let Some(seconds) = seconds.filter(|s| *s > 0.0) else {
        return Err(CutRefused::new("refused:timeline", "the timeline does not say how long the film is"));
    };
    if seconds > MAX_FILM_SECONDS {
        return Err(CutRefused::new("refused:timeline", &format!("the film is {:.1} s and iris cuts at most {} s", seconds, super::util::pct_g(MAX_FILM_SECONDS))));
    }
    let (src_w, src_h) = match opts.source_size {
        Some(sz) => sz,
        None => {
            let frame = timeline.get("frame");
            let dim = |k: &str| -> Option<i64> {
                match frame.and_then(|fr| fr.get(k)) {
                    Some(Value::Int(v)) if *v > 0 => Some(*v),
                    _ => None,
                }
            };
            match (matches!(frame, Some(Value::Dict(_))), dim("width"), dim("height")) {
                (true, Some(w), Some(h)) => (w, h),
                // An integer past `i64` is a legal Python int that the frozen planner would carry on with (a gigantic output); no film has one, and here it is the same refusal as a missing size.
                _ => return Err(CutRefused::new("refused:timeline", "the timeline does not say the film's size")),
            }
        }
    };
    let Some(size) = output_size(&aspect_name, src_w, src_h) else {
        return Err(CutRefused::new("refused:aspect", &format!("a {src_w}x{src_h} film is too small to cut to {aspect_name}")));
    };
    let duration = round_to(seconds, 3);
    let steps = steps_of(timeline)?;
    let (hidden_sp, hidden_rows) = hidden_spans(&steps, duration);
    let trim_list = trim_items(&opts.trim);
    let (removed, refused) = trim_spans(&trim_list, &steps, duration, &hidden_sp);
    let hidden_rows = settle_hidden(&hidden_rows, &removed);
    let (mut points, info) = focus_points(timeline, duration)?;
    // A FOCUS THE CUT NEVER SHOWS MUST NOT STEER THE CROP (P7-40)
    let removed_spans: Vec<(f64, f64)> = removed.iter().map(|r| (r.t0, r.t1)).collect();
    let in_removed = points.iter().filter(|p| inside(&removed_spans, p.0)).count();
    if in_removed > 0 {
        points.retain(|p| !inside(&removed_spans, p.0));
    }
    let (crop_w, crop_h) = size;
    let follow_on = src_w > crop_w || src_h > crop_h;
    let (waypoints, clamped) = follow(&points, duration, crop_w, crop_h, src_w, src_h);
    let (fit_rows, fit_why) = if follow_on { fit_spans(timeline, duration) } else { (Vec::new(), None) };
    let fit_merged = merged(&fit_rows);
    let fit_rect_v = if fit_merged.is_empty() { None } else { Some(fit_rect(size, (src_w, src_h))) };
    let xs: Vec<i64> = waypoints.iter().map(|w| w.1).collect();
    let ys: Vec<i64> = waypoints.iter().map(|w| w.2).collect();
    let range = |v: &[i64]| Value::List(vec![n(*v.iter().min().unwrap_or(&0)), n(*v.iter().max().unwrap_or(&0))]);
    let crop_math = d(vec![
        ("planner", s(PLANNER)),
        ("model", s("first-order ease toward the focus, centred, clamped inside the frame")),
        ("derived_from", s("DOM rects (steps[].target.rect) and cursor samples of the timeline; never pixels")),
        ("follow", Value::Bool(follow_on)),
        ("ease_tau_s", f(EASE_TAU_S)),
        ("max_speed_crops_per_s", f(MAX_SPEED_CROPS_PER_S)),
        ("plan_hz", n(PLAN_HZ)),
        ("crop_size", Value::List(vec![n(crop_w), n(crop_h)])),
        ("frame_size", Value::List(vec![n(src_w), n(src_h)])),
        ("focus_points", n(points.len() as i64)),
        ("focus_sources", info.sources()),
        ("dropped_points", n(info.dropped_points)),
        ("zoomed_steps", n(info.zoomed_steps)),
        ("zoom_ignored", n(info.zoom_ignored)),
        ("zoom_note", s("inside a settled zoom the focus is moved into the zoomed frame and goes back to the frame's own coordinates at the step's end (the recorder's release); the ease back is not modelled")),
        ("cursor_skipped", n(info.cursor_skipped)),
        ("cursor_skipped_why", sv(info.cursor_skipped_why.as_deref())),
        ("centred_for_want_of_focus", Value::Bool(points.is_empty() && follow_on)),
        ("fit_spans", Value::List(fit_rows.iter().map(|(a, b, k)| d(vec![("t0", f(*a)), ("t1", f(*b)), ("why", s(k))])).collect())),
        ("fit_rect", fit_rect_v.map_or(Value::Null, |r| Value::List(r.iter().map(|v| n(*v)).collect()))),
        ("fit_spans_why", sv(fit_why.as_deref())),
        ("fit_note", s("during a title or end card and a sign-in shield the whole frame is drawn scaled down inside the output with bars, so the centred text is whole; nowhere else is anything scaled")),
        ("clamped_samples", clamped.value()),
        ("waypoints", n(waypoints.len() as i64)),
        ("waypoints_sha256", Value::Null),
        ("crop_x_range", range(&xs)),
        ("crop_y_range", range(&ys)),
    ]);
    let kept_hidden: Vec<Value> = hidden_rows
        .iter()
        .filter(|r| !r.trimmed)
        .map(|r| d(vec![("step", s(&r.step)), ("state", sv(r.state.as_deref())), ("why", sv(r.why.as_deref()))]))
        .collect();
    let mut out = Plan {
        aspect: aspect_name,
        source_size: (src_w, src_h),
        output_size: size,
        follow: follow_on,
        duration_s: duration,
        waypoints,
        kept: kept(&removed, duration),
        removed,
        trim_refused: refused,
        crop_math,
        fit_spans: fit_merged,
        fit_rect: fit_rect_v,
        draw_cfg: Value::Dict(Vec::new()),
        drawn: Vec::new(),
        drawing: None,
        hidden_steps: hidden_rows,
        kept_hidden,
        ramps: Vec::new(),
        ramps_refused: Vec::new(),
        ramp_badge: true,
        planner: PLANNER.to_string(),
    };
    if !out.hidden_steps.is_empty() || !out.removed.is_empty() {
        out.planner = HIDE_PLANNER.to_string();
        out.crop_math.insert("planner", s(HIDE_PLANNER));
        out.crop_math.insert("points_in_removed_spans", n(in_removed as i64));
    }
    let sha = out.waypoints_sha256();
    out.crop_math.insert("waypoints_sha256", s(&sha));
    let drawing = draw::plan_drawing(timeline, &steps, &out, duration, cursor_style.as_deref(), opts.zoom_fit);
    if let Some((cfg, drawn, drawing)) = drawing {
        out.draw_cfg = cfg;
        out.drawn = drawn;
        out.drawing = Some(drawing);
    }
    // P7-46. Read AFTER the drawing plan: a badge keeps off the captions and insets that plan placed.
    let asked_ramps = steps.iter().any(|r| r.get("ramp").is_some());
    if asked_ramps {
        let card_rows = fit_spans(timeline, duration).0;
        let mut eases: Vec<(f64, f64)> = Vec::new();
        for key in ["fz", "ins"] {
            for fz in items(out.draw_cfg.get(key)) {
                let l = items(Some(fz));
                let (a0, a1, a2, a3) = (super::util::num(&l[0]), super::util::num(&l[1]), super::util::num(&l[2]), super::util::num(&l[3]));
                if a1 > 0.0 {
                    eases.push((a0, a0 + a1));
                }
                if a3 > 0.0 {
                    eases.push((a2, a2 + a3));
                }
            }
        }
        let (ramps, ramps_refused) = ramp_spans(&steps, duration, &out.removed, &card_rows, opts.ramps, &eases);
        out.ramps = ramps;
        out.ramps_refused = ramps_refused;
        out.ramp_badge = opts.ramp_badge;
        if !out.ramps.is_empty() {
            out.planner = RAMP_PLANNER.to_string();
            out.crop_math.insert("planner", s(RAMP_PLANNER));
            let mut ramps = std::mem::take(&mut out.ramps);
            place_badges(&mut ramps, &out, &steps, out.ramp_badge);
            out.ramps = ramps;
        }
    }
    Ok(out)
}

/// The fit spans as the page is given them: `[[t0, t1]]`.
#[must_use]
pub fn fit_spans_value(plan: &Plan) -> Value {
    pairs_value(&plan.fit_spans)
}

/// `Plan.drawn_list()`.
#[must_use]
pub fn drawn_list(plan: &Plan) -> Value {
    Value::List(plan.drawn.clone())
}
