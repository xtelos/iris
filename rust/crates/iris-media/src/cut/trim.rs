//! `cut.py` 641-1117 and 3132-3186: the crop follow, the fit spans, the hidden steps, the protected and the removed and kept spans, and the idle spans.

use iris_verdict::Value;

use super::consts::{
    EASE_TAU_S, FIT_KINDS, HIDE_GUARD_S, IDLE_KEEP_AFTER_S, IDLE_KEEP_BEFORE_S, IDLE_MIN_TRIM_S, MAX_CURSOR_SAMPLES, MAX_SPEED_CROPS_PER_S, MAX_TRIMS, PLAN_HZ, SUCCESS_STATES,
};
use super::geom::{centre, into_zoom, steps_of, viewport, zoom_windows};
use super::util::{d, f, ff, fo, fv, is_int_incl_bool, is_true, items, opt_str, pmax, pmin, printable, printable_of, round_to, sv, cmp_f};
use super::CutRefused;

/// A focus point `(t, fx, fy, source)`.
pub type Point = (f64, f64, f64, &'static str);

/// What `_focus_points` counted.
#[derive(Clone, Debug)]
pub struct FocusInfo {
    pub target: i64,
    pub cursor: i64,
    pub zoom_target: i64,
    pub zoom_release: i64,
    pub dropped_points: i64,
    pub zoomed_steps: i64,
    pub zoom_ignored: i64,
    pub cursor_skipped: i64,
    pub cursor_skipped_why: Option<String>,
}

impl FocusInfo {
    /// `info["focus_sources"]`.
    #[must_use]
    pub fn sources(&self) -> Value {
        d(vec![("target", Value::Int(self.target)), ("cursor", Value::Int(self.cursor)), ("zoom-target", Value::Int(self.zoom_target)), ("zoom-release", Value::Int(self.zoom_release))])
    }
}

/// `_focus_points(timeline, duration)`.
pub fn focus_points(timeline: &Value, duration: f64) -> Result<(Vec<Point>, FocusInfo), CutRefused> {
    let steps = steps_of(timeline)?;
    let (windows, ignored) = zoom_windows(&steps);
    let mut info = FocusInfo {
        target: 0,
        cursor: 0,
        zoom_target: 0,
        zoom_release: 0,
        dropped_points: 0,
        zoomed_steps: windows.len() as i64,
        zoom_ignored: ignored,
        cursor_skipped: 0,
        cursor_skipped_why: None,
    };
    let mut points: Vec<Point> = Vec::new();
    let mut plain: Vec<(f64, f64, f64)> = Vec::new();
    let in_film = |t: Option<f64>| t.is_some_and(|t| 0.0 <= t && t <= duration + 1e-6);
    let zoom_box = |t: f64| windows.iter().find(|w| w.t_in <= t && t <= w.t_out).map(|w| w.boxed);

    for (index, row) in steps.iter().enumerate() {
        let target = row.get("target");
        let rect = target.and_then(|t| if matches!(t, Value::Dict(_)) { t.get("rect") } else { None });
        let Some(target) = target.filter(|t| matches!(t, Value::Dict(_))) else { continue };
        if !(is_true(row.get("ran")) && matches!(rect, Some(Value::Dict(_)))) {
            continue;
        }
        let c = centre(rect);
        let mut t = ff(target.get("t"));
        if t.is_none() {
            t = ff(row.get("t_acted"));
        }
        let (Some(c), true) = (c, in_film(t)) else {
            info.dropped_points += 1;
            continue;
        };
        let t = t.unwrap_or(0.0);
        plain.push((t, c.0, c.1));
        let (mut fx, mut fy) = c;
        if let Some(b) = zoom_box(t) {
            (fx, fy) = into_zoom(fx, fy, b);
        }
        points.push((pmin(t, duration), fx, fy, "target"));
        info.target += 1;
        if let Some(w) = windows.iter().find(|w| w.index == index) {
            if w.t_in > t {
                let (zx, zy) = into_zoom(c.0, c.1, w.boxed);
                points.push((pmin(w.t_in, duration), zx, zy, "zoom-target"));
                info.zoom_target += 1;
            }
        }
    }

    let cursor = timeline.get("cursor");
    let samples = cursor.and_then(|c| if matches!(c, Value::Dict(_)) { c.get("samples") } else { None });
    if let Some(Value::List(samples)) = samples {
        if !samples.is_empty() {
            match viewport(&steps) {
                None => {
                    info.cursor_skipped = samples.len() as i64;
                    info.cursor_skipped_why = Some("no rect in the timeline names the viewport size, so the cursor's CSS pixels cannot become frame fractions".to_string());
                }
                Some(view) => {
                    for sample in samples.iter().take(MAX_CURSOR_SAMPLES) {
                        let triple = match sample {
                            Value::List(l) if l.len() >= 3 => (fv(&l[0]), fv(&l[1]), fv(&l[2])),
                            _ => (None, None, None),
                        };
                        let (Some(t), Some(px), Some(py)) = triple else {
                            info.dropped_points += 1;
                            continue;
                        };
                        if !in_film(Some(t)) {
                            info.dropped_points += 1;
                            continue;
                        }
                        let (mut fx, mut fy) = (pmin(1.0, pmax(0.0, px / view.0)), pmin(1.0, pmax(0.0, py / view.1)));
                        plain.push((t, fx, fy));
                        if let Some(b) = zoom_box(t) {
                            (fx, fy) = into_zoom(fx, fy, b);
                        }
                        points.push((pmin(t, duration), fx, fy, "cursor"));
                        info.cursor += 1;
                    }
                }
            }
        }
    }
    // THE ZOOM IS RELEASED AT THE STEP'S END: the crop goes back to the latest focus in the frame's own coordinates.
    for w in &windows {
        let mut last: Option<(f64, f64, f64)> = None;
        for p in &plain {
            if p.0 <= w.t_out && last.is_none_or(|l| p.0 >= l.0) {
                last = Some(*p);
            }
        }
        if let Some(l) = last {
            points.push((pmin(w.t_out, duration), l.1, l.2, "zoom-release"));
            info.zoom_release += 1;
        }
    }
    points.sort_by(|a, b| cmp_f(a.0, b.0));
    Ok((points, info))
}

/// What the clamp did, per side.
#[derive(Clone, Copy, Debug, Default)]
pub struct Clamped {
    pub x_low: i64,
    pub x_high: i64,
    pub y_low: i64,
    pub y_high: i64,
}

impl Clamped {
    #[must_use]
    pub fn value(&self) -> Value {
        d(vec![("x_low", Value::Int(self.x_low)), ("x_high", Value::Int(self.x_high)), ("y_low", Value::Int(self.y_low)), ("y_high", Value::Int(self.y_high))])
    }
}

/// A waypoint: `[round(t, 3), x, y]` (the time a float, the crop's top-left whole pixels).
pub type Waypoint = (f64, i64, i64);

/// `_follow(points, duration, crop_w, crop_h, src_w, src_h)`.
#[must_use]
pub fn follow(points: &[Point], duration: f64, crop_w: i64, crop_h: i64, src_w: i64, src_h: i64) -> (Vec<Waypoint>, Clamped) {
    let (free_x, free_y) = (src_w - crop_w, src_h - crop_h);
    let n = (duration * PLAN_HZ as f64).ceil() as i64;
    let dt = 1.0 / PLAN_HZ as f64;
    let alpha = 1.0 - (-dt / EASE_TAU_S).exp();
    let (crop_wf, crop_hf) = (crop_w as f64, crop_h as f64);
    let (vmax_x, vmax_y) = (MAX_SPEED_CROPS_PER_S * crop_wf * dt, MAX_SPEED_CROPS_PER_S * crop_hf * dt);
    let mut clamped = Clamped::default();

    fn want(f: f64, size: f64, free: i64, low: &mut i64, high: &mut i64) -> f64 {
        let raw = f - size / 2.0;
        if raw < 0.0 {
            *low += 1;
            return 0.0;
        }
        if raw > free as f64 {
            *high += 1;
            return free as f64;
        }
        raw
    }

    let mut out: Vec<Waypoint> = Vec::new();
    let mut k = 0usize;
    let mut cur: Option<(f64, f64)> = None;
    let (srcw, srch) = (src_w as f64, src_h as f64);
    for i in 0..=n {
        let t = pmin(duration, i as f64 * dt);
        let (fx, fy);
        if !points.is_empty() {
            while k + 1 < points.len() && points[k + 1].0 <= t {
                k += 1;
            }
            fx = points[k].1 * srcw;
            fy = points[k].2 * srch;
        } else {
            fx = srcw / 2.0;
            fy = srch / 2.0;
        }
        let dx = if free_x > 0 { want(fx, crop_wf, free_x, &mut clamped.x_low, &mut clamped.x_high) } else { 0.0 };
        let dy = if free_y > 0 { want(fy, crop_hf, free_y, &mut clamped.y_low, &mut clamped.y_high) } else { 0.0 };
        let (mut px, mut py) = match cur {
            None => (dx, dy),
            Some((px, py)) => {
                let step_x = (dx - px) * alpha;
                let step_y = (dy - py) * alpha;
                (px + pmax(-vmax_x, pmin(vmax_x, step_x)), py + pmax(-vmax_y, pmin(vmax_y, step_y)))
            }
        };
        px = pmin(free_x as f64, pmax(0.0, px));
        py = pmin(free_y as f64, pmax(0.0, py));
        cur = Some((px, py));
        out.push((round_to(t, 3), (px + 0.5).floor() as i64, (py + 0.5).floor() as i64));
        if t >= duration {
            break;
        }
    }
    let last = *out.last().expect("the loop runs at least once");
    if last.0 < duration {
        out.push((round_to(duration, 3), last.1, last.2));
    }
    (out, clamped)
}

/// One fit span: `(t0, t1, kind)`.
pub type FitRow = (f64, f64, String);

/// `_fit_spans(timeline, duration)`: `(rows, why)`.
#[must_use]
pub fn fit_spans(timeline: &Value, duration: f64) -> (Vec<FitRow>, Option<String>) {
    let Some(Value::List(gaps)) = timeline.get("film_gaps") else {
        let reason = timeline.get("film_gaps_reason");
        let shown = match reason {
            Some(Value::Str(r)) if !r.is_empty() => printable(r, 160),
            _ => "film_gaps is null".to_string(),
        };
        return (Vec::new(), Some(format!("the timeline could not say where its cards and shields are ({shown}), so none is shown whole")));
    };
    let mut spans: Vec<FitRow> = Vec::new();
    for row in gaps {
        if !matches!(row, Value::Dict(_)) {
            continue;
        }
        let Some(why) = opt_str(row.get("why")).filter(|w| FIT_KINDS.contains(w)) else { continue };
        let (Some(t0), Some(t1)) = (ff(row.get("t0")), ff(row.get("t1"))) else { continue };
        let (t0, t1) = (pmax(0.0, t0), pmin(duration, t1));
        if t1 > t0 {
            spans.push((round_to(t0, 3), round_to(t1, 3), why.to_string()));
        }
    }
    // `spans.sort()` over `(t0, t1, kind)` tuples
    spans.sort_by(|a, b| cmp_f(a.0, b.0).then(cmp_f(a.1, b.1)).then(a.2.cmp(&b.2)));
    (spans, None)
}

/// `_merged(rows)`: `[[t0, t1]]` with the touching and overlapping ones joined.
#[must_use]
pub fn merged(rows: &[FitRow]) -> Vec<(f64, f64)> {
    let mut out: Vec<(f64, f64)> = Vec::new();
    for (a, b, _) in rows {
        match out.last_mut() {
            Some(last) if *a <= last.1 => last.1 = pmax(last.1, *b),
            _ => out.push((*a, *b)),
        }
    }
    out
}

/// `_fit_rect(output, source)`: `[x, y, w, h]` in output pixels, integer arithmetic (Python's floor division).
#[must_use]
pub fn fit_rect(output: (i64, i64), source: (i64, i64)) -> [i64; 4] {
    let (out_w, out_h) = output;
    let (src_w, src_h) = source;
    let (w, h) = if out_w * src_h <= out_h * src_w { (out_w, (src_h * out_w).div_euclid(src_w)) } else { ((src_w * out_h).div_euclid(src_h), out_h) };
    let (w, h) = (1.max(out_w.min(w)), 1.max(out_h.min(h)));
    [(out_w - w).div_euclid(2), (out_h - h).div_euclid(2), w, h]
}

/// One row of `_hidden_spans`' `rows`: `{step, n, state, t0, t1, trimmed, why, still, guard_withheld_by}`.
#[derive(Clone, Debug)]
pub struct HiddenRow {
    pub step: String,
    pub n: Value,
    pub state: Option<String>,
    pub t0: Option<f64>,
    pub t1: Option<f64>,
    pub trimmed: bool,
    pub why: Option<String>,
    pub still: bool,
    pub guard_withheld_by: Option<String>,
}

impl HiddenRow {
    #[must_use]
    pub fn value(&self) -> Value {
        d(vec![
            ("step", Value::Str(self.step.clone())),
            ("n", self.n.clone()),
            ("state", sv(self.state.as_deref())),
            ("t0", fo(self.t0)),
            ("t1", fo(self.t1)),
            ("trimmed", Value::Bool(self.trimmed)),
            ("why", sv(self.why.as_deref())),
            ("still", Value::Bool(self.still)),
            ("guard_withheld_by", sv(self.guard_withheld_by.as_deref())),
        ])
    }
}

fn success(state: Option<&str>) -> bool {
    state.is_some_and(|s| SUCCESS_STATES.contains(&s))
}

/// `_unlocated_neighbour(steps, idx)`.
fn unlocated_neighbour<'a>(steps: &[&'a Value], idx: usize) -> Option<&'a Value> {
    let nxt = *steps.get(idx + 1)?;
    let state = opt_str(nxt.get("state"));
    if !is_true(nxt.get("ran")) || success(state) {
        return None;
    }
    if let (Some(s), Some(e)) = (ff(nxt.get("start")), ff(nxt.get("end"))) {
        if e > s {
            return None;
        }
    }
    Some(nxt)
}

/// `_hidden_spans(steps, duration)`: `(spans, rows)`. A span is a dict value (`{t0, t1, why, step[, withheld]}`), as `_trim_spans` reads it.
#[must_use]
pub fn hidden_spans(steps: &[&Value], duration: f64) -> (Vec<Value>, Vec<HiddenRow>) {
    let mut spans = Vec::new();
    let mut rows = Vec::new();
    for (idx, row) in steps.iter().enumerate() {
        if !is_true(row.get("hidden")) {
            continue;
        }
        let sid = printable_of(Some(row.get("id").unwrap_or(&Value::Null)), 80);
        let state = opt_str(row.get("state")).map(str::to_string);
        let (s, e) = (ff(row.get("start")), ff(row.get("end")));
        let n = match row.get("n") {
            Some(v) if is_int_incl_bool(v) => v.clone(),
            _ => Value::Null,
        };
        let mut entry = HiddenRow {
            step: sid.clone(),
            n,
            state: state.clone(),
            t0: s,
            t1: e,
            trimmed: false,
            why: None,
            still: matches!(row.get("still"), Some(Value::Dict(_))),
            guard_withheld_by: None,
        };
        if !is_true(row.get("ran")) {
            entry.why = Some("the step did not run, so it has no film time to remove".to_string());
        } else if !success(state.as_deref()) {
            // `state or "no state"`: an empty string is as absent as None
            let shown = state.as_deref().filter(|x| !x.is_empty()).unwrap_or("no state");
            entry.why = Some(format!("the step did not succeed ({}), and a step that did not succeed is never hidden", printable(shown, 60)));
        } else if s.is_none() || e.is_none() || e.unwrap_or(0.0) <= s.unwrap_or(0.0) {
            entry.why = Some("the step has no film time (its start or end is null), so none is guessed".to_string());
        } else {
            let (s, e) = (s.unwrap_or(0.0), e.unwrap_or(0.0));
            let (lo, mut hi) = (pmax(0.0, s), pmin(duration, e + HIDE_GUARD_S));
            let held = unlocated_neighbour(steps, idx);
            if let Some(h) = held {
                hi = pmin(duration, e);
                entry.guard_withheld_by = Some(printable_of(Some(h.get("id").unwrap_or(&Value::Null)), 80));
            }
            if hi - lo < 0.001 {
                entry.why = Some("the step is outside the film".to_string());
            } else {
                let mut span = d(vec![("t0", f(lo)), ("t1", f(hi)), ("why", Value::Str("hidden".into())), ("step", Value::Str(sid.clone()))]);
                if let Some(h) = held {
                    let state_h = opt_str(h.get("state"));
                    span.insert(
                        "withheld",
                        d(vec![
                            ("t0", f(round_to(pmin(duration, e), 3))),
                            ("t1", f(round_to(pmin(duration, e + HIDE_GUARD_S), 3))),
                            ("step", sv(entry.guard_withheld_by.as_deref())),
                            ("state", sv(state_h)),
                            ("why", Value::Str("the guard after a hidden step was not applied: the step beside it did not succeed and its film time is not banked (no usable start or end stamp), so the first frames of a step that must be seen whole may sit inside the guard".into())),
                        ]),
                    );
                }
                spans.push(span);
                entry.trimmed = true;
            }
        }
        rows.push(entry);
    }
    (spans, rows)
}

/// `_inside(spans, t)`: half open.
#[must_use]
pub fn inside(spans: &[(f64, f64)], t: f64) -> bool {
    spans.iter().any(|(a, b)| *a <= t && t < *b)
}

/// A removed span row: `{t0, t1, why, step, steps}`.
#[derive(Clone, Debug)]
pub struct Removed {
    pub t0: f64,
    pub t1: f64,
    pub why: String,
    pub step: Option<String>,
    pub steps: Vec<String>,
}

impl Removed {
    #[must_use]
    pub fn value(&self) -> Value {
        d(vec![
            ("t0", f(self.t0)),
            ("t1", f(self.t1)),
            ("why", Value::Str(self.why.clone())),
            ("step", sv(self.step.as_deref())),
            ("steps", Value::List(self.steps.iter().map(|s| Value::Str(s.clone())).collect())),
        ])
    }
}

/// `_settle_hidden(rows, removed)`.
#[must_use]
pub fn settle_hidden(rows: &[HiddenRow], removed: &[Removed]) -> Vec<HiddenRow> {
    rows.iter()
        .map(|row| {
            let mut row = row.clone();
            if row.trimmed {
                let (t0, t1) = (row.t0.unwrap_or(0.0), row.t1.unwrap_or(0.0));
                let mut overlap = 0.0;
                for r in removed {
                    overlap += pmax(0.0, pmin(r.t1, t1 + HIDE_GUARD_S) - pmax(r.t0, t0));
                }
                if overlap < 0.001 {
                    row.trimmed = false;
                    row.why = Some("a step beside it that did not succeed covers its whole span, and a step that did not succeed is never trimmed".to_string());
                }
            }
            row
        })
        .collect()
}

/// A protected span `(start, end, id, state)`.
pub type Protected = (f64, f64, String, Option<String>);

/// `_protected_spans(steps, duration)`.
#[must_use]
pub fn protected_spans(steps: &[&Value], duration: f64) -> Vec<Protected> {
    let mut protected = Vec::new();
    for (idx, row) in steps.iter().enumerate() {
        let state = row.get("state");
        let state_s = opt_str(state);
        if !is_true(row.get("ran")) || success(state_s) {
            continue;
        }
        let (s, e) = (ff(row.get("start")), ff(row.get("end")));
        let Some(s) = s else { continue };
        let e = match e {
            Some(e) => e,
            None => {
                let mut e = duration;
                for nxt in &steps[idx + 1..] {
                    let ns = ff(nxt.get("start"));
                    if let Some(ns) = ns.filter(|ns| *ns > s) {
                        e = pmin(duration, ns);
                        break;
                    }
                }
                e
            }
        };
        if e > s {
            protected.push((s, e, iris_script::pyrepr::str_of(row.get("id").unwrap_or(&Value::Null)), state_s.map(str::to_string)));
        }
    }
    protected
}

/// `sorted(protected)`: tuples compare field by field (a `None` state sorts before any string; Python would raise on that tie and no timeline reaches it).
fn sort_protected(p: &[Protected]) -> Vec<Protected> {
    let mut v = p.to_vec();
    v.sort_by(|a, b| cmp_f(a.0, b.0).then(cmp_f(a.1, b.1)).then(a.2.cmp(&b.2)).then(a.3.cmp(&b.3)));
    v
}

/// `_trim_spans(trim, steps, duration, hidden=...)`: `(removed, trim_refused)`.
#[must_use]
pub fn trim_spans(trim: &[Value], steps: &[&Value], duration: f64, hidden: &[Value]) -> (Vec<Removed>, Vec<Value>) {
    let protected = protected_spans(steps, duration);
    let mut refused: Vec<Value> = Vec::new();
    let mut pieces: Vec<(f64, f64, String, Option<String>)> = Vec::new();
    let asks: Vec<&Value> = hidden.iter().chain(trim.iter().take(MAX_TRIMS)).collect();
    for raw in asks {
        if let Some(w @ Value::Dict(_)) = raw.get("withheld") {
            refused.push(w.clone());
        }
        let (t0, t1) = if matches!(raw, Value::Dict(_)) { (ff(raw.get("t0")), ff(raw.get("t1"))) } else { (None, None) };
        let (Some(t0), Some(t1)) = (t0, t1) else {
            refused.push(d(vec![("t0", fo(t0)), ("t1", fo(t1)), ("step", Value::Null), ("state", Value::Null), ("why", Value::Str("not a span inside the film, so it was not obeyed".into()))]));
            continue;
        };
        if t1 <= 0.0 || t0 >= duration || t1 <= t0 {
            refused.push(d(vec![("t0", f(t0)), ("t1", f(t1)), ("step", Value::Null), ("state", Value::Null), ("why", Value::Str("not a span inside the film, so it was not obeyed".into()))]));
            continue;
        }
        let (t0, t1) = (pmax(0.0, t0), pmin(duration, t1));
        let why = match raw.get("why") {
            Some(Value::Str(w)) if !w.is_empty() => printable(w, 80),
            _ => "trim".to_string(),
        };
        let step = opt_str(raw.get("step")).map(str::to_string);
        let mut spans = vec![(t0, t1)];
        for (p0, p1, pid, pstate) in sort_protected(&protected) {
            let mut nxt = Vec::new();
            for (a, b) in spans {
                let (lo, hi) = (pmax(a, p0), pmin(b, p1));
                if lo >= hi {
                    nxt.push((a, b));
                    continue;
                }
                refused.push(d(vec![
                    ("t0", f(round_to(lo, 3))),
                    ("t1", f(round_to(hi, 3))),
                    ("step", Value::Str(printable(&pid, 80))),
                    ("state", sv(pstate.as_deref())),
                    ("why", Value::Str("a step that did not succeed is never trimmed".into())),
                ]));
                if a < lo {
                    nxt.push((a, lo));
                }
                if hi < b {
                    nxt.push((hi, b));
                }
            }
            spans = nxt;
        }
        for (a, b) in spans {
            if b - a >= 0.001 {
                pieces.push((a, b, why.clone(), step.clone()));
            }
        }
    }
    pieces.sort_by(|p, q| cmp_f(p.0, q.0).then(cmp_f(p.1, q.1)));
    let mut removed: Vec<Removed> = Vec::new();
    for (a, b, why, step) in pieces {
        match removed.last_mut() {
            Some(last) if a <= last.t1 => {
                last.t1 = round_to(pmax(last.t1, b), 3);
                if let Some(st) = &step {
                    if !last.steps.contains(st) {
                        last.steps.push(st.clone());
                    }
                }
            }
            _ => removed.push(Removed { t0: round_to(a, 3), t1: round_to(b, 3), why, step: step.clone(), steps: step.iter().cloned().collect() }),
        }
    }
    (removed, refused)
}

/// `_kept(removed, duration)`: `[(t0, t1)]`.
#[must_use]
pub fn kept(removed: &[Removed], duration: f64) -> Vec<(f64, f64)> {
    let mut out = Vec::new();
    let mut at = 0.0_f64;
    for r in removed {
        if r.t0 > at {
            out.push((round_to(at, 3), r.t0));
        }
        at = pmax(at, r.t1);
    }
    if at < duration {
        out.push((round_to(at, 3), round_to(duration, 3)));
    }
    out
}

/// `_idle_candidates(timeline)`: `(spans, idle gaps, too short)`, each span a `{t0, t1, why: "idle", step: None}` value.
#[must_use]
pub fn idle_candidates(timeline: &Value) -> (Vec<Value>, i64, i64) {
    let gaps = if matches!(timeline, Value::Dict(_)) { timeline.get("film_gaps") } else { None };
    let (mut out, mut idle, mut short) = (Vec::new(), 0, 0);
    for row in items(gaps) {
        if !matches!(row, Value::Dict(_)) || row.get("why") != Some(&Value::Str("idle".into())) {
            continue;
        }
        idle += 1;
        let (Some(t0), Some(t1)) = (ff(row.get("t0")), ff(row.get("t1"))) else {
            short += 1;
            continue;
        };
        let (a, z) = (t0 + IDLE_KEEP_AFTER_S, t1 - IDLE_KEEP_BEFORE_S);
        if z - a > IDLE_MIN_TRIM_S {
            out.push(d(vec![("t0", f(round_to(a, 3))), ("t1", f(round_to(z, 3))), ("why", Value::Str("idle".into())), ("step", Value::Null)]));
        } else {
            short += 1;
        }
    }
    (out, idle, short)
}

fn t0_of(v: &Value) -> f64 {
    super::util::num(v.get("t0").unwrap_or(&Value::Null))
}

/// `idle_spans(timeline, limit)`: the spans `--trim-idle` asks for, the LONGEST `limit` of them in film order.
#[must_use]
pub fn idle_spans(timeline: &Value, limit: usize) -> Vec<Value> {
    let mut out = idle_candidates(timeline).0;
    if out.len() > limit {
        // `sorted(sorted(out, key=lambda r: r["t0"] - r["t1"])[:max(0, limit)], key=lambda r: r["t0"])`
        out.sort_by(|a, b| cmp_f(t0_of(a) - super::util::num(a.get("t1").unwrap_or(&Value::Null)), t0_of(b) - super::util::num(b.get("t1").unwrap_or(&Value::Null))));
        out.truncate(limit);
        out.sort_by(|a, b| cmp_f(t0_of(a), t0_of(b)));
    }
    out
}

/// `idle_account(timeline, limit)`: what `--trim-idle` found, for the sidecar and the result.
#[must_use]
pub fn idle_account(timeline: &Value, limit: usize) -> Value {
    let gaps = if matches!(timeline, Value::Dict(_)) { timeline.get("film_gaps") } else { None };
    let (spans, idle, short) = idle_candidates(timeline);
    let kept_n = spans.len().min(limit);
    let overflow = items(gaps).iter().filter(|g| matches!(g, Value::Dict(_)) && g.get("why") == Some(&Value::Str("overflow".into()))).count() as i64;
    let source = if matches!(timeline, Value::Dict(_)) { opt_str(timeline.get("source")) } else { None };
    let is_list = matches!(gaps, Some(Value::List(_)));
    let note = if !is_list {
        Some("the timeline lists no film gaps, so there is no idle time to remove".to_string())
    } else if source != Some("live") {
        Some("this timeline is not a live take's (`--trim-idle` removes the idle gaps a live take lists), so nothing was removed".to_string())
    } else if idle == 0 {
        Some("the timeline lists no idle gap, so nothing was removed".to_string())
    } else if kept_n == 0 {
        Some(format!("no idle gap has more than {:.1} s left once its first {:.2} s and last {:.2} s are kept, so nothing was removed", IDLE_MIN_TRIM_S, IDLE_KEEP_AFTER_S, IDLE_KEEP_BEFORE_S))
    } else {
        None
    };
    d(vec![
        ("asked", Value::Bool(true)),
        ("timeline_source", sv(source)),
        ("idle_gaps", if is_list { Value::Int(idle) } else { Value::Null }),
        ("overflow_gaps", Value::Int(overflow)),
        ("spans_requested", Value::Int(spans.len() as i64)),
        ("skipped_short", Value::Int(short)),
        ("spans_kept", Value::Int(kept_n as i64)),
        ("dropped_by_cap", Value::Int((spans.len() - kept_n) as i64)),
        ("cap", Value::Int(MAX_TRIMS as i64)),
        ("note", sv(note.as_deref())),
    ])
}
