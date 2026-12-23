//! `cut.py` 1139-1364: speed ramps (the author's `ramp` key on a pause step, and nothing else) and the badge that says so.

use iris_verdict::Value;

use super::consts::{
    INSET_MARGIN, LIVE_BAND_FRAC, MAX_RAMPS, RAMP_BADGE_FONT_FRAC, RAMP_BADGE_FONT_MAX, RAMP_BADGE_FONT_MIN, RAMP_BADGE_MARGIN, RAMP_BADGE_ORDER, RAMP_KINDS, RAMP_MIN_S, RAMP_SPEED_MAX,
    RAMP_SPEED_MIN_EXCLUSIVE, SUCCESS_STATES,
};
use super::geom::rects_overlap;
use super::plan::Plan;
use super::trim::{protected_spans, FitRow, Removed};
use super::util::{d, f, ff, int_or_null, is_true, items, num, opt_str, pct_f, pct_g, pmax, pmin, printable, printable_of, round_int, round_to, sv};

/// `speed_label(speed)`: the badge's text for a speed, `2x`, `3.5x`, `1.25x`.
#[must_use]
pub fn speed_label(speed: Option<f64>) -> String {
    match speed {
        Some(v) => format!("{}x", pct_g(round_to(v, 2))),
        None => "?x".to_string(),
    }
}

/// One ramp: a piece of a kept span the cut plays faster.
#[derive(Clone, Debug)]
pub struct Ramp {
    pub step: Value,
    pub id: String,
    pub take_t0: f64,
    pub take_t1: f64,
    pub speed: f64,
    pub speed_asked: f64,
    pub capped: bool,
    pub state: String,
    /// `None` until `place_badges` has run; `Some(Value::Null)` is a badge that is off.
    pub badge: Option<Value>,
}

impl Ramp {
    /// The row the sidecar carries (`badge` last, as `_place_badges` adds it).
    #[must_use]
    pub fn value(&self) -> Value {
        let mut row = d(vec![
            ("step", self.step.clone()),
            ("id", Value::Str(self.id.clone())),
            ("take_t0", f(self.take_t0)),
            ("take_t1", f(self.take_t1)),
            ("speed", f(self.speed)),
            ("speed_asked", f(self.speed_asked)),
            ("capped", Value::Bool(self.capped)),
            ("state", Value::Str(self.state.clone())),
            ("why", Value::Str("author-marked".into())),
        ]);
        if let Some(b) = &self.badge {
            row.insert("badge", b.clone());
        }
        row
    }
}

fn success(state: Option<&str>) -> bool {
    state.is_some_and(|s| SUCCESS_STATES.contains(&s))
}

/// `_ramp_refusal(row, sid, outcome, why, **more)`.
fn ramp_refusal(row: &Value, sid: &str, outcome: &str, why: &str, more: Vec<(&str, Value)>) -> Value {
    let state = opt_str(row.get("state"));
    let mut out = d(vec![
        ("step", int_or_null(row.get("n"))),
        ("id", Value::Str(sid.to_string())),
        ("kind", Value::Str(printable_of(Some(row.get("kind").unwrap_or(&Value::Null)), 24))),
        ("state", state.map_or(Value::Null, |s| Value::Str(printable(s, 80)))),
        ("outcome", Value::Str(outcome.to_string())),
        ("why", Value::Str(why.to_string())),
    ]);
    for (k, v) in more {
        out.insert(k, v);
    }
    out
}

/// `_failed_neighbours(steps, idx)`: `[{which, id, state, why}]`.
fn failed_neighbours(steps: &[&Value], idx: usize) -> Vec<(Value, String)> {
    let mut found = Vec::new();
    for which in ["previous", "next"] {
        let order: Vec<usize> = if which == "previous" { (0..idx).rev().collect() } else { (idx + 1..steps.len()).collect() };
        for k in order {
            let row = steps[k];
            if !is_true(row.get("ran")) {
                continue;
            }
            let state = opt_str(row.get("state"));
            if !success(state) {
                let sid = printable_of(Some(row.get("id").unwrap_or(&Value::Null)), 80);
                let shown = state.map(|s| printable(s, 80));
                let shown_text = shown.as_deref().filter(|x| !x.is_empty()).unwrap_or("no state").to_string();
                let why = format!("the {which} step did not succeed ({sid}, {shown_text}) and the evidence of a failure sits in the dwell beside it, so this pause is never sped up");
                found.push((d(vec![("which", Value::Str(which.to_string())), ("id", Value::Str(sid)), ("state", sv(shown.as_deref())), ("why", Value::Str(why.clone()))]), why));
            }
            break;
        }
    }
    found
}

fn clip_row(t0: f64, t1: f64, why: &str) -> Value {
    d(vec![("t0", f(t0)), ("t1", f(t1)), ("why", Value::Str(why.to_string()))])
}

/// `_ramp_spans(steps, duration, removed, fit_rows, enabled, eases)`: `(ramps, refused)`.
#[must_use]
pub fn ramp_spans(steps: &[&Value], duration: f64, removed: &[Removed], fit_rows: &[FitRow], enabled: bool, eases: &[(f64, f64)]) -> (Vec<Ramp>, Vec<Value>) {
    let mut ramps: Vec<Ramp> = Vec::new();
    let mut refused: Vec<Value> = Vec::new();
    let protected = protected_spans(steps, duration);
    let mut taken: Vec<(f64, f64)> = Vec::new();
    for (idx, row) in steps.iter().enumerate() {
        let Some(ask) = row.get("ramp") else { continue };
        let sid = printable_of(Some(row.get("id").unwrap_or(&Value::Null)), 80);
        let state = opt_str(row.get("state"));
        let mut refuse = |why: &str, more: Vec<(&str, Value)>| refused.push(ramp_refusal(row, &sid, "refused", why, more));

        if !enabled {
            refuse("the cut was asked not to apply ramps (--no-ramps), so the step plays at the take's own speed", vec![]);
            continue;
        }
        let kind_ok = matches!(row.get("kind"), Some(Value::Str(k)) if RAMP_KINDS.contains(&k.as_str()));
        if !kind_ok {
            refuse(&format!("a ramp applies to a pause span only, never to an action: this is a {} step, played at the take's own speed", printable_of(Some(row.get("kind").unwrap_or(&Value::Null)), 24)), vec![]);
            continue;
        }
        if !is_true(row.get("ran")) {
            refuse("the step did not run, so it has no film time to speed up", vec![]);
            continue;
        }
        if !success(state) {
            refuse(&format!("the step did not succeed ({}), and a step that did not succeed is never sped up", printable(state.unwrap_or("no state"), 60)), vec![]);
            continue;
        }
        let asked = if matches!(ask, Value::Dict(_)) { ff(ask.get("speed")) } else { None };
        let Some(asked) = asked.filter(|a| RAMP_SPEED_MIN_EXCLUSIVE < *a) else {
            refuse(&format!("the ramp's speed is not a number above {}, so the step plays at the take's own speed", pct_g(RAMP_SPEED_MIN_EXCLUSIVE)), vec![]);
            continue;
        };
        let speed = pmin(asked, RAMP_SPEED_MAX);
        let (s, e) = (ff(row.get("start")), ff(row.get("end")));
        let (Some(s), Some(e)) = (s, e) else {
            refuse("the step has no film time (its start or end is null), so none is guessed", vec![]);
            continue;
        };
        if e <= s {
            refuse("the step has no film time (its start or end is null), so none is guessed", vec![]);
            continue;
        }
        let (lo, hi) = (pmax(0.0, s), pmin(duration, e));
        if hi - lo < 0.001 {
            refuse("the step is outside the film", vec![]);
            continue;
        }
        let near = failed_neighbours(steps, idx);
        if !near.is_empty() {
            let why = near.iter().map(|(_, w)| w.as_str()).collect::<Vec<_>>().join("; ");
            refuse(&why, vec![("neighbours", Value::List(near.iter().map(|(v, _)| v.clone()).collect()))]);
            continue;
        }
        let mut pieces: Vec<(f64, f64)> = vec![(lo, hi)];
        let mut clipped: Vec<Value> = Vec::new();
        let mut blockers: Vec<(f64, f64, String)> = Vec::new();
        for r in removed {
            blockers.push((r.t0, r.t1, "a span the cut removed (a hidden step or a trim): the trim wins".to_string()));
        }
        for (a, b, k) in fit_rows {
            blockers.push((*a, *b, format!("a {}: the whole frame is shown there and a ramp never covers it", if k == "card" { "title or end card" } else { "sign-in shield" })));
        }
        for (p0, p1, pid, _) in &protected {
            blockers.push((*p0, *p1, format!("a step that did not succeed ({}): never sped up", printable(pid, 60))));
        }
        for (a, b) in eases {
            blockers.push((*a, *b, format!("a zoom fit's or inset's ease ({} s of the take): played at a ramp's speed it would be a snap, so it keeps the take's own", pct_f(b - a, 2))));
        }
        for (a, b) in &taken {
            blockers.push((*a, *b, "another ramp".to_string()));
        }
        blockers.sort_by(|x, y| super::util::cmp_f(x.0, y.0).then(super::util::cmp_f(x.1, y.1)));
        for (b0, b1, why) in &blockers {
            let mut nxt = Vec::new();
            for &(p0, p1) in &pieces {
                if *b1 <= p0 || *b0 >= p1 {
                    nxt.push((p0, p1));
                    continue;
                }
                clipped.push(clip_row(round_to(pmax(p0, *b0), 3), round_to(pmin(p1, *b1), 3), why));
                if p0 < *b0 {
                    nxt.push((p0, *b0));
                }
                if *b1 < p1 {
                    nxt.push((*b1, p1));
                }
            }
            pieces = nxt;
            if pieces.is_empty() {
                break;
            }
        }
        let mut kept_pieces: Vec<(f64, f64)> = Vec::new();
        for (p0, p1) in pieces {
            let (p0, p1) = (round_to(p0, 3), round_to(p1, 3));
            if p1 - p0 >= RAMP_MIN_S {
                kept_pieces.push((p0, p1));
            } else {
                clipped.push(clip_row(p0, p1, &format!("shorter than {} s, too brief to ramp", pct_g(RAMP_MIN_S))));
            }
        }
        let room = MAX_RAMPS.saturating_sub(ramps.len());
        if kept_pieces.len() > room {
            for (p0, p1) in &kept_pieces[room..] {
                clipped.push(clip_row(*p0, *p1, &format!("more than {MAX_RAMPS} ramps in one cut: the rest play at the take's own speed")));
            }
            kept_pieces.truncate(room);
        }
        if kept_pieces.is_empty() {
            let why = if clipped.is_empty() {
                "nothing of the step's span is left to ramp".to_string()
            } else {
                let mut whys: Vec<String> = clipped.iter().filter_map(|c| c.get("why").and_then(|w| w.as_str()).map(str::to_string)).collect();
                whys.sort();
                whys.dedup();
                format!("nothing of the step's span is left to ramp: {}", whys.join("; "))
            };
            let first: Vec<Value> = clipped.iter().take(8).cloned().collect();
            refused.push(ramp_refusal(row, &sid, "refused", &why, vec![("clipped", Value::List(first))]));
            continue;
        }
        for (p0, p1) in kept_pieces {
            taken.push((p0, p1));
            ramps.push(Ramp {
                step: int_or_null(row.get("n")),
                id: sid.clone(),
                take_t0: p0,
                take_t1: p1,
                speed,
                speed_asked: asked,
                capped: asked > RAMP_SPEED_MAX,
                state: state.unwrap_or("").to_string(),
                badge: None,
            });
        }
        if !clipped.is_empty() {
            let first: Vec<Value> = clipped.iter().take(8).cloned().collect();
            refused.push(ramp_refusal(row, &sid, "clipped", "part of the step's span was taken out of the ramp and the rest is ramped", vec![("clipped", Value::List(first))]));
        }
    }
    // `ramps.sort(key=lambda r: (r["take_t0"], r["take_t1"]))`
    ramps.sort_by(|a, b| super::util::cmp_f(a.take_t0, b.take_t0).then(super::util::cmp_f(a.take_t1, b.take_t1)));
    (ramps, refused)
}

/// `_badge_geometry(out_w, out_h, label)`: `(font px, w, h)`, whole pixels.
#[must_use]
pub fn badge_geometry(out_w: i64, out_h: i64, label: &str) -> (i64, i64, i64) {
    let _ = out_w;
    let fs = RAMP_BADGE_FONT_MAX.min(RAMP_BADGE_FONT_MIN.max(round_int(out_h as f64 * RAMP_BADGE_FONT_FRAC)));
    let len = label.chars().count() as f64;
    (fs, round_int(len * fs as f64 * 0.62 + fs as f64), round_int(fs as f64 * 1.5))
}

/// A named obstacle rect `(name, [x, y, w, h])`.
pub type Obstacle = (String, [f64; 4]);

/// `_badge_obstacles(a, b, the_plan, steps)`.
#[must_use]
pub fn badge_obstacles(a: f64, b: f64, the_plan: &Plan, steps: &[&Value]) -> Vec<Obstacle> {
    let (out_w, out_h) = the_plan.output_size;
    let src_h = the_plan.source_size.1;
    let mut found: Vec<Obstacle> = Vec::new();
    let cfg = &the_plan.draw_cfg;
    for cap in items(cfg.get("caps")) {
        let hit = items(cap.get("a")).iter().any(|s| {
            let l = items(Some(s));
            num(&l[0]) < b && num(&l[1]) > a
        });
        if hit {
            let r = items(cap.get("r"));
            found.push(("caption".to_string(), [num(&r[0]), num(&r[1]), num(&r[2]), num(&r[3])]));
        }
    }
    for ins in items(cfg.get("ins")) {
        let l = items(Some(ins));
        if num(&l[0]) < b && num(&l[2]) + num(&l[3]) > a {
            found.push(("inset".to_string(), [num(&l[8]), num(&l[9]), num(&l[10]), num(&l[11])]));
        }
    }
    let live_h = src_h as f64 * LIVE_BAND_FRAC;
    let mut times: Vec<f64> = vec![a, b];
    times.extend(the_plan.waypoints.iter().map(|w| w.0).filter(|t| a < *t && *t < b));
    times.sort_by(|x, y| super::util::cmp_f(*x, *y));
    times.dedup();
    for row in steps {
        let capt = row.get("caption");
        let Some(capt @ Value::Dict(_)) = capt else { continue };
        let (c0, c1) = (ff(capt.get("start")), ff(capt.get("end")));
        if let (Some(c0), Some(c1)) = (c0, c1) {
            if c0 < b && c1 > a {
                for t in &times {
                    let top = src_h as f64 - live_h - the_plan.crop_at(*t).1 as f64;
                    if top < out_h as f64 {
                        found.push(("live-caption".to_string(), [0.0, pmax(0.0, top), out_w as f64, out_h as f64 - pmax(0.0, top)]));
                    }
                }
            }
        }
    }
    found
}

/// `_candidates(box_w, box_h, out_w, out_h, obstacles)`: where a box may sit, `[(label, [x, y, w, h])]`, in a stable order.
#[must_use]
pub fn candidates(box_w: f64, box_h: f64, out_w: f64, out_h: f64, obstacles: &[Obstacle]) -> Vec<(String, [f64; 4])> {
    let (mx, my) = (INSET_MARGIN * out_w, INSET_MARGIN * out_h);
    let xs = [out_w - mx - box_w, mx];
    let mut ys = vec![out_h - my - box_h, my];
    for (_name, r) in obstacles {
        ys.push(r[1] - my - box_h);
        ys.push(r[1] + r[3] + my);
    }
    let mut out = Vec::new();
    let mut seen: Vec<(f64, f64)> = Vec::new();
    for y in &ys {
        for x in &xs {
            if *x < mx - 1e-6 || *y < my - 1e-6 || *x + box_w > out_w - mx + 1e-6 || *y + box_h > out_h - my + 1e-6 {
                continue;
            }
            let key = (round_to(*x, 3), round_to(*y, 3));
            if seen.contains(&key) {
                continue;
            }
            seen.push(key);
            let horiz = if *x + box_w / 2.0 >= out_w / 2.0 { "right" } else { "left" };
            let vert = if *y + box_h / 2.0 >= out_h / 2.0 { "bottom" } else { "top" };
            out.push((format!("{vert}-{horiz}"), [*x, *y, box_w, box_h]));
        }
    }
    out
}

/// One option of `_place_badges`: its label and rect, with which of the four numbers are ints (a corner is whole pixels, a slid candidate has float `x` and `y`).
struct Option_ {
    name: String,
    rect: [f64; 4],
    whole_xy: bool,
}

/// `_place_badges(ramps, the_plan, steps, on)`: give each ramp its `badge`.
pub fn place_badges(ramps: &mut [Ramp], the_plan: &Plan, steps: &[&Value], on: bool) {
    let (out_w, out_h) = the_plan.output_size;
    for r in ramps.iter_mut() {
        if !on {
            r.badge = Some(Value::Null);
            continue;
        }
        let label = speed_label(Some(r.speed));
        let (fs, w, h) = badge_geometry(out_w, out_h, &label);
        let m = round_int(RAMP_BADGE_MARGIN * out_w.min(out_h) as f64);
        let corner = |name: &str| -> [i64; 4] {
            match name {
                "top-right" => [out_w - m - w, m, w, h],
                "top-left" => [m, m, w, h],
                "bottom-right" => [out_w - m - w, out_h - m - h, w, h],
                _ => [m, out_h - m - h, w, h],
            }
        };
        let obstacles = badge_obstacles(r.take_t0, r.take_t1, the_plan, steps);
        let mut options: Vec<Option_> = RAMP_BADGE_ORDER
            .iter()
            .map(|n| {
                let c = corner(n);
                Option_ { name: (*n).to_string(), rect: [c[0] as f64, c[1] as f64, c[2] as f64, c[3] as f64], whole_xy: true }
            })
            .collect();
        let have: Vec<(f64, f64)> = options.iter().map(|o| (round_to(o.rect[0], 3), round_to(o.rect[1], 3))).collect();
        for (label_, rect) in candidates(w as f64, h as f64, out_w as f64, out_h as f64, &obstacles) {
            if !have.contains(&(round_to(rect[0], 3), round_to(rect[1], 3))) {
                options.push(Option_ { name: format!("{label_}-clear-of-obstacle"), rect, whole_xy: false });
            }
        }
        let mut best: Option<(String, [f64; 4], bool, f64)> = None;
        for o in &options {
            let mut area = 0.0;
            for (_n, ob) in &obstacles {
                if rects_overlap(&o.rect, ob) {
                    area += (pmin(o.rect[0] + o.rect[2], ob[0] + ob[2]) - pmax(o.rect[0], ob[0])) * (pmin(o.rect[1] + o.rect[3], ob[1] + ob[3]) - pmax(o.rect[1], ob[1]));
                }
            }
            if best.as_ref().is_none_or(|b| area < b.3 - 1e-9) {
                best = Some((o.name.clone(), o.rect, o.whole_xy, area));
            }
            if area <= 1e-9 {
                break;
            }
        }
        let (name, rect, whole_xy, area) = best.expect("four corners are always options");
        // `[round(v, 2) for v in best_rect]`: a whole number stays an int, a float is rounded
        let rect_value = if whole_xy {
            Value::List(rect.iter().map(|v| Value::Int(*v as i64)).collect())
        } else {
            Value::List(vec![f(round_to(rect[0], 2)), f(round_to(rect[1], 2)), Value::Int(rect[2] as i64), Value::Int(rect[3] as i64)])
        };
        let mut names: Vec<String> = obstacles.iter().map(|(n, _)| n.clone()).collect();
        names.sort();
        names.dedup();
        r.badge = Some(d(vec![
            ("text", Value::Str(label)),
            ("place", Value::Str(name)),
            ("rect", rect_value),
            ("font_px", Value::Int(fs)),
            ("clear", Value::Bool(area <= 1e-9)),
            ("obstacles", Value::List(names.into_iter().map(Value::Str).collect())),
        ]));
    }
}
