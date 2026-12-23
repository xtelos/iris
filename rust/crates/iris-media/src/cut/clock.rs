//! `cut.py` 449-638: the MEASURED output clock (`Plan.measured_clock`, `_measured_segments`) and the two maps between the take's time and the output's.
//!
//! A clock row is a dict value, not a struct: `dict(row, out_t0_planned=..)` followed by `base.update(out_t0=..)` is a statement about KEY ORDER (an existing key keeps its place, a new one is
//! appended), and [`Value::insert`] has exactly that rule.

use iris_verdict::Value;

use super::plan::Plan;
use super::util::{d, f, fv, num, pmax, round_to, s};

fn fnum(row: &Value, key: &str) -> Option<f64> {
    match row.get(key) {
        Some(Value::Null) | None => None,
        Some(v) => Some(num(v)),
    }
}

/// The `[media_time, output_seconds]` marks the page reported that are usable: a pair of finite numbers whose second is not negative.
fn usable_marks(marks: &Value) -> Vec<(f64, f64)> {
    let mut out = Vec::new();
    if let Value::List(l) = marks {
        for mark in l {
            let Value::List(p) = mark else { continue };
            if p.len() != 2 {
                continue;
            }
            let (Some(m), Some(o)) = (fv(&p[0]), fv(&p[1])) else { continue };
            if o < 0.0 {
                continue;
            }
            out.push((m, o));
        }
    }
    out
}

const WHY_NO_MARK: &str = "no recorder mark was reported for this kept span (no frame was presented inside it, or the pass reported none), so its place on the output's clock is not measured and the plan's value is only `out_t0_planned`";
const WHY_NO_MARK_SEGMENT: &str = "no recorder mark was reported for this stretch (no frame was presented inside it, or the pass reported none), so its place on the output's clock is not measured and the plan's value is only `out_t0_planned`";

impl Plan {
    /// `Plan.measured_clock(marks)`: `(rows, exact)`, `output_clock` with each kept span's start read off what the PASS measured.
    #[must_use]
    pub fn measured_clock(&self, marks: &Value) -> (Vec<Value>, bool) {
        if !self.ramps.is_empty() {
            return self.measured_segments(marks);
        }
        let planned = self.output_clock();
        if self.removed.is_empty() {
            let mut rows = Vec::new();
            for row in &planned {
                let mut r = row.clone();
                r.insert("out_t0_planned", row.get("out_t0").cloned().unwrap_or(Value::Null));
                r.insert("out_t1_planned", row.get("out_t1").cloned().unwrap_or(Value::Null));
                r.insert("drift_s", f(0.0));
                r.insert("first_drawn_t", Value::Null);
                r.insert("source", s("no-removal"));
                r.insert("why", Value::Null);
                rows.push(r);
            }
            let exact = !rows.is_empty();
            return (rows, exact);
        }
        let mut got: Vec<Option<(f64, f64)>> = vec![None; self.kept.len()];
        for (m, o) in usable_marks(marks) {
            for (j, (k0, k1)) in self.kept.iter().enumerate() {
                if k0 - 1e-3 <= m && m < k1 + 1e-3 {
                    if got[j].is_none() {
                        got[j] = Some((m, o));
                    }
                    break;
                }
            }
        }
        let mut rows: Vec<Value> = Vec::new();
        for (j, row) in planned.iter().enumerate() {
            let mut base = row.clone();
            base.insert("out_t0_planned", row.get("out_t0").cloned().unwrap_or(Value::Null));
            base.insert("out_t1_planned", row.get("out_t1").cloned().unwrap_or(Value::Null));
            if let Some((m, o)) = got[j] {
                let (r0, r1, ro0) = (fnum(row, "t0").unwrap_or(0.0), fnum(row, "t1").unwrap_or(0.0), fnum(row, "out_t0").unwrap_or(0.0));
                let out_t0 = round_to(pmax(0.0, o - pmax(0.0, m - r0)), 3);
                base.insert("out_t0", f(out_t0));
                base.insert("out_t1", f(round_to(out_t0 + (r1 - r0), 3)));
                base.insert("drift_s", f(round_to(out_t0 - ro0, 3)));
                base.insert("first_drawn_t", f(round_to(m, 3)));
                base.insert("source", s("recorder-marks"));
                base.insert("why", Value::Null);
            } else {
                base.insert("out_t0", Value::Null);
                base.insert("out_t1", Value::Null);
                base.insert("drift_s", Value::Null);
                base.insert("first_drawn_t", Value::Null);
                base.insert("source", Value::Null);
                base.insert("why", s(WHY_NO_MARK));
            }
            rows.push(base);
        }
        // A span's end is never past the next measured span's start: the output is one monotone clock.
        for i in 0..rows.len().saturating_sub(1) {
            let (a, b) = (fnum(&rows[i], "out_t1"), fnum(&rows[i + 1], "out_t0"));
            if let (Some(a), Some(b)) = (a, b) {
                if a > b {
                    let v = rows[i + 1].get("out_t0").cloned().unwrap_or(Value::Null);
                    rows[i].insert("out_t1", v);
                }
            }
        }
        let exact = rows.iter().all(|r| !matches!(r.get("source"), Some(Value::Null)));
        (rows, exact)
    }

    /// `Plan._measured_segments(marks)`: `measured_clock` for a plan with ramps, read per SEGMENT.
    fn measured_segments(&self, marks: &Value) -> (Vec<Value>, bool) {
        let planned = self.output_clock();
        let mut flat: Vec<(usize, Value)> = Vec::new();
        for (j, row) in planned.iter().enumerate() {
            if let Some(Value::List(segs)) = row.get("segments") {
                for g in segs {
                    flat.push((j, g.clone()));
                }
            }
        }
        let mut got: Vec<Option<(f64, f64)>> = vec![None; flat.len()];
        for (m, o) in usable_marks(marks) {
            for (i, (_j, g)) in flat.iter().enumerate() {
                let (g0, g1) = (fnum(g, "t0").unwrap_or(0.0), fnum(g, "t1").unwrap_or(0.0));
                if g0 - 1e-3 <= m && m < g1 - 1e-3 {
                    if got[i].is_none() {
                        got[i] = Some((m, o));
                    }
                    break;
                }
            }
        }
        let mut segs: Vec<Value> = Vec::new();
        let mut ends: Option<f64> = None;
        for (i, (j, g)) in flat.iter().enumerate() {
            let mut base = g.clone();
            base.insert("out_t0_planned", g.get("out_t0").cloned().unwrap_or(Value::Null));
            base.insert("out_t1_planned", g.get("out_t1").cloned().unwrap_or(Value::Null));
            let (g0, g1, speed, go0) = (fnum(g, "t0").unwrap_or(0.0), fnum(g, "t1").unwrap_or(0.0), fnum(g, "speed").unwrap_or(1.0), fnum(g, "out_t0").unwrap_or(0.0));
            if let Some((m, o)) = got[i] {
                let mut out_t0 = round_to(pmax(0.0, o - pmax(0.0, m - g0) / speed), 3);
                // the first mark of a stretch is presented at the PREVIOUS stretch's rate, so its start can fall before that stretch ends
                let clamped = match ends {
                    Some(e) if out_t0 < e => round_to(e - out_t0, 3),
                    _ => 0.0,
                };
                if clamped > 0.0 {
                    out_t0 = ends.unwrap_or(out_t0);
                }
                base.insert("out_t0", f(out_t0));
                base.insert("out_t1", f(round_to(out_t0 + (g1 - g0) / speed, 3)));
                base.insert("drift_s", f(round_to(out_t0 - go0, 3)));
                base.insert("first_drawn_t", f(round_to(m, 3)));
                base.insert("source", s("recorder-marks"));
                base.insert("why", Value::Null);
                base.insert("kept", Value::Int(*j as i64));
                base.insert("clamped_s", f(clamped));
            } else {
                let prev = segs.last().filter(|p| p.get("kept") == Some(&Value::Int(*j as i64)) && fnum(p, "out_t1").is_some());
                if let Some(prev) = prev {
                    let out_t0 = fnum(prev, "out_t1").unwrap_or(0.0);
                    base.insert("out_t0", f(out_t0));
                    base.insert("out_t1", f(round_to(out_t0 + (g1 - g0) / speed, 3)));
                    base.insert("drift_s", f(round_to(out_t0 - go0, 3)));
                    base.insert("first_drawn_t", Value::Null);
                    base.insert("source", s("chained"));
                    base.insert("why", s("no frame was presented inside this stretch, so it starts where the stretch before it ends"));
                    base.insert("kept", Value::Int(*j as i64));
                    base.insert("clamped_s", f(0.0));
                } else {
                    base.insert("out_t0", Value::Null);
                    base.insert("out_t1", Value::Null);
                    base.insert("drift_s", Value::Null);
                    base.insert("first_drawn_t", Value::Null);
                    base.insert("source", Value::Null);
                    base.insert("kept", Value::Int(*j as i64));
                    base.insert("clamped_s", Value::Null);
                    base.insert("why", s(WHY_NO_MARK_SEGMENT));
                }
            }
            if let Some(e) = fnum(&base, "out_t1") {
                ends = Some(e);
            }
            segs.push(base);
        }
        let mut rows = Vec::new();
        for (j, row) in planned.iter().enumerate() {
            let mine: Vec<&Value> = segs.iter().filter(|g| g.get("kept") == Some(&Value::Int(j as i64))).collect();
            let (first, last) = (mine[0], mine[mine.len() - 1]);
            let g = |v: &Value, k: &str| v.get(k).cloned().unwrap_or(Value::Null);
            rows.push(d(vec![
                ("t0", g(row, "t0")),
                ("t1", g(row, "t1")),
                ("out_t0", g(first, "out_t0")),
                ("out_t1", g(last, "out_t1")),
                ("out_t0_planned", g(row, "out_t0")),
                ("out_t1_planned", g(row, "out_t1")),
                ("drift_s", g(first, "drift_s")),
                ("first_drawn_t", g(first, "first_drawn_t")),
                ("source", g(first, "source")),
                ("why", g(first, "why")),
                ("linear", Value::Bool(mine.iter().all(|x| fnum(x, "speed") == Some(1.0)))),
                (
                    "segments",
                    Value::List(
                        mine.iter()
                            .map(|x| match x {
                                Value::Dict(items) => Value::Dict(items.iter().filter(|(k, _)| k != "kept").cloned().collect()),
                                other => (*other).clone(),
                            })
                            .collect(),
                    ),
                ),
            ]));
        }
        let exact = segs.iter().all(|g| !matches!(g.get("source"), Some(Value::Null)));
        (rows, exact)
    }
}

/// `_clock_segments(rows)`: every `(t0, t1, speed, out_t0, out_t1)` of a clock's rows whose output start is known, in order.
fn clock_segments(rows: &[Value]) -> Vec<(f64, f64, f64, f64, f64)> {
    let mut out = Vec::new();
    for row in rows {
        let own = [row.clone()];
        let segs: &[Value] = match row.get("segments") {
            Some(Value::List(l)) if !l.is_empty() => l,
            _ => &own,
        };
        for g in segs {
            let speed = if row.get("segments").is_some_and(|s| matches!(s, Value::List(l) if !l.is_empty())) { fnum(g, "speed").unwrap_or(1.0) } else { 1.0 };
            if let (Some(o0), Some(o1)) = (fnum(g, "out_t0"), fnum(g, "out_t1")) {
                out.push((fnum(g, "t0").unwrap_or(0.0), fnum(g, "t1").unwrap_or(0.0), speed, o0, o1));
            }
        }
    }
    out
}

/// `map_to_output(rows, t)`: the output second a take time `t` falls at, through a clock's `rows`; `None` for a time in a removed span or a stretch the clock did not measure.
#[must_use]
pub fn map_to_output(rows: &[Value], t: &Value) -> Option<f64> {
    let t = fv(t)?;
    for (t0, t1, speed, o0, o1) in clock_segments(rows) {
        if t0 <= t && t <= t1 {
            // held inside the stretch's own stored output span
            return Some(super::util::pmax(o0, super::util::pmin(o1, o0 + (t - t0) / speed)));
        }
    }
    None
}

/// `map_to_take(rows, out)`: the take second shown at output second `out`: the inverse of [`map_to_output`].
#[must_use]
pub fn map_to_take(rows: &[Value], out: &Value) -> Option<f64> {
    let out = fv(out)?;
    for (t0, _t1, speed, o0, o1) in clock_segments(rows) {
        if o0 <= out && out <= o1 {
            return Some(t0 + (out - o0) * speed);
        }
    }
    None
}
