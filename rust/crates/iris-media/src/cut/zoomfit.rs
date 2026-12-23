//! `cut.py` 2236-3100: the zoom fit (P7-43), a zoom the live planner refused, performed here as a FIT to a floor or a magnifier INSET, and the report of what was done.
//! A function of DOM rects and of the plan's own crop: no pixel of the film is read to place a fit or an inset.

use iris_verdict::Value;

use super::consts::{
    CORNERS, DIRECTION_DEFAULT_FACTOR, DIRECTION_DEFAULT_ZOOM_SECONDS, DIRECTION_MAX_FACTOR, EASE_SAMPLE_S, FIT_EASE_MAX_S, FIT_EASE_MIN_S, FIT_EPS, FIT_FLOOR_ZOOM, FIT_PADDING, FIT_PLACE_NOTE, FIT_SIDE_MAX,
    INSET_BOX_MAX, INSET_MAG_FLOOR, INSET_MAG_MAX, INSET_MAG_MIN, INSET_MIN_BOX_PX, INSET_PAD, INSET_PAD_MIN_CSS, INSET_SHRINK, LIVE_BAND_FRAC, MAX_ZOOM_FIT, NO_FIT_PHRASE, ZOOM_FIT_PLANNER,
    ZOOM_SECONDS_MAX,
};
use super::draw::{ease, PressMap, Views};
use super::geom::{frac_box, minus_spans, pairs_value, px, rects_overlap, zbox};
use super::plan::Plan;
use super::ramps::{candidates, Obstacle};
use super::trim::FitRow;
use super::util::{cmp_f, d, f, ff, fl, fo, fv, int_or_null, is_true, items, n, num, opt_str, pct_f, pct_g, pmax, pmin, printable, printable_of, round_to, s, sv};

/// `_envelope(t0, d_in, t2, d_out, t)`: how far a fit or an inset is performed at `t`, 0..1.
fn envelope(t0: f64, d_in: f64, t2: f64, d_out: f64, t: f64) -> f64 {
    if t <= t0 {
        return 0.0;
    }
    if d_in > 0.0 && t < t0 + d_in {
        return ease((t - t0) / d_in);
    }
    if t <= t2 {
        return 1.0;
    }
    if d_out > 0.0 && t < t2 + d_out {
        return 1.0 - ease((t - t2) / d_out);
    }
    0.0
}

/// One fit move: `{t0, d_in, t2, d_out, box, index}`.
#[derive(Clone, Copy, Debug)]
pub struct FitMove {
    pub t0: f64,
    pub d_in: f64,
    pub t2: f64,
    pub d_out: f64,
    pub boxed: [f64; 4],
    pub index: usize,
}

/// `_Fits`: the fits the cut performs, as one function of time.
#[derive(Clone, Debug)]
pub struct Fits {
    pub fits: Vec<FitMove>,
}

impl Fits {
    #[must_use]
    pub fn new(mut fits: Vec<FitMove>) -> Fits {
        fits.sort_by(|a, b| cmp_f(a.t0, b.t0));
        Fits { fits }
    }

    /// `amount(t)`: `(envelope, fit)` of the first fit in effect.
    #[must_use]
    pub fn amount(&self, t: f64) -> (f64, Option<&FitMove>) {
        for fm in &self.fits {
            let e = envelope(fm.t0, fm.d_in, fm.t2, fm.d_out, t);
            if e > 0.0 {
                return (e, Some(fm));
            }
        }
        (0.0, None)
    }

    /// `region(t, crop, out)`: `(x, y, w, h)` in source pixels, or `None` where no fit is in effect.
    #[must_use]
    pub fn region(&self, t: f64, crop: (f64, f64), out: (i64, i64)) -> Option<[f64; 4]> {
        let (e, fm) = self.amount(t);
        let fm = fm?;
        let [bx, by, bw, bh] = fm.boxed;
        let (ow, oh) = (out.0 as f64, out.1 as f64);
        Some([crop.0 + (bx - crop.0) * e, crop.1 + (by - crop.1) * e, ow + (bw - ow) * e, oh + (bh - oh) * e])
    }

    #[must_use]
    pub fn breaks(&self, a: f64, b: f64) -> Vec<f64> {
        let mut out = Vec::new();
        for fm in &self.fits {
            for t in [fm.t0, fm.t0 + fm.d_in, fm.t2, fm.t2 + fm.d_out] {
                if a < t && t < b {
                    out.push(t);
                }
            }
            for (start, dur) in [(fm.t0, fm.d_in), (fm.t2, fm.d_out)] {
                if dur > 0.0 {
                    let count = (dur / EASE_SAMPLE_S).ceil() as i64;
                    for i in 1..count {
                        let t = start + dur * i as f64 / count as f64;
                        if a < t && t < b {
                            out.push(t);
                        }
                    }
                }
            }
        }
        out
    }

    /// `page()`: the page's copy: `[[t0, d_in, t2, d_out, box x, y, w, h]]`.
    #[must_use]
    pub fn page(&self) -> Value {
        Value::List(
            self.fits
                .iter()
                .map(|fm| {
                    let mut row = vec![f(round_to(fm.t0, 4)), f(round_to(fm.d_in, 4)), f(round_to(fm.t2, 4)), f(round_to(fm.d_out, 4))];
                    row.extend(fm.boxed.iter().map(|v| f(round_to(*v, 3))));
                    Value::List(row)
                })
                .collect(),
        )
    }
}

/// `fit_for(largest, factor)`: `(kind, side, zoom)` for a zoom target whose largest side is `largest` of the OUTPUT, or `None` for a size that is not a size.
#[must_use]
pub fn fit_for(largest: f64, factor: Option<f64>) -> Option<(&'static str, Option<f64>, Option<f64>)> {
    if !largest.is_finite() || largest <= 0.0 {
        return None;
    }
    let padded = largest * FIT_PADDING;
    if padded > FIT_SIDE_MAX + FIT_EPS {
        return Some(("inset", None, None));
    }
    let mut side = padded;
    if let Some(fc) = factor.filter(|x| *x > 1.0) {
        side = pmax(side, 1.0 / pmin(fc, DIRECTION_MAX_FACTOR));
    }
    side = pmin(side, FIT_SIDE_MAX);
    Some(("fitted", Some(side), Some(1.0 / side)))
}

/// `_box_px(rect, size)`: `(x, y, w, h)` source pixels of a frame-fraction `[x, y, w, h]`, clamped to the frame.
fn box_px(rect: Option<&Value>, size: (f64, f64)) -> Option<[f64; 4]> {
    let Some(Value::List(l)) = rect else { return None };
    if l.len() != 4 {
        return None;
    }
    let vals: Option<Vec<f64>> = l.iter().map(fv).collect();
    let vals = vals?;
    let (x, y, w, h) = (vals[0], vals[1], vals[2], vals[3]);
    if w <= 0.0 || h <= 0.0 {
        return None;
    }
    let (x0, y0, x1, y1) = (pmax(0.0, x), pmax(0.0, y), pmin(1.0, x + w), pmin(1.0, y + h));
    if x1 <= x0 || y1 <= y0 {
        return None;
    }
    Some([x0 * size.0, y0 * size.1, (x1 - x0) * size.0, (y1 - y0) * size.1])
}

/// What a performance's window is: `{t0, t2}` first, then everything `_stage_zoom_fit` adds.
#[derive(Clone, Debug, Default)]
pub struct Window {
    pub t0: f64,
    pub t2: f64,
    pub d_in: f64,
    pub d_out: f64,
    pub t3: f64,
    pub t_step_end: f64,
    pub ease: f64,
    pub limit_by: Option<String>,
    pub limit: Option<f64>,
    pub held_early_s: f64,
    pub shown: Vec<(f64, f64)>,
}

/// A placed magnifier inset: `{corner, box, source, magnification, magnification_asked, source_kind, shrink, centred_on, of, source_union_px}`.
#[derive(Clone, Debug)]
pub struct Inset {
    pub corner: String,
    pub box_: [f64; 4],
    pub source: [f64; 4],
    pub magnification: f64,
    pub magnification_asked: f64,
    pub source_kind: String,
    pub shrink: f64,
    pub centred_on: String,
    pub of: String,
    pub source_union_px: [f64; 4],
}

/// One row of `_zoom_asks`, and what the later stages add to it.
#[derive(Clone, Debug)]
pub struct Ask {
    pub index: usize,
    pub step: String,
    pub n: Value,
    pub state: Option<String>,
    pub source: Option<String>,
    pub factor: Option<f64>,
    pub factor_source: Option<String>,
    pub rect: Option<[f64; 4]>,
    pub rect_source: Option<String>,
    pub acted: Option<[f64; 4]>,
    pub begin: Option<f64>,
    pub end: Option<f64>,
    pub seconds: Option<f64>,
    pub candidate: bool,
    pub why: Option<String>,
    /// `{"crop_side": ...}` of a live zoom whose crop is a box.
    pub zoomed: Option<f64>,
    pub performed: String,
    pub window: Option<Window>,
    /// `largest_side` and `padded_side`, set once a size was judged.
    pub sides: Option<(f64, f64)>,
    pub kind: Option<&'static str>,
    pub side: Option<f64>,
    pub zoom: Option<f64>,
    pub box_src: Option<[f64; 4]>,
    pub fits_shot: bool,
    pub fit_basis: Option<&'static str>,
    pub floor_raised: bool,
    pub boxed: Option<[f64; 4]>,
    pub inset: Option<Inset>,
}

impl Ask {
    fn base(index: usize, step: String, n: Value, state: Option<String>, source: Option<String>) -> Ask {
        Ask {
            index,
            step,
            n,
            state,
            source,
            factor: None,
            factor_source: None,
            rect: None,
            rect_source: None,
            acted: None,
            begin: None,
            end: None,
            seconds: None,
            candidate: false,
            why: None,
            zoomed: None,
            performed: "none".to_string(),
            window: None,
            sides: None,
            kind: None,
            side: None,
            zoom: None,
            box_src: None,
            fits_shot: false,
            fit_basis: None,
            floor_raised: false,
            boxed: None,
            inset: None,
        }
    }
}

/// `_zoom_asks(steps, the_plan, duration)`: one row per step that carries a zoom row: what it asked, and whether the live take performed it.
fn zoom_asks(steps: &[&Value], duration: f64) -> Vec<Ask> {
    let mut rows = Vec::new();
    for (index, row) in steps.iter().enumerate() {
        let zoom = row.get("zoom");
        let Some(zoom @ Value::Dict(_)) = zoom else { continue };
        if !is_true(row.get("ran")) {
            continue;
        }
        let sid = printable_of(Some(row.get("id").unwrap_or(&Value::Null)), 80);
        let nn = int_or_null(row.get("n"));
        let state = match zoom.get("state") {
            Some(Value::Str(st)) if st == "zoomed" || st == "refused" => Some(st.clone()),
            _ => None,
        };
        let source = opt_str(zoom.get("source")).map(|x| printable(x, 40));
        let mut base = Ask::base(index, sid, nn, state.clone(), source);
        if state.as_deref() == Some("zoomed") {
            base.why = Some("the take's own pixels already hold this zoom (the live compositor performed it), so the cut performs nothing on top of it and never doubles it".to_string());
            base.zoomed = zbox(zoom.get("crop")).map(|c| round_to(c[2], 4));
            rows.push(base);
            continue;
        }
        if state.is_none() {
            base.why = Some("the step's zoom row is neither zoomed nor refused, so there is no ask to read".to_string());
            rows.push(base);
            continue;
        }
        let reason = opt_str(zoom.get("reason")).unwrap_or("");
        let mut factor = ff(zoom.get("factor"));
        let zrect_v = zoom.get("rect");
        let recorded_rect = if matches!(zrect_v, Some(Value::List(_))) { box_px(zrect_v, (1.0, 1.0)) } else { None };
        let mut raw_size: Option<f64> = None;
        if recorded_rect.is_some() {
            if let Some(Value::List(l)) = zrect_v {
                if let (Some(rw), Some(rh)) = (l.get(2).and_then(fv), l.get(3).and_then(fv)) {
                    raw_size = Some(pmax(rw, rh));
                }
            }
        }
        let target = row.get("target");
        let acted = frac_box(target.and_then(|t| if matches!(t, Value::Dict(_)) { t.get("rect") } else { None }));
        base.acted = acted.filter(|a| a[2] > 0.0 && a[3] > 0.0);
        let says_no_fit = reason.contains(NO_FIT_PHRASE);
        if factor.is_some_and(|fc| !(1.0 < fc && fc <= DIRECTION_MAX_FACTOR)) {
            factor = None;
        }
        let mut zrect: Option<[f64; 4]> = recorded_rect;
        let mut rect_source: Option<&str> = if zrect.is_some() { Some("zoom") } else { None };
        if zrect.is_none() && matches!(zrect_v, None | Some(Value::Null)) && says_no_fit && base.acted.is_some() {
            zrect = base.acted;
            rect_source = Some("target");
        }
        let candidate;
        if let (Some(fc), Some(zr), Some(_)) = (factor, zrect, recorded_rect) {
            candidate = raw_size.is_some_and(|rs| rs > 1.0 / fc);
            let seen = pmax(zr[2], zr[3]);
            if candidate && seen <= 1.0 / fc {
                let rs = raw_size.unwrap_or(0.0);
                base.why = Some(format!(
                    "the live zoom was refused because its target spans {}% of the frame, over the {}% a {}x shot may show, but only {}% of it is inside the frame (the rest is outside the frame), so the cut has no whole target to fit and performs nothing",
                    pct_f(100.0 * rs, 0),
                    pct_f(100.0 / fc, 0),
                    pct_g(fc),
                    pct_f(100.0 * seen, 0)
                ));
                rows.push(base);
                continue;
            }
        } else {
            candidate = says_no_fit;
        }
        if !candidate {
            let shown = printable(reason, 160);
            base.why = Some(format!(
                "the live zoom was refused for another reason ({}), which is not a target too big for its shot, so the cut performs nothing",
                if shown.is_empty() { "no reason recorded".to_string() } else { shown }
            ));
            rows.push(base);
            continue;
        }
        let mut factor_source = "recorded";
        let factor = match factor {
            Some(fc) => fc,
            None => {
                factor_source = "default";
                DIRECTION_DEFAULT_FACTOR
            }
        };
        let Some(zr) = zrect else {
            base.why = Some("the zoom was refused for not fitting its shot but there is no usable rect for it (the take recorded none, or one that is not a rect, and a step's target rect stands in only on a take that recorded none), so there is nothing to fit".to_string());
            base.factor = Some(factor);
            base.factor_source = Some(factor_source.to_string());
            rows.push(base);
            continue;
        };
        let (st, e) = (ff(row.get("start")), ff(row.get("end")));
        let t_acted = ff(row.get("t_acted"));
        let begin = match (t_acted, st) {
            (Some(ta), Some(sv_)) if ta >= sv_ => Some(ta),
            _ => st,
        };
        let secs = ff(zoom.get("seconds")).unwrap_or(DIRECTION_DEFAULT_ZOOM_SECONDS);
        base.candidate = true;
        base.factor = Some(round_to(factor, 4));
        base.factor_source = Some(factor_source.to_string());
        base.rect = Some([round_to(zr[0], 6), round_to(zr[1], 6), round_to(zr[2], 6), round_to(zr[3], 6)]);
        base.rect_source = rect_source.map(str::to_string);
        base.begin = begin;
        base.end = e;
        base.seconds = Some(pmin(ZOOM_SECONDS_MAX, pmax(0.0, secs)));
        match (begin, e) {
            (Some(b), Some(en)) if en > b => {
                if b >= duration {
                    base.candidate = false;
                    base.why = Some("the step is outside the film".to_string());
                }
            }
            _ => {
                base.candidate = false;
                base.why = Some("the step has no usable film time (its start or end is null), so none is guessed".to_string());
            }
        }
        rows.push(base);
    }
    rows
}

/// `_live_busy(views, t0, t2)`: `(busy_until, held)`.
fn live_busy(views: &Views, t0: f64, t2: f64) -> (f64, bool) {
    let mut busy = t0;
    let mut held = false;
    for m in &views.moves {
        let m_end = m.t0 + m.dur;
        if m_end <= t0 || m.t0 >= t2 {
            continue;
        }
        if m.to != super::consts::IDENTITY_VIEW {
            held = true;
        }
        busy = pmax(busy, m_end);
    }
    (busy, held)
}

/// `_stage_zoom_fit(steps, the_plan, views, hide_rows, duration)`: `(asks, fits)`: fit / inset / none for every step that asked a zoom and the time window it is performed in.
#[must_use]
pub fn stage_zoom_fit(steps: &[&Value], the_plan: &Plan, views: &Views, hide_rows: &[FitRow], duration: f64) -> (Vec<Ask>, Vec<FitMove>) {
    let (out_w, out_h) = the_plan.output_size;
    let src = the_plan.source_size;
    let removed: Vec<(f64, f64)> = the_plan.removed.iter().map(|r| (r.t0, r.t1)).collect();
    let hide: Vec<(f64, f64)> = hide_rows.iter().map(|(a, b, _)| (*a, *b)).collect();
    let mut asks = zoom_asks(steps, duration);
    let mut live: Vec<usize> = Vec::new();
    for ai in 0..asks.len() {
        asks[ai].performed = "none".to_string();
        asks[ai].window = None;
        if !asks[ai].candidate {
            continue;
        }
        let rect_v = asks[ai].rect.map(|r| Value::List(r.iter().map(|v| f(*v)).collect()));
        let Some(zb) = box_px(rect_v.as_ref(), (src.0 as f64, src.1 as f64)) else {
            asks[ai].candidate = false;
            asks[ai].why = Some("the zoom's rect is not a box inside the frame (a zero or negative size, or wholly outside it), so nothing is fitted".to_string());
            continue;
        };
        let largest = pmax(zb[2] / out_w as f64, zb[3] / out_h as f64);
        let Some(decision) = fit_for(largest, asks[ai].factor) else {
            asks[ai].candidate = false;
            asks[ai].why = Some("the zoom's rect has no usable size, so nothing is fitted".to_string());
            continue;
        };
        let (mut t0, t2) = (asks[ai].begin.unwrap_or(0.0), pmin(duration, asks[ai].end.unwrap_or(0.0)));
        let (busy, held) = live_busy(views, t0, t2);
        if held {
            asks[ai].candidate = false;
            asks[ai].why = Some("a live zoom is held inside this step's span (the take's own pixels are already zoomed there), so the cut does not stack a second one on it".to_string());
            continue;
        }
        t0 = pmax(t0, busy);
        asks[ai].sides = Some((round_to(largest, 4), round_to(largest * FIT_PADDING, 4)));
        asks[ai].kind = Some(decision.0);
        asks[ai].side = decision.1;
        asks[ai].zoom = decision.2;
        asks[ai].box_src = Some(zb);
        if decision.0 == "fitted" {
            let want = 1.0 / asks[ai].factor.unwrap_or(1.0);
            asks[ai].fits_shot = largest <= want + FIT_EPS;
            asks[ai].fit_basis = Some(if largest * FIT_PADDING >= want - FIT_EPS { "target" } else { "asked-shot" });
            asks[ai].floor_raised = want > FIT_SIDE_MAX + FIT_EPS && decision.1.unwrap_or(0.0) >= FIT_SIDE_MAX - FIT_EPS && largest * FIT_PADDING < want - FIT_EPS;
        } else if asks[ai].source.as_deref() != Some("locator") && asks[ai].acted.is_none() {
            asks[ai].candidate = false;
            asks[ai].why = Some("the zoom's target is a changed region and the step has no acted element's rect: there is no element to magnify, so the refusal stands".to_string());
            continue;
        }
        asks[ai].window = Some(Window { t0, t2, ..Window::default() });
        live.push(ai);
    }
    // one performance at a time. Walked from the LAST
    live.sort_by(|a, b| {
        let (wa, wb) = (asks[*a].window.as_ref().map_or(0.0, |w| w.t0), asks[*b].window.as_ref().map_or(0.0, |w| w.t0));
        cmp_f(wa, wb).then(asks[*a].index.cmp(&asks[*b].index))
    });
    let mut moves: Vec<f64> = views.moves.iter().map(|m| m.t0).collect();
    moves.sort_by(|a, b| cmp_f(*a, *b));
    let mut next_t0: Option<f64> = None;
    for &ai in live.iter().rev() {
        let (t0, t_end) = {
            let w = asks[ai].window.as_ref().expect("a live ask has a window");
            (w.t0, w.t2)
        };
        let ease_s = pmin(FIT_EASE_MAX_S, pmax(FIT_EASE_MIN_S, asks[ai].seconds.unwrap_or(0.0)));
        let (mut limit, mut limit_by): (Option<f64>, Option<&str>) = (None, None);
        if let Some(nt) = next_t0 {
            limit = Some(nt);
            limit_by = Some("the next zoom performed here");
        }
        for m_t0 in &moves {
            if *m_t0 >= t_end - FIT_EPS {
                if limit.is_none_or(|l| *m_t0 < l) {
                    limit = Some(*m_t0);
                    limit_by = Some("a live zoom");
                }
                break;
            }
        }
        if limit.is_none() && t_end < duration - 1e-6 && t_end + ease_s > duration {
            limit = Some(duration);
            limit_by = Some("the end of the film");
        }
        let (t2, d_out, t3);
        if limit.is_none() && t_end >= duration - 1e-6 {
            (t2, d_out, t3) = (t_end, 0.0, t_end);
        } else {
            t3 = match limit {
                None => t_end + ease_s,
                Some(l) => pmin(t_end + ease_s, l),
            };
            d_out = if t3 - t_end >= ease_s - FIT_EPS { ease_s } else { pmax(FIT_EASE_MIN_S, t3 - t_end) };
            t2 = t3 - d_out;
        }
        let d_in = pmin(ease_s, (t2 - t0) / 2.0);
        if d_in < FIT_EASE_MIN_S - FIT_EPS {
            let tail = match limit_by {
                Some("the next zoom performed here") => format!("the next zoom performed here begins at {} s", pct_f(limit.unwrap_or(0.0), 2)),
                Some("a live zoom") => format!("a live zoom begins at {} s", pct_f(limit.unwrap_or(0.0), 2)),
                _ => format!("the step ends at {} s", pct_f(t_end, 2)),
            };
            asks[ai].candidate = false;
            asks[ai].window = None;
            asks[ai].why = Some(format!(
                "the step's span is too short to ease: after the zoom's own start ({} s) the window left is {} s, and an ease in and an ease back are each at least {} s ({}), so nothing is performed",
                pct_f(t0, 2),
                pct_f(pmax(0.0, t2 - t0), 2),
                pct_g(FIT_EASE_MIN_S),
                tail
            ));
            continue;
        }
        let clipped = limit.is_some_and(|l| t_end + ease_s > l + FIT_EPS);
        {
            let w = asks[ai].window.as_mut().expect("a live ask has a window");
            w.t0 = t0;
            w.t2 = t2;
            w.d_in = d_in;
            w.d_out = d_out;
            w.t3 = t3;
            w.t_step_end = t_end;
            w.ease = ease_s;
            w.limit_by = if clipped { limit_by.map(str::to_string) } else { None };
            w.limit = if clipped { limit } else { None };
            w.held_early_s = if d_out > 0.0 { pmax(0.0, t_end - t2) } else { 0.0 };
        }
        let mut gone = hide.clone();
        gone.extend(removed.iter().copied());
        let shown = minus_spans(t0, t3, &gone);
        if shown.is_empty() {
            let mut kinds: Vec<&str> = hide_rows.iter().filter(|(s0, s1, _)| *s0 < t3 && *s1 > t0).map(|(_, _, k)| k.as_str()).collect();
            kinds.sort_unstable();
            kinds.dedup();
            asks[ai].candidate = false;
            asks[ai].window = None;
            asks[ai].why = Some(if kinds.is_empty() {
                "the whole span falls inside a span the cut removed (a hidden step), so no frame of it is in the output".to_string()
            } else {
                format!("the whole span falls inside a {} span, where the frame is a card or the sign-in shield and nothing is drawn over it", kinds.join(" or "))
            });
            continue;
        }
        if let Some(w) = asks[ai].window.as_mut() {
            w.shown = shown;
        }
        next_t0 = Some(t0);
    }
    let mut fits = Vec::new();
    for &ai in &live {
        if !asks[ai].candidate || asks[ai].window.is_none() {
            continue;
        }
        if asks[ai].kind == Some("fitted") {
            let side = asks[ai].side.unwrap_or(0.0);
            let (bw, bh) = (side * out_w as f64, side * out_h as f64);
            let [zx, zy, zw, zh] = asks[ai].box_src.unwrap_or([0.0; 4]);
            let bx = pmin(pmax(zx + zw / 2.0 - bw / 2.0, 0.0), src.0 as f64 - bw);
            let by = pmin(pmax(zy + zh / 2.0 - bh / 2.0, 0.0), src.1 as f64 - bh);
            asks[ai].performed = "fitted".to_string();
            asks[ai].boxed = Some([bx, by, bw, bh]);
            let w = asks[ai].window.as_ref().expect("checked");
            fits.push(FitMove { t0: w.t0, d_in: w.d_in, t2: w.t2, d_out: w.d_out, boxed: [bx, by, bw, bh], index: asks[ai].index });
        } else {
            asks[ai].performed = "inset".to_string();
        }
    }
    (asks, fits)
}

/// `_inset_source(ask, the_plan, steps, press_by_n, mag, q, fallback_view)`.
struct InsetSource {
    source: [f64; 4],
    boxed: (f64, f64),
    scale: f64,
    kind: &'static str,
    centred_on: &'static str,
    of: &'static str,
}

fn inset_source(ask: &Ask, the_plan: &Plan, press_by_n: &PressMap, mag: f64, q: f64, fallback_view: Option<(f64, f64)>) -> InsetSource {
    let (out_w, out_h) = (the_plan.output_size.0 as f64, the_plan.output_size.1 as f64);
    let (src_w, src_h) = (the_plan.source_size.0 as f64, the_plan.source_size.1 as f64);
    let (bmax_w, bmax_h) = (INSET_BOX_MAX * out_w * q, INSET_BOX_MAX * out_h * q);
    let (frac, of): (Option<[f64; 4]>, &'static str) = if ask.source.as_deref() == Some("locator") && ask.rect.is_some() && ask.rect_source.as_deref() != Some("target") {
        (ask.rect, "locator")
    } else {
        (ask.acted.or(ask.rect), "acted")
    };
    let frac = frac.unwrap_or([0.0; 4]);
    let (ex, ey, ew, eh) = (frac[0] * src_w, frac[1] * src_h, frac[2] * src_w, frac[3] * src_h);
    let mut css_px = 1.0;
    if let Some(fv_) = fallback_view.filter(|v| v.0 > 0.0) {
        css_px = src_w / fv_.0;
    }
    let pw = pmax(ew * (1.0 + 2.0 * INSET_PAD), INSET_PAD_MIN_CSS * css_px);
    let ph = pmax(eh * (1.0 + 2.0 * INSET_PAD), INSET_PAD_MIN_CSS * css_px);
    let scale = pmin(pmin(mag, bmax_w / pw), bmax_h / ph);
    if scale >= INSET_MAG_FLOOR && pw <= src_w && ph <= src_h {
        let (cx, cy) = (ex + ew / 2.0, ey + eh / 2.0);
        let x = pmin(pmax(cx - pw / 2.0, 0.0), src_w - pw);
        let y = pmin(pmax(cy - ph / 2.0, 0.0), src_h - ph);
        return InsetSource { source: [x, y, pw, ph], boxed: (pw * scale, ph * scale), scale, kind: "element", centred_on: "element-centre", of };
    }
    let (mut ww, mut wh) = (bmax_w / mag, bmax_h / mag);
    let mut focus: Option<(f64, f64)> = None;
    let mut centred_on = "click";
    let press = match ask.n {
        Value::Int(k) => press_by_n.iter().find(|(nn, _)| *nn == k).map(|(_, p)| *p),
        _ => None,
    };
    if let (Some(press), Some(v)) = (press, fallback_view) {
        if v.0 > 0.0 && v.1 > 0.0 {
            let (px_, py_) = (press.0 / v.0 * src_w, press.1 / v.1 * src_h);
            if ex <= px_ && px_ <= ex + ew && ey <= py_ && py_ <= ey + eh {
                focus = Some((px_, py_));
            }
        }
    }
    let focus = match focus {
        Some(fc) => fc,
        None => {
            centred_on = "element-centre";
            (ex + ew / 2.0, ey + eh / 2.0)
        }
    };
    ww = pmin(ww, src_w);
    wh = pmin(wh, src_h);
    let x = pmin(pmax(focus.0 - ww / 2.0, 0.0), src_w - ww);
    let y = pmin(pmax(focus.1 - wh / 2.0, 0.0), src_h - wh);
    InsetSource { source: [x, y, ww, wh], boxed: (bmax_w, bmax_h), scale: mag, kind: "window", centred_on, of }
}

/// `_place_insets(asks, the_plan, steps, caps, press_by_n, fallback_view)`: place each `inset` ask; the indexes of the asks that got a box.
pub fn place_insets(asks: &mut [Ask], the_plan: &Plan, steps: &[&Value], caps: &[Value], press_by_n: &PressMap, fallback_view: Option<(f64, f64)>) -> Vec<usize> {
    let (out_w, out_h) = the_plan.output_size;
    let src_h = the_plan.source_size.1 as f64;
    let mut placed = Vec::new();
    for ai in 0..asks.len() {
        if asks[ai].performed != "inset" {
            continue;
        }
        let (a, b) = {
            let w = asks[ai].window.as_ref().expect("an inset ask has a window");
            (w.t0, w.t3)
        };
        if asks[ai].source.as_deref() != Some("locator") && asks[ai].acted.is_none() {
            asks[ai].performed = "none".to_string();
            asks[ai].why = Some("the zoom's target is a changed region and the step has no acted element's rect: there is no element to magnify, so the refusal stands".to_string());
            continue;
        }
        let mag = pmin(INSET_MAG_MAX, pmax(INSET_MAG_MIN, asks[ai].factor.unwrap_or(1.0)));
        let mut times: Vec<f64> = vec![a, b];
        times.extend(the_plan.waypoints.iter().map(|w| w.0).filter(|t| a < *t && *t < b));
        times.sort_by(|x, y| cmp_f(*x, *y));
        times.dedup();
        let crops: Vec<(f64, f64)> = times.iter().map(|t| the_plan.crop_at(*t)).map(|(x, y)| (x as f64, y as f64)).collect();
        let mut obstacles: Vec<Obstacle> = Vec::new();
        for cap in caps {
            let hit = items(cap.get("a")).iter().any(|sp| {
                let l = items(Some(sp));
                num(&l[0]) < b && num(&l[1]) > a
            });
            if hit {
                let r = items(cap.get("r"));
                obstacles.push(("caption".to_string(), [num(&r[0]), num(&r[1]), num(&r[2]), num(&r[3])]));
            }
        }
        let live_band_h = src_h * LIVE_BAND_FRAC;
        for row in steps {
            let Some(capt @ Value::Dict(_)) = row.get("caption") else { continue };
            if let (Some(c0), Some(c1)) = (ff(capt.get("start")), ff(capt.get("end"))) {
                if c0 < b && c1 > a {
                    for (_cx, cy) in &crops {
                        let top = src_h - live_band_h - cy;
                        if top < out_h as f64 {
                            obstacles.push(("live-caption".to_string(), [0.0, pmax(0.0, top), out_w as f64, out_h as f64 - pmax(0.0, top)]));
                        }
                    }
                }
            }
        }
        let mut chosen: Option<(String, [f64; 4], [f64; 4], f64, &'static str, f64, [f64; 4], &'static str, &'static str)> = None;
        for q in INSET_SHRINK {
            let ins = inset_source(&asks[ai], the_plan, press_by_n, mag, q, fallback_view);
            let (bw, bh) = ins.boxed;
            if bw < INSET_MIN_BOX_PX || bh < INSET_MIN_BOX_PX * out_h as f64 / out_w as f64 {
                break;
            }
            let src_out: Vec<[f64; 4]> = crops.iter().map(|(cx, cy)| [ins.source[0] - cx, ins.source[1] - cy, ins.source[2], ins.source[3]]).collect();
            let (mut ux0, mut uy0, mut ux1, mut uy1) = (src_out[0][0], src_out[0][1], src_out[0][0] + src_out[0][2], src_out[0][1] + src_out[0][3]);
            for r in &src_out[1..] {
                ux0 = pmin(ux0, r[0]);
                uy0 = pmin(uy0, r[1]);
                ux1 = pmax(ux1, r[0] + r[2]);
                uy1 = pmax(uy1, r[1] + r[3]);
            }
            let union = [ux0, uy0, ux1 - ux0, uy1 - uy0];
            let centre = (union[0] + union[2] / 2.0, union[1] + union[3] / 2.0);
            let mut ranked: Vec<(f64, usize, usize, String, [f64; 4])> = Vec::new();
            for (order, (corner, rect)) in candidates(bw, bh, out_w as f64, out_h as f64, &obstacles).into_iter().enumerate() {
                let dist = iris_ritual::act::glide::hypot(rect[0] + bw / 2.0 - centre.0, rect[1] + bh / 2.0 - centre.1);
                let ci = CORNERS.iter().position(|c| *c == corner).unwrap_or(0);
                ranked.push((-round_to(dist, 3), ci, order, corner, rect));
            }
            ranked.sort_by(|x, y| cmp_f(x.0, y.0).then(x.1.cmp(&y.1)).then(x.2.cmp(&y.2)));
            for (_d, _c, _o, corner, rect) in ranked {
                if rects_overlap(&rect, &union) {
                    continue;
                }
                if obstacles.iter().any(|(_name, r)| rects_overlap(&rect, r)) {
                    continue;
                }
                chosen = Some((corner, rect, ins.source, ins.scale, ins.kind, q, union, ins.centred_on, ins.of));
                break;
            }
            if chosen.is_some() {
                break;
            }
        }
        let Some((corner, rect, source, magnification, kind, q, union, centred_on, of)) = chosen else {
            asks[ai].performed = "none".to_string();
            asks[ai].why = Some("no corner of the output is free for a magnifier inset: every box size tried overlaps the source it magnifies, a placed caption or the take's own caption band, so none is drawn".to_string());
            continue;
        };
        let r2 = |v: [f64; 4]| [round_to(v[0], 2), round_to(v[1], 2), round_to(v[2], 2), round_to(v[3], 2)];
        asks[ai].inset = Some(Inset {
            corner,
            box_: r2(rect),
            source: r2(source),
            magnification: round_to(magnification, 3),
            magnification_asked: round_to(mag, 3),
            source_kind: kind.to_string(),
            shrink: q,
            centred_on: centred_on.to_string(),
            of: of.to_string(),
            source_union_px: r2(union),
        });
        placed.push(ai);
    }
    placed
}

fn who(ask: &Ask) -> String {
    let (largest, padded) = ask.sides.unwrap_or((0.0, 0.0));
    let sizes = (pct_f(100.0 * largest, 0), pct_f(100.0 * padded, 0), pct_g(FIT_PADDING));
    if ask.rect_source.as_deref() == Some("target") {
        format!("the take recorded no rect for the refused zoom, so the acted element (largest side {}% of the output, {}% with the {} padding) stands in for it, and it", sizes.0, sizes.1, sizes.2)
    } else {
        format!("the zoom's target (largest side {}% of the output, {}% with the {} padding)", sizes.0, sizes.1, sizes.2)
    }
}

fn shot(ask: &Ask) -> String {
    if ask.factor_source.as_deref() == Some("default") {
        format!("the default {}x shot (the take recorded no factor)", pct_g(ask.factor.unwrap_or(0.0)))
    } else {
        format!("the {}x shot the live planner refused", pct_g(ask.factor.unwrap_or(0.0)))
    }
}

fn ease_clause(w: &Window) -> String {
    if w.d_out <= 0.0 {
        return format!("eased in over {} s and held to the end of the film (no frame follows it, so there is no ease back)", pct_f(w.d_in, 2));
    }
    let mut text = format!("eased in over {} s and back out over {} s", pct_f(w.d_in, 2), pct_f(w.d_out, 2));
    if let Some(by) = &w.limit_by {
        text.push_str(&format!(", the ease back clipped at {} s where {} begins", pct_f(w.limit.unwrap_or(0.0), 2), by));
    }
    if w.held_early_s > 1e-6 {
        text.push_str(&format!("; the hold ended {} s before the step did, so the ease back still takes its {} s minimum before then", pct_f(w.held_early_s, 2), pct_g(FIT_EASE_MIN_S)));
    }
    text
}

fn fit_why(ask: &Ask) -> String {
    let w = ask.window.as_ref().expect("a fitted ask has a window");
    let (side, zoom) = (ask.side.unwrap_or(0.0), ask.zoom.unwrap_or(0.0));
    let mut verdict = if !ask.fits_shot {
        format!("{} does not fit {}, and it fits a crop of {} of the output (a zoom of {}, at or over the {}x floor)", who(ask), shot(ask), pct_f(side, 3), pct_f(zoom, 2), pct_g(FIT_FLOOR_ZOOM))
    } else if ask.fit_basis == Some("asked-shot") {
        format!("{} fits {}, so the cut performs that shot around it: a crop of {} of the output (a zoom of {}, the asked factor and never deeper)", who(ask), shot(ask), pct_f(side, 3), pct_f(zoom, 2))
    } else {
        format!("{} fits {} only without its padding, so the crop is the padded target's: {} of the output (a zoom of {}, not deeper than asked)", who(ask), shot(ask), pct_f(side, 3), pct_f(zoom, 2))
    };
    if ask.floor_raised {
        verdict.push_str(&format!("; the asked {}x is under the {}x floor, so the crop is the floor's", pct_g(ask.factor.unwrap_or(0.0)), pct_g(FIT_FLOOR_ZOOM)));
    }
    format!("{verdict}, which is what the cut performs: {}", ease_clause(w))
}

fn inset_what(ins: &Inset) -> String {
    let thing = if ins.of == "acted" { "the acted element" } else { "the zoom's own element" };
    if ins.source_kind == "element" {
        return format!("of {thing}");
    }
    format!("showing a window of {thing} {}", if ins.centred_on == "click" { "around the click" } else { "centred on the element's own centre" })
}

fn inset_why(ask: &Ask) -> String {
    let w = ask.window.as_ref().expect("an inset ask has a window");
    let ins = ask.inset.as_ref().expect("an inset ask has an inset");
    format!(
        "{} is over the {}% a crop may be at the {}x floor, so the frame is not zoomed (a 0.9 to 0.97 move reads as a glitch) and a magnifier inset {} is drawn in the {} corner at {}x, {}",
        who(ask),
        pct_f(100.0 * FIT_SIDE_MAX, 0),
        pct_g(FIT_FLOOR_ZOOM),
        inset_what(ins),
        ins.corner,
        pct_g(ins.magnification),
        ease_clause(w)
    )
}

/// `_band_warnings(asks, steps, the_plan)`: the fitted asks whose crop drops or slices the take's own live caption band (by index in `asks`), and the warnings.
fn band_warnings(asks: &[Ask], steps: &[&Value], the_plan: &Plan) -> (Vec<(usize, &'static str)>, Vec<String>) {
    let (mut states, mut warns) = (Vec::new(), Vec::new());
    let mut spans: Vec<(f64, f64)> = Vec::new();
    for row in steps {
        let Some(capt @ Value::Dict(_)) = row.get("caption") else { continue };
        if !matches!(capt.get("text"), Some(Value::Str(_))) {
            continue;
        }
        if let (Some(c0), Some(c1)) = (ff(capt.get("start")), ff(capt.get("end"))) {
            if c1 > c0 {
                spans.push((c0, c1));
            }
        }
    }
    for (i, ask) in asks.iter().enumerate() {
        if ask.performed != "fitted" || ask.window.is_none() {
            continue;
        }
        let w = ask.window.as_ref().expect("checked");
        let (a, b) = (w.t0, w.t3);
        if !spans.iter().any(|(c0, c1)| *c0 < b && *c1 > a) {
            continue;
        }
        let bx = ask.boxed.unwrap_or([0.0; 4]);
        let band_top = the_plan.source_size.1 as f64 * (1.0 - LIVE_BAND_FRAC);
        let state = if bx[1] + bx[3] <= band_top { "outside the crop" } else { "partly outside the crop" };
        states.push((i, state));
        warns.push(format!(
            "step {}: the take's own live caption band (burned into its pixels, the bottom {}% of the frame) is {} the fit crop from {} s to {} s, so that caption is not whole on screen there and the cut cannot redraw it; a caption with `place` is drawn by the cut and stays whole",
            ask.step,
            pct_f(100.0 * LIVE_BAND_FRAC, 0),
            state.replace(" the crop", ""),
            pct_f(a, 2),
            pct_f(b, 2)
        ));
    }
    (states, warns)
}

fn zoom_row_out(ask: &Ask) -> Value {
    let mut row = d(vec![
        ("step", s(&ask.step)),
        ("n", ask.n.clone()),
        ("zoom_performed", s(&ask.performed)),
        ("live_state", sv(ask.state.as_deref())),
        ("source", sv(ask.source.as_deref())),
        ("why", sv(ask.why.as_deref())),
        ("factor", fo(ask.factor)),
        ("factor_source", sv(ask.factor_source.as_deref())),
        ("rect", ask.rect.map_or(Value::Null, |r| fl(&r))),
        ("rect_source", sv(ask.rect_source.as_deref())),
        ("evidence", Value::Bool(false)),
    ]);
    if let Some(side) = ask.zoomed {
        row.insert("live_crop_side", f(side));
    }
    if let Some((largest, padded)) = ask.sides {
        row.insert("largest_side", f(largest));
        row.insert("padded_side", f(padded));
        row.insert("floor", d(vec![("zoom", f(FIT_FLOOR_ZOOM)), ("crop_side_max", f(round_to(FIT_SIDE_MAX, 4)))]));
    }
    row
}

/// `_zoom_report(asks, the_plan, steps)`: `(block, entries)`: the `drawing.zoom_fit` block and the `drawn` entries for each fit and inset.
pub fn zoom_report(asks: &mut [Ask], the_plan: &Plan, steps: &[&Value]) -> (Value, Vec<Value>) {
    let (out_w, out_h) = the_plan.output_size;
    let (mut entries, mut rows): (Vec<Value>, Vec<Value>) = (Vec::new(), Vec::new());
    let mut counts = [0i64; 3];
    let (band_states, band_warns) = band_warnings(asks, steps, the_plan);
    let src = (the_plan.source_size.0 as f64, the_plan.source_size.1 as f64);
    for (i, ask) in asks.iter_mut().enumerate() {
        let performed = ask.performed.clone();
        if performed == "fitted" {
            ask.why = Some(fit_why(ask));
            let w = ask.window.as_ref().expect("a fitted ask has a window").clone();
            let side = ask.side.unwrap_or(0.0);
            let (largest, padded) = ask.sides.unwrap_or((0.0, 0.0));
            let mut entry = d(vec![
                ("kind", s("fit")),
                ("step", s(&ask.step)),
                ("t0", f(round_to(w.t0, 3))),
                ("t1", f(round_to(w.t3, 3))),
                ("shown", pairs_value(&w.shown)),
                ("rect", px(&ask.boxed.unwrap_or([0.0; 4]), src)),
                ("crop_side", f(round_to(side, 4))),
                ("zoom", f(round_to(ask.zoom.unwrap_or(0.0), 4))),
                ("crop_side_max", f(round_to(FIT_SIDE_MAX, 4))),
                ("largest_side", f(largest)),
                ("padded_side", f(padded)),
                ("factor_asked", fo(ask.factor)),
                ("factor_source", sv(ask.factor_source.as_deref())),
                ("rect_source", sv(ask.rect_source.as_deref())),
                ("fit_basis", sv(ask.fit_basis)),
                ("ease_in_s", f(round_to(w.d_in, 3))),
                ("ease_out_s", f(round_to(w.d_out, 3))),
                ("hold_ended_early_s", f(round_to(w.held_early_s, 3))),
                ("ease_clipped_by", sv(w.limit_by.as_deref())),
                ("why", sv(ask.why.as_deref())),
                ("evidence", Value::Bool(false)),
            ]);
            if let Some((_, st)) = band_states.iter().find(|(j, _)| *j == i) {
                entry.insert("live_caption_band", s(st));
            }
            entries.push(entry);
        } else if performed == "inset" {
            ask.why = Some(inset_why(ask));
            let w = ask.window.as_ref().expect("an inset ask has a window").clone();
            let ins = ask.inset.as_ref().expect("an inset ask has an inset").clone();
            let (largest, padded) = ask.sides.unwrap_or((0.0, 0.0));
            entries.push(d(vec![
                ("kind", s("inset")),
                ("step", s(&ask.step)),
                ("t0", f(round_to(w.t0, 3))),
                ("t1", f(round_to(w.t3, 3))),
                ("shown", pairs_value(&w.shown)),
                ("rect", px(&ins.box_, (out_w as f64, out_h as f64))),
                ("source", px(&ins.source, src)),
                ("magnification", f(ins.magnification)),
                ("magnification_asked", f(ins.magnification_asked)),
                ("source_kind", s(&ins.source_kind)),
                ("centred_on", s(&ins.centred_on)),
                ("of", s(&ins.of)),
                ("corner", s(&ins.corner)),
                ("largest_side", f(largest)),
                ("padded_side", f(padded)),
                ("factor_asked", fo(ask.factor)),
                ("factor_source", sv(ask.factor_source.as_deref())),
                ("rect_source", sv(ask.rect_source.as_deref())),
                ("ease_in_s", f(round_to(w.d_in, 3))),
                ("ease_out_s", f(round_to(w.d_out, 3))),
                ("hold_ended_early_s", f(round_to(w.held_early_s, 3))),
                ("ease_clipped_by", sv(w.limit_by.as_deref())),
                ("why", sv(ask.why.as_deref())),
                ("note", s(FIT_PLACE_NOTE)),
                ("evidence", Value::Bool(false)),
            ]));
        }
        match performed.as_str() {
            "fitted" => counts[0] += 1,
            "inset" => counts[1] += 1,
            _ => counts[2] += 1,
        }
        rows.push(zoom_row_out(ask));
    }
    let omitted = rows.len().saturating_sub(MAX_ZOOM_FIT);
    let block = d(vec![
        ("asked", Value::Bool(true)),
        ("planner", s(ZOOM_FIT_PLANNER)),
        (
            "floor",
            d(vec![
                ("zoom", f(FIT_FLOOR_ZOOM)),
                ("crop_side_max", f(round_to(FIT_SIDE_MAX, 4))),
                ("padding", f(FIT_PADDING)),
                ("largest_side_max", f(round_to(FIT_SIDE_MAX / FIT_PADDING, 4))),
                ("chosen_by", s("a rendered review of fitted moves on the 84% click-opens-a-panel case: 0.95 and 0.90 read as a margin change, 0.85 as drift, 0.80 the first visible re-framing; the motion check of the committed clips is a human's")),
            ]),
        ),
        (
            "ease",
            d(vec![
                ("min_s", f(FIT_EASE_MIN_S)),
                ("max_s", f(FIT_EASE_MAX_S)),
                (
                    "rule",
                    s(&format!(
                        "an ease in and an ease back are each at least {} s or the step is `none` (too short to ease); the ease back never runs into the next performance or a live zoom's ease, and the hold ends early where it must",
                        pct_g(FIT_EASE_MIN_S)
                    )),
                ),
            ]),
        ),
        ("summary", d(vec![("fitted", n(counts[0])), ("inset", n(counts[1])), ("none", n(counts[2]))])),
        ("steps", Value::List(rows.into_iter().take(MAX_ZOOM_FIT).collect())),
        ("steps_omitted", n(omitted as i64)),
        ("warnings", Value::List(band_warns.into_iter().map(|w| s(&w)).collect())),
        (
            "derived_from_timeline_only",
            s("steps[].zoom (state, factor, rect, seconds), steps[].target.rect, steps[].caption (start and end, for the live band warning), cursor.clicks and the plan's own crop; never a pixel of the film"),
        ),
        ("note", s("the live planner refused these zooms (the take records them) and still does: a fit or an inset is performed HERE, in the derived film, and is iris's own pixels")),
    ]);
    (block, entries)
}
