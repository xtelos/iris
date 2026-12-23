//! `cut.py` 1367-2233 and 2791-2916: what the cut DRAWS (P7-42b): placed captions, a restyled cursor, a ripple per click, and the plan of all of it (`_plan_drawing`). Pure, and from the timeline
//! only: no pixel of the film exists here.

use iris_verdict::Value;

use super::consts::{
    BREAKPOINTS_MAX, CAPTION_ADVANCE_EM, CAPTION_BAND_MAX, CAPTION_CHARS_MAX, CAPTION_FILL, CAPTION_FONT_FRAC, CAPTION_FONT_MAX, CAPTION_FONT_MIN, CAPTION_INK, CAPTION_MARGIN, CAPTION_MAX_LINES,
    CAPTION_PLACES, CAPTION_TIE_PX, CLICKS_MAX, CURSOR_COLOUR, CURSOR_EDGE, CURSOR_GLIDE_GAP_S, DRAW_PLANNER, EASE_SAMPLE_S, IDENTITY_VIEW, INSET_BORDER, INSET_EDGE, LIVE_BAND_FRAC,
    MAX_CAPTIONS, MAX_CURSOR_SAMPLES, MAX_NOT_DRAWN, MAX_RIPPLES, OVERLAP_EPS, PRESS_SLACK_PX, RIPPLE_SECONDS, SCROLL_EPS_PX, VIEW_EASE_MAX_S, ZOOM_SECONDS_MAX,
};
use super::east_asian::WIDE;
use super::geom::{frac_box, minus_spans, pair, pairs_value, px, rects_overlap, viewport, zbox};
use super::plan::Plan;
use super::trim::{fit_spans, merged, inside, FitRow};
use super::util::{
    bisect_left, bisect_right, cmp_f, d, f, ff, fl, fo, fv, int_or_null, is_true, items, n, pct_f, pct_g, pmax, pmin, printable_of, round_to, rstrip, s, split_ws, sv,
};
use super::zoomfit::{place_insets, stage_zoom_fit, zoom_report, Fits};

/// `measure(line)`: a line's width in measure units: one per character, two for a wide East Asian one (and, as `unicodedata` 13 has it, for an unassigned code point).
#[must_use]
pub fn measure(line: &str) -> usize {
    line.chars().map(|c| if is_wide(c as u32) { 2 } else { 1 }).sum()
}

fn is_wide(c: u32) -> bool {
    WIDE.binary_search_by(|&(lo, hi)| {
        if c < lo {
            std::cmp::Ordering::Greater
        } else if c > hi {
            std::cmp::Ordering::Less
        } else {
            std::cmp::Ordering::Equal
        }
    })
    .is_ok()
}

fn split_word(word: &str, max_units: usize) -> Vec<String> {
    let (mut out, mut cur, mut used) = (Vec::new(), String::new(), 0usize);
    for ch in word.chars() {
        let w = measure(&ch.to_string());
        if !cur.is_empty() && used + w > max_units {
            out.push(std::mem::take(&mut cur));
            used = 0;
        }
        cur.push(ch);
        used += w;
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn with_ellipsis(line: &str, max_units: usize) -> String {
    let dots = &"..."[..1.max(3.min(max_units))];
    let mut line = rstrip(line).to_string();
    while !line.is_empty() && measure(&line) + dots.len() > max_units {
        line.pop();
        line = rstrip(&line).to_string();
    }
    format!("{line}{dots}")
}

/// `wrap_caption(safe, max_units, max_lines)`: `(lines, cut)`: `safe` greedily wrapped on spaces into lines of at most `max_units`, a word longer than a line split, and at most `max_lines` lines
/// with the last one ending `...` where text was left.
#[must_use]
pub fn wrap_caption(safe: &str, max_units: i64, max_lines: i64) -> (Vec<String>, bool) {
    let (max_units, max_lines) = (1.max(max_units) as usize, 1.max(max_lines) as usize);
    let (mut lines, mut cur): (Vec<String>, String) = (Vec::new(), String::new());
    for word in split_ws(safe) {
        let pieces = if measure(word) > max_units { split_word(word, max_units) } else { vec![word.to_string()] };
        for piece in pieces {
            if cur.is_empty() {
                cur = piece;
            } else if measure(&cur) + 1 + measure(&piece) <= max_units {
                cur.push(' ');
                cur.push_str(&piece);
            } else {
                lines.push(std::mem::take(&mut cur));
                cur = piece;
            }
        }
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    if lines.len() <= max_lines {
        return (lines, false);
    }
    let mut kept: Vec<String> = lines.into_iter().take(max_lines).collect();
    let last = kept.len() - 1;
    kept[last] = with_ellipsis(&kept[last], max_units);
    (kept, true)
}

/// `vtt._spell(line)`: a C1 control, a bidi embedding, override or isolate spelled `\xNN`.
fn spell(line: &str) -> String {
    line.chars()
        .map(|c| {
            let o = c as u32;
            if (0x80..=0x9F).contains(&o) || (0x202A..=0x202E).contains(&o) || (0x2066..=0x2069).contains(&o) { format!("\\x{o:02x}") } else { c.to_string() }
        })
        .collect()
}

/// `_caption_text(raw)`: `(safe, cut)` for a timeline caption's text.
#[must_use]
pub fn caption_text(raw: Option<&Value>) -> (String, bool) {
    let Some(Value::Str(raw)) = raw else { return (String::new(), false) };
    let whole = iris_verdict::text::flat(raw, None, true).into_string();
    let mut bounded = iris_verdict::text::flat(raw, Some(CAPTION_CHARS_MAX), true).into_string();
    let flat_cut = bounded.chars().count() < whole.chars().count();
    if flat_cut {
        bounded = format!("{}...", rstrip(&bounded));
    }
    (spell(&bounded), flat_cut)
}

/// Python's `float // float` (CPython's `float_floor_div`), for the positive operands the band's line count uses.
fn floordiv(a: f64, b: f64) -> f64 {
    let m = a % b;
    let div = (a - m) / b;
    let (m, div) = if m != 0.0 && ((b < 0.0) != (m < 0.0)) { (m + b, div - 1.0) } else { (m, div) };
    let _ = m;
    if div != 0.0 {
        let fl = div.floor();
        if div - fl > 0.5 { fl + 1.0 } else { fl }
    } else {
        0.0_f64.copysign(a / b)
    }
}

/// The band's metrics (`_band_metrics`).
#[derive(Clone, Copy, Debug)]
pub struct Metrics {
    pub font_px: i64,
    pub line_px: i64,
    pub pad: i64,
    pub margin_px: i64,
    pub max_units: i64,
    pub max_lines: i64,
}

/// `_band_metrics(out_w, out_h)`.
#[must_use]
pub fn band_metrics(out_w: i64, out_h: i64) -> Metrics {
    let fs = CAPTION_FONT_MAX.min(CAPTION_FONT_MIN.max(super::util::round_int(out_h as f64 * CAPTION_FONT_FRAC)));
    let line_px = super::util::round_int(fs as f64 * 1.25);
    let pad = super::util::round_int(fs as f64 * 0.5);
    let mx = super::util::round_int(out_w as f64 * CAPTION_MARGIN);
    let max_units = 4.max(((out_w - 2 * mx) as f64 / (fs as f64 * CAPTION_ADVANCE_EM)) as i64);
    let max_lines = 1.max(CAPTION_MAX_LINES.min(floordiv(out_h as f64 * CAPTION_BAND_MAX - 2.0 * pad as f64, line_px as f64) as i64));
    Metrics { font_px: fs, line_px, pad, margin_px: mx, max_units, max_lines }
}

/// The compositor's `ease(t)`: cubic in-out on [0, 1].
#[must_use]
pub fn ease(k: f64) -> f64 {
    if k < 0.5 { 4.0 * k * k * k } else { 1.0 - (-2.0 * k + 2.0).powf(3.0) / 2.0 }
}

/// One move of the zoom view: it eases from `frm` to `to` over `dur` seconds from `t0`.
#[derive(Clone, Copy, Debug)]
pub struct Move {
    pub t0: f64,
    pub dur: f64,
    pub frm: [f64; 4],
    pub to: [f64; 4],
}

/// `_Views`: the zoom view over the film. `at(t)` is `(x, y, w, h)` of the frame the view shows at film time `t`.
#[derive(Clone, Debug)]
pub struct Views {
    pub moves: Vec<Move>,
    starts: Vec<f64>,
}

impl Views {
    #[must_use]
    pub fn new(steps: &[&Value]) -> Views {
        let mut events: Vec<(f64, f64, [f64; 4])> = Vec::new();
        for row in steps {
            let zoom = row.get("zoom");
            let Some(zoom) = zoom.filter(|z| matches!(z, Value::Dict(_)) && z.get("state") == Some(&Value::Str("zoomed".into()))) else { continue };
            let boxed = zbox(zoom.get("crop"));
            let (start, end, secs) = (ff(zoom.get("start")), ff(row.get("end")), ff(zoom.get("seconds")));
            let (Some(boxed), Some(start), Some(end)) = (boxed, start, end) else { continue };
            let sec = secs.unwrap_or(0.0);
            if end <= start + pmin(ZOOM_SECONDS_MAX, pmax(0.0, sec)) {
                continue;
            }
            let dur = pmin(VIEW_EASE_MAX_S, pmax(0.0, sec));
            events.push((start, dur, boxed));
            events.push((end, dur, IDENTITY_VIEW));
        }
        events.sort_by(|a, b| cmp_f(a.0, b.0));
        let mut v = Views { moves: Vec::new(), starts: Vec::new() };
        for (t, dur, to) in events {
            let frm = v.eval(t);
            v.moves.push(Move { t0: t, dur, frm, to });
        }
        v.starts = v.moves.iter().map(|m| m.t0).collect();
        v
    }

    fn at_move(m: &Move, t: f64) -> [f64; 4] {
        let k = if m.dur <= 0.0 { 1.0 } else { pmin(1.0, pmax(0.0, (t - m.t0) / m.dur)) };
        if k >= 1.0 {
            return m.to;
        }
        let e = ease(k);
        let mut out = [0.0; 4];
        for i in 0..4 {
            out[i] = m.frm[i] + (m.to[i] - m.frm[i]) * e;
        }
        out
    }

    fn eval(&self, t: f64) -> [f64; 4] {
        let mut lo: Option<usize> = None;
        for (index, m) in self.moves.iter().enumerate() {
            if m.t0 <= t {
                lo = Some(index);
            } else {
                break;
            }
        }
        match lo {
            None => IDENTITY_VIEW,
            Some(i) => Self::at_move(&self.moves[i], t),
        }
    }

    /// `at(t, left)`: the view at `t`; `left` is the LIMIT FROM THE LEFT (a move of 0 s is a jump, and the cell that ends at the jump is walked in the view it was in).
    #[must_use]
    pub fn at(&self, t: f64, left: bool) -> [f64; 4] {
        if self.moves.is_empty() {
            return IDENTITY_VIEW;
        }
        let at = if left { bisect_left(&self.starts, t) } else { bisect_right(&self.starts, t) };
        if at == 0 {
            return IDENTITY_VIEW;
        }
        Self::at_move(&self.moves[at - 1], t)
    }

    #[must_use]
    pub fn is_identity(&self, t: f64) -> bool {
        self.at(t, false) == IDENTITY_VIEW
    }

    /// `breaks(a, b)`: times strictly inside `(a, b)` where the view changes regime.
    #[must_use]
    pub fn breaks(&self, a: f64, b: f64) -> Vec<f64> {
        let mut out = Vec::new();
        for m in &self.moves {
            if a < m.t0 && m.t0 < b {
                out.push(m.t0);
            }
            if m.dur > 0.0 {
                let end = m.t0 + m.dur;
                if a < end && end < b {
                    out.push(end);
                }
                let steps = (m.dur / EASE_SAMPLE_S).ceil() as i64;
                for i in 1..steps {
                    let ti = m.t0 + m.dur * i as f64 / steps as f64;
                    if a < ti && ti < b {
                        out.push(ti);
                    }
                }
            }
        }
        out
    }

    /// `page_moves()`: the page's copy of the moves: `[[t0, duration, from x, y, w, h, to x, y, w, h]]`.
    #[must_use]
    pub fn page_moves(&self) -> Value {
        Value::List(
            self.moves
                .iter()
                .map(|m| {
                    let mut row = vec![f(round_to(m.t0, 4)), f(round_to(m.dur, 4))];
                    row.extend(m.frm.iter().map(|v| f(round_to(*v, 6))));
                    row.extend(m.to.iter().map(|v| f(round_to(*v, 6))));
                    Value::List(row)
                })
                .collect(),
        )
    }
}

/// `view_at(page_moves, t)`: `(x, y, w, h)` of the view at `t` from [`Views::page_moves`], the Python mirror of the page's `viewAt`.
#[must_use]
pub fn view_at(page_moves: &Value, t: f64) -> [f64; 4] {
    let moves = items(Some(page_moves));
    let mut lo: Option<usize> = None;
    for (index, mv) in moves.iter().enumerate() {
        if super::util::num(&items(Some(mv))[0]) <= t {
            lo = Some(index);
        } else {
            break;
        }
    }
    let Some(lo) = lo else { return IDENTITY_VIEW };
    let mv: Vec<f64> = items(Some(&moves[lo])).iter().map(super::util::num).collect();
    let dur = mv[1];
    let k = if dur <= 0.0 { 1.0 } else { pmin(1.0, pmax(0.0, (t - mv[0]) / dur)) };
    if k >= 1.0 {
        return [mv[6], mv[7], mv[8], mv[9]];
    }
    let e = ease(k);
    let mut out = [0.0; 4];
    for i in 0..4 {
        out[i] = mv[2 + i] + (mv[6 + i] - mv[2 + i]) * e;
    }
    out
}

/// `_breakpoints(segments, waypoints, views, extra, fits)`: the film times a caption's target is followed at.
fn breakpoints(segments: &[(f64, f64)], waypoints: &[super::trim::Waypoint], views: &Views, extra: &[f64], fits: Option<&Fits>) -> Vec<f64> {
    let (mut must, mut optional): (Vec<f64>, Vec<f64>) = (Vec::new(), Vec::new());
    for &(a, b) in segments {
        must.push(a);
        must.push(b);
        must.extend(views.breaks(a, b));
        must.extend(extra.iter().copied().filter(|t| a < *t && *t < b));
        if let Some(fts) = fits {
            must.extend(fts.breaks(a, b));
        }
        optional.extend(waypoints.iter().map(|w| w.0).filter(|t| a < *t && *t < b));
    }
    if must.len() + optional.len() > BREAKPOINTS_MAX {
        let room = BREAKPOINTS_MAX.saturating_sub(must.len());
        if room > 0 {
            let stride = (optional.len() as f64 / room as f64).ceil() as usize;
            optional = optional.iter().copied().step_by(stride.max(1)).collect();
        } else {
            optional = Vec::new();
        }
    }
    let mut all: Vec<f64> = must;
    all.extend(optional);
    all.sort_by(|a, b| cmp_f(*a, *b));
    all.dedup();
    all
}

type Scroll = (Option<(f64, f64)>, Option<(f64, f64)>, Option<f64>);

/// `_read_scroll(read)`: `(scroll, viewport, t)` of a read's rect (each `None` where the rect does not say), or `None`.
fn read_scroll(read: Option<&Value>) -> Option<Scroll> {
    let read = read.filter(|r| matches!(r, Value::Dict(_)))?;
    let rect = read.get("rect").filter(|r| matches!(r, Value::Dict(_)))?;
    let vp = rect.get("viewport_css");
    let mut view = None;
    if let Some(vp @ Value::Dict(_)) = vp {
        if let (Some(w), Some(h)) = (ff(vp.get("width")), ff(vp.get("height"))) {
            if w != 0.0 && h != 0.0 && w > 0.0 && h > 0.0 {
                view = Some((w, h));
            }
        }
    }
    Some((pair(rect.get("scroll")), view, ff(read.get("t"))))
}

/// `_css_box(rect)`: `(x, y, w, h)` CSS pixels of the box the element had before any clip.
fn css_box(rect: Option<&Value>) -> Option<[f64; 4]> {
    let rect = rect.filter(|r| matches!(r, Value::Dict(_)))?;
    for key in ["css_unclipped", "css"] {
        if let Some(Value::List(vals)) = rect.get(key) {
            if vals.len() == 4 {
                let nums: Vec<Option<f64>> = vals.iter().map(fv).collect();
                if nums.iter().all(Option::is_some) {
                    return Some([nums[0].unwrap_or(0.0), nums[1].unwrap_or(0.0), nums[2].unwrap_or(0.0), nums[3].unwrap_or(0.0)]);
                }
            }
        }
    }
    None
}

/// A piece of where the target is: `(t_from, t_to, (x0, y0, x1, y1))` in viewport fractions (a `None` bound is open).
pub type Piece = (Option<f64>, Option<f64>, [f64; 4]);

/// `_target_pieces(index, row, steps, press, fallback_view)`: `(pieces, known, basis, moved)`.
fn target_pieces(index: usize, row: &Value, steps: &[&Value], press: Option<(f64, f64)>, fallback_view: Option<(f64, f64)>) -> (Vec<Piece>, bool, &'static str, Option<bool>) {
    let target = row.get("target");
    let rect = target.and_then(|t| if matches!(t, Value::Dict(_)) { t.get("rect") } else { None });
    let Some(fr) = frac_box(rect) else { return (Vec::new(), false, "no-rect", None) };
    let after = [fr[0], fr[1], fr[0] + fr[2], fr[1] + fr[3]];
    let (scroll_a, vp, _t) = read_scroll(target).unwrap_or((None, None, None));
    let vp = vp.or(fallback_view);
    let css = css_box(rect);
    let t_a = ff(row.get("t_action"));
    let t_z = ff(row.get("t_acted"));
    let start = ff(row.get("start"));
    let a0 = t_a.or(start);

    let mut prior: Option<((f64, f64), f64)> = None;
    for earlier in &steps[..index] {
        let mut reads: Vec<Option<&Value>> = vec![earlier.get("target")];
        reads.extend(items(earlier.get("regions")).iter().filter(|r| matches!(r, Value::Dict(_))).map(Some));
        for read in reads {
            let got = read_scroll(read);
            let Some((Some(sc), gv, Some(gt))) = got else { continue };
            if let (Some(vp), Some(gv)) = (vp, gv) {
                if (gv.0 - vp.0).abs() > 1.0 || (gv.1 - vp.1).abs() > 1.0 {
                    continue;
                }
            }
            if prior.is_none_or(|p| gt >= p.1) {
                prior = Some((sc, gt));
            }
        }
    }

    let (mut basis, mut moved, mut before, mut known): (Option<&'static str>, bool, Option<[f64; 4]>, bool) = (None, false, None, true);
    if let (Some(prior), Some(sa), Some(vp)) = (prior, scroll_a, vp) {
        let (dx, dy) = (sa.0 - prior.0 .0, sa.1 - prior.0 .1);
        basis = Some("previous-read");
        if pmax(dx.abs(), dy.abs()) > SCROLL_EPS_PX {
            moved = true;
            before = Some([after[0] + dx / vp.0, after[1] + dy / vp.1, after[2] + dx / vp.0, after[3] + dy / vp.1]);
        }
    }
    if let (Some(press), Some(css), Some(vp)) = (press, css, vp) {
        let cand = if moved { before.unwrap_or(after) } else { after };
        let (cx0, cy0, cx1, cy1) = (cand[0] * vp.0, cand[1] * vp.1, cand[2] * vp.0, cand[3] * vp.1);
        let inside = cx0 - PRESS_SLACK_PX <= press.0 && press.0 <= cx1 + PRESS_SLACK_PX && cy0 - PRESS_SLACK_PX <= press.1 && press.1 <= cy1 + PRESS_SLACK_PX;
        if inside {
            basis = basis.or(Some("press-point"));
        } else {
            let (w, h) = (css[2], css[3]);
            moved = true;
            basis = Some("press-point");
            before = Some([(press.0 - w) / vp.0, (press.1 - h) / vp.1, (press.0 + w) / vp.0, (press.1 + h) / vp.1]);
        }
    }
    if basis.is_none() {
        if scroll_a.is_some_and(|sa| pmax(sa.0.abs(), sa.1.abs()) <= SCROLL_EPS_PX) {
            basis = Some("page-origin");
        } else if scroll_a.is_none() {
            basis = Some("single-read");
        } else {
            basis = Some("unknown");
            known = false;
        }
    }
    let basis = basis.unwrap_or("unknown");
    if basis == "unknown" {
        return (vec![(a0, None, after)], false, basis, None);
    }
    let _ = known;
    if !moved {
        return (vec![(None, None, after)], true, basis, Some(false));
    }
    (vec![(None, t_z, before.unwrap_or(after)), (a0, None, after)], true, basis, Some(true))
}

/// `_piece_rect(box, v, crop, size)`: the output-pixel rect `(x0, y0, x1, y1)` of a viewport-fraction `box` through view `v` and the crop's top-left, UNCLAMPED.
fn piece_rect(b: &[f64; 4], v: &[f64; 4], crop: (i64, i64), size: (i64, i64)) -> [f64; 4] {
    let (sw, sh) = (size.0 as f64, size.1 as f64);
    let (cx, cy) = (crop.0 as f64, crop.1 as f64);
    [(b[0] - v[0]) / v[2] * sw - cx, (b[1] - v[1]) / v[3] * sh - cy, (b[2] - v[0]) / v[2] * sw - cx, (b[3] - v[1]) / v[3] * sh - cy]
}

/// `_piece_rect_fit(box, v, region, size, out)`: `_piece_rect` while a fit is in effect.
fn piece_rect_fit(b: &[f64; 4], v: &[f64; 4], region: &[f64; 4], size: (i64, i64), out: (i64, i64)) -> [f64; 4] {
    let (sw, sh) = (size.0 as f64, size.1 as f64);
    let (ow, oh) = (out.0 as f64, out.1 as f64);
    [
        ((b[0] - v[0]) / v[2] * sw - region[0]) / region[2] * ow,
        ((b[1] - v[1]) / v[3] * sh - region[1]) / region[3] * oh,
        ((b[2] - v[0]) / v[2] * sw - region[0]) / region[2] * ow,
        ((b[3] - v[1]) / v[3] * sh - region[1]) / region[3] * oh,
    ]
}

/// `_lt_interval(lo, hi, a0, a1, c)`.
fn lt_interval(lo: f64, hi: f64, a0: f64, a1: f64, c: f64) -> (f64, f64) {
    let c = c - OVERLAP_EPS;
    if (a1 - a0).abs() < 1e-12 {
        return if a0 < c { (lo, hi) } else { (1.0, 0.0) };
    }
    let cross = (c - a0) / (a1 - a0);
    if a1 > a0 { (lo, pmin(hi, cross)) } else { (pmax(lo, cross), hi) }
}

/// `_cell_overlap(rp, rq, band)`: the fraction of a cell in which a target moving linearly from rect `rp` to `rq` overlaps `band`.
fn cell_overlap(rp: &[f64; 4], rq: &[f64; 4], band: &[f64; 4]) -> f64 {
    let (bx0, by0, bx1, by1) = (band[0], band[1], band[0] + band[2], band[1] + band[3]);
    let (mut lo, mut hi) = (0.0, 1.0);
    for (a0, a1, c) in [(rp[0], rq[0], bx1), (-rp[2], -rq[2], -bx0), (rp[1], rq[1], by1), (-rp[3], -rq[3], -by0)] {
        (lo, hi) = lt_interval(lo, hi, a0, a1, c);
        if hi <= lo {
            return 0.0;
        }
    }
    pmax(0.0, hi - lo)
}

/// `{n: (x, y)}` of each click's own press point: a click number maps to the FIRST point given (`setdefault`).
pub type PressMap = Vec<(i64, (f64, f64))>;

fn press_get(m: &PressMap, key: Option<&Value>) -> Option<(f64, f64)> {
    let k = match key? {
        Value::Int(i) => *i,
        Value::Bool(b) => i64::from(*b),
        _ => return None,
    };
    m.iter().find(|(n, _)| *n == k).map(|(_, p)| *p)
}

/// `_press_points(timeline)`.
#[must_use]
pub fn press_points(timeline: &Value) -> PressMap {
    let cursor = timeline.get("cursor");
    let clicks = cursor.and_then(|c| if matches!(c, Value::Dict(_)) { c.get("clicks") } else { None });
    let mut out: PressMap = Vec::new();
    let Some(Value::List(clicks)) = clicks else { return out };
    for click in clicks.iter().take(CLICKS_MAX) {
        if !matches!(click, Value::Dict(_)) || is_true(click.get("approx")) {
            continue;
        }
        let (nv, pt) = (click.get("n"), pair(click.get("point")));
        if let (Some(Value::Int(k)), Some(pt)) = (nv, pt) {
            if !out.iter().any(|(n, _)| n == k) {
                out.push((*k, pt));
            }
        }
    }
    out
}

fn skip_row(kind: &str, sid: &str, why: &str, t0: Option<f64>, t1: Option<f64>) -> Value {
    d(vec![("kind", s(kind)), ("step", s(sid)), ("t0", fo(t0)), ("t1", fo(t1)), ("why", s(why))])
}

/// One drawn caption's page entry: `{a, r, lines, fs, lh, pad, mx}`.
fn cap_value(segments: &[(f64, f64)], band: &[i64; 4], lines: &[String], m: &Metrics) -> Value {
    d(vec![
        ("a", pairs_value(segments)),
        ("r", Value::List(band.iter().map(|v| n(*v)).collect())),
        ("lines", Value::List(lines.iter().map(|l| s(l)).collect())),
        ("fs", n(m.font_px)),
        ("lh", n(m.line_px)),
        ("pad", n(m.pad)),
        ("mx", n(m.margin_px)),
    ])
}

/// `_caption_draws(steps, the_plan, views, hide_rows, duration, press_by_n, fits)`: `(caps, drawn, not_drawn)`.
fn caption_draws(steps: &[&Value], the_plan: &Plan, views: &Views, hide_rows: &[FitRow], duration: f64, press_by_n: &PressMap, fits: Option<&Fits>) -> (Vec<Value>, Vec<Value>, Vec<Value>) {
    let (out_w, out_h) = the_plan.output_size;
    let src = the_plan.source_size;
    let metrics = band_metrics(out_w, out_h);
    let hide: Vec<(f64, f64)> = hide_rows.iter().map(|(a, b, _)| (*a, *b)).collect();
    let removed: Vec<(f64, f64)> = the_plan.removed.iter().map(|r| (r.t0, r.t1)).collect();
    let (mut caps, mut drawn, mut not_drawn): (Vec<Value>, Vec<Value>, Vec<Value>) = (Vec::new(), Vec::new(), Vec::new());
    let fallback_view = viewport(steps);
    let frame = [0.0, 0.0, out_w as f64, out_h as f64];

    for (index, row) in steps.iter().enumerate() {
        let cap = row.get("caption");
        let Some(cap @ Value::Dict(_)) = cap else { continue };
        let Some(place_v) = cap.get("place").filter(|p| !matches!(p, Value::Null)) else { continue };
        let sid = printable_of(Some(row.get("id").unwrap_or(&Value::Null)), 80);
        let place = match place_v {
            Value::Str(p) if CAPTION_PLACES.contains(&p.as_str()) => p.clone(),
            _ => {
                not_drawn.push(skip_row("caption", &sid, &format!("caption.place is not one of {}, so it was not drawn", CAPTION_PLACES.join(", ")), None, None));
                continue;
            }
        };
        let (c0, c1) = (ff(cap.get("start")), ff(cap.get("end")));
        let (Some(c0), Some(c1)) = (c0, c1) else {
            not_drawn.push(skip_row("caption", &sid, "the caption has no film time (its start or end is null), and the cut draws a caption only over its own span, so none is guessed", None, None));
            continue;
        };
        if c1 <= c0 {
            not_drawn.push(skip_row("caption", &sid, "the caption ends no later than it starts", Some(c0), Some(c1)));
            continue;
        }
        let (a, b) = (pmax(0.0, c0), pmin(duration, c1));
        if b <= a {
            not_drawn.push(skip_row("caption", &sid, "the caption's span is outside the film", Some(c0), Some(c1)));
            continue;
        }
        let (safe, flat_cut) = caption_text(cap.get("text"));
        if safe.is_empty() {
            not_drawn.push(skip_row("caption", &sid, "the caption has no text to draw", Some(a), Some(b)));
            continue;
        }
        if drawn.len() >= MAX_CAPTIONS {
            not_drawn.push(skip_row("caption", &sid, &format!("more than {MAX_CAPTIONS} captions: this one is not drawn"), Some(a), Some(b)));
            continue;
        }
        let mut gone = hide.clone();
        gone.extend(removed.iter().copied());
        let segments = minus_spans(a, b, &gone);
        if segments.is_empty() {
            let mut kinds: Vec<&str> = hide_rows.iter().filter(|(s0, s1, _)| *s0 < b && *s1 > a).map(|(_, _, k)| k.as_str()).collect();
            kinds.sort_unstable();
            kinds.dedup();
            if !kinds.is_empty() {
                not_drawn.push(skip_row(
                    "caption",
                    &sid,
                    &format!("the whole caption falls inside a {} span, where the frame is a card or the sign-in shield and nothing is drawn over it", kinds.join(" or ")),
                    Some(a),
                    Some(b),
                ));
            } else {
                not_drawn.push(skip_row("caption", &sid, "the whole caption falls inside a span the cut removed (a hidden step), so no frame of it is in the output", Some(a), Some(b)));
            }
            continue;
        }
        let (lines, wrap_cut) = wrap_caption(&safe, metrics.max_units, metrics.max_lines);
        let band_h = out_h.min(lines.len() as i64 * metrics.line_px + 2 * metrics.pad);
        let shown_total = {
            let mut acc = 0.0;
            for (s0, s1) in &segments {
                acc += s1 - s0;
            }
            acc
        };

        let (mut pieces, mut rect_known, mut basis, mut moved): (Vec<Piece>, bool, &str, Option<bool>) = (Vec::new(), false, "no-rect", None);
        if is_true(row.get("ran")) && matches!(row.get("target"), Some(Value::Dict(_))) {
            (pieces, rect_known, basis, moved) = target_pieces(index, row, steps, press_get(press_by_n, row.get("n")), fallback_view);
        }
        let mut edges: Vec<f64> = pieces.iter().filter_map(|p| p.0).collect();
        edges.extend(pieces.iter().filter_map(|p| p.1));
        let times = breakpoints(&segments, &the_plan.waypoints, views, &edges, fits);
        let mut cells: Vec<(f64, f64, [f64; 4], [f64; 4])> = Vec::new();
        let live_ends: Vec<i64> = times.iter().map(|t| the_plan.crop_at(*t).1).collect();
        for w in times.windows(2) {
            let (p, q) = (w[0], w[1]);
            if q - p <= 1e-9 || !segments.iter().any(|(s0, s1)| s0 - 1e-9 <= p && q <= s1 + 1e-9) {
                continue;
            }
            let m = (p + q) / 2.0;
            let valid: Vec<&[f64; 4]> = pieces.iter().filter(|(lo, hi, _)| lo.is_none_or(|l| l <= m) && hi.is_none_or(|h| m <= h)).map(|(_, _, bx)| bx).collect();
            if valid.is_empty() {
                continue;
            }
            let mut rects: Vec<[f64; 4]> = Vec::new();
            for (t, left) in [(p, false), (q, true)] {
                let v = views.at(t, left);
                let crop = the_plan.crop_at(t);
                let reg = fits.and_then(|fts| fts.region(t, (crop.0 as f64, crop.1 as f64), (out_w, out_h)));
                let got: Vec<[f64; 4]> = match reg {
                    None => valid.iter().map(|bx| piece_rect(bx, &v, crop, src)).collect(),
                    Some(r) => valid.iter().map(|bx| piece_rect_fit(bx, &v, &r, src, (out_w, out_h))).collect(),
                };
                let mut u = got[0];
                for g in &got[1..] {
                    u = [pmin(u[0], g[0]), pmin(u[1], g[1]), pmax(u[2], g[2]), pmax(u[3], g[3])];
                }
                rects.push(u);
            }
            cells.push((p, q, rects[0], rects[1]));
        }
        let (mut union, mut focus, mut in_frame): (Option<[f64; 4]>, Option<f64>, Option<bool>) = (None, None, None);
        let mut zoomed = times.iter().any(|t| !views.is_identity(*t));
        if let (Some(fts), false) = (fits, zoomed) {
            zoomed = times.iter().any(|t| fts.amount(*t).0 > 0.0);
        }
        if !cells.is_empty() {
            let ends: Vec<[f64; 4]> = cells.iter().flat_map(|c| [c.2, c.3]).collect();
            let (mut ux0, mut uy0) = (ends[0][0], ends[0][1]);
            let (mut ux1, mut uy1) = (ends[0][2], ends[0][3]);
            for r in &ends[1..] {
                ux0 = pmin(ux0, r[0]);
                uy0 = pmin(uy0, r[1]);
                ux1 = pmax(ux1, r[2]);
                uy1 = pmax(uy1, r[3]);
            }
            let lim = 4.0;
            ux0 = pmax(-lim * out_w as f64, ux0);
            ux1 = pmin((lim + 1.0) * out_w as f64, ux1);
            uy0 = pmax(-lim * out_h as f64, uy0);
            uy1 = pmin((lim + 1.0) * out_h as f64, uy1);
            union = Some([ux0, uy0, pmax(0.0, ux1 - ux0), pmax(0.0, uy1 - uy0)]);
            let seen: Vec<[f64; 4]> = ends.iter().copied().filter(|r| rects_overlap(&[r[0], r[1], r[2] - r[0], r[3] - r[1]], &frame)).collect();
            in_frame = Some(!seen.is_empty());
            let pool: &[[f64; 4]] = if seen.is_empty() { &ends } else { &seen };
            let (mut fy0, mut fy1) = (pool[0][1], pool[0][3]);
            for r in &pool[1..] {
                fy0 = pmin(fy0, r[1]);
                fy1 = pmax(fy1, r[3]);
            }
            if !seen.is_empty() {
                fy0 = pmax(0.0, fy0);
                fy1 = pmin(out_h as f64, fy1);
            }
            focus = Some((fy0 + fy1) / 2.0);
        }

        // the live band, seen through the crop
        let mut live_top: Option<i64> = None;
        let max_live = *live_ends.iter().max().unwrap_or(&0);
        let mut shown_top = ((src.1 as f64 - src.1 as f64 * LIVE_BAND_FRAC).floor() as i64) - max_live;
        if let Some(fts) = fits {
            let mut tops: Vec<f64> = Vec::new();
            for t in &times {
                let crop = the_plan.crop_at(*t);
                if let Some(reg) = fts.region(*t, (crop.0 as f64, crop.1 as f64), (out_w, out_h)) {
                    tops.push((src.1 as f64 - src.1 as f64 * LIVE_BAND_FRAC - reg[1]) / reg[3] * out_h as f64);
                }
            }
            if !tops.is_empty() {
                let mut mn = tops[0];
                for v in &tops[1..] {
                    mn = pmin(mn, *v);
                }
                shown_top = shown_top.min(mn.floor() as i64);
            }
        }
        if shown_top < out_h {
            live_top = Some(0.max(shown_top));
        }

        let band_for = |side: &str, cover: bool| -> [i64; 4] {
            let mut h = band_h;
            if cover && side == "bottom" {
                if let Some(lt) = live_top {
                    h = h.max(out_h - lt);
                }
            }
            if side == "top" { [0, 0, out_w, h] } else { [0, out_h - h, out_w, h] }
        };
        let overlap_of = |band: &[i64; 4]| -> f64 {
            let bf = [band[0] as f64, band[1] as f64, band[2] as f64, band[3] as f64];
            let mut acc = 0.0;
            for c in &cells {
                acc += cell_overlap(&c.2, &c.3, &bf) * (c.1 - c.0);
            }
            acc
        };
        let best_for = |side: &str| -> (f64, [i64; 4], bool) {
            let mut options: Vec<(f64, [i64; 4], bool)> = Vec::new();
            let cover = band_for(side, true);
            if side == "bottom" && cover[3] > band_h {
                options.push((overlap_of(&cover), cover, true));
            }
            let compact = band_for(side, false);
            options.push((overlap_of(&compact), compact, false));
            let key = |o: &(f64, [i64; 4], bool)| o.0 + if o.2 { 0.0 } else { 1e-9 };
            let mut best = options[0];
            for o in &options[1..] {
                if key(o) < key(&best) {
                    best = *o;
                }
            }
            best
        };
        let results = [("bottom", best_for("bottom")), ("top", best_for("top"))];
        let res = |side: &str| results.iter().find(|(s, _)| *s == side).map(|(_, r)| *r).unwrap_or(results[0].1);
        let mut why_extra = String::new();
        let mut side: String;
        let why: String;
        if place == "auto" {
            if basis == "no-rect" {
                side = "bottom".to_string();
                why = "auto: no rect for the step's target in the timeline, so the caption goes to the bottom".to_string();
            } else if !rect_known || focus.is_none() {
                side = "bottom".to_string();
                why = "auto: the timeline cannot say where the target was before the act (the page was scrolled and no earlier read or press point says from where), so the caption goes to the bottom, the default".to_string();
            } else {
                let focus_v = focus.unwrap_or(0.0);
                let mid = out_h as f64 / 2.0;
                if (focus_v - mid).abs() <= CAPTION_TIE_PX {
                    side = "bottom".to_string();
                    why = format!("auto: the target is centred on the half line of the output (y {} of {}): a tie goes to the bottom", pct_f(focus_v, 1), out_h);
                } else if focus_v < mid {
                    side = "bottom".to_string();
                    why = format!("auto: the target is in the upper half of the output after the crop (centre y {} of {}), so the caption goes to the bottom", pct_f(focus_v, 1), out_h);
                } else {
                    side = "top".to_string();
                    why = format!("auto: the target is in the lower half of the output after the crop (centre y {} of {}), so the caption goes to the top", pct_f(focus_v, 1), out_h);
                }
            }
            if !cells.is_empty() {
                let other = if side == "bottom" { "top" } else { "bottom" };
                if res(&side).0 > OVERLAP_EPS && res(other).0 < res(&side).0 - OVERLAP_EPS {
                    why_extra = format!(
                        "; the {} band would have covered the target for {} s of the {} s shown (it moves over the caption: the crop pans, the film zooms or the page scrolls), so it goes to the {}",
                        side,
                        pct_f(res(&side).0, 1),
                        pct_f(shown_total, 1),
                        other
                    );
                    side = other.to_string();
                }
            }
        } else {
            side = place.clone();
            why = format!("{place}: asked literally");
        }
        let (seconds, band, covers_live) = res(&side);
        let covers_live = covers_live && side == "bottom";
        let fraction = if shown_total > 0.0 { seconds / shown_total } else { 0.0 };
        if !cells.is_empty() && fraction >= 1.0 - 1e-6 {
            not_drawn.push(skip_row("caption", &sid, &format!("a {side} band would cover the target rect in the output for the whole caption, and the cut never draws over the element a step acted on"), Some(a), Some(b)));
            continue;
        }
        let (mut overlap, mut clear): (Value, Value) = (Value::Null, Value::Null);
        if !cells.is_empty() {
            overlap = d(vec![("seconds", f(round_to(seconds, 3))), ("fraction", f(round_to(fraction, 4)))]);
            if seconds > OVERLAP_EPS {
                if place == "auto" {
                    why_extra.push_str(&format!(
                        "; NOT CLEAR: neither side keeps off the target for the whole caption, the {} band covers it for {} s of the {} s shown ({} percent), the least of the two",
                        side,
                        pct_f(seconds, 1),
                        pct_f(shown_total, 1),
                        pct_f(100.0 * fraction, 0)
                    ));
                } else {
                    why_extra.push_str(&format!("; NOT CLEAR: the {} band covers the target for {} s of the {} s shown ({} percent)", side, pct_f(seconds, 1), pct_f(shown_total, 1), pct_f(100.0 * fraction, 0)));
                }
            }
            clear = if rect_known { Value::Bool(seconds <= OVERLAP_EPS) } else { Value::Null };
        }
        let bandf = [band[0] as f64, band[1] as f64, band[2] as f64, band[3] as f64];
        let entry = d(vec![
            ("kind", s("caption")),
            ("step", s(&sid)),
            ("t0", f(round_to(a, 3))),
            ("t1", f(round_to(b, 3))),
            ("shown", pairs_value(&segments)),
            ("place", s(&side)),
            ("asked", s(&place)),
            ("rect", px(&bandf, (out_w as f64, out_h as f64))),
            ("why", s(&format!("{why}{why_extra}"))),
            ("lines", Value::List(lines.iter().map(|l| s(l)).collect())),
            ("text_cut", Value::Bool(flat_cut || wrap_cut)),
            ("font_px", n(metrics.font_px)),
            ("line_px", n(metrics.line_px)),
            ("max_units", n(metrics.max_units)),
            ("covers_live_band", Value::Bool(covers_live)),
            ("target_known", Value::Bool(union.is_some())),
            ("target_rect_known", Value::Bool(rect_known)),
            ("target_basis", s(basis)),
            ("target_moved", moved.map_or(Value::Null, Value::Bool)),
            ("target_in_frame", in_frame.map_or(Value::Null, Value::Bool)),
            ("target_rect_px", union.map_or(Value::Null, |u| fl(&u.iter().map(|v| round_to(*v, 2)).collect::<Vec<_>>()))),
            ("overlap", overlap),
            ("clear_of_target", clear),
            ("zoomed", Value::Bool(zoomed)),
            ("evidence", Value::Bool(false)),
        ]);
        drawn.push(entry);
        caps.push(cap_value(&segments, &band, &lines, &metrics));
    }
    (caps, drawn, not_drawn)
}

/// What `_cursor_points` reports about the track beside its rows.
#[derive(Clone, Debug)]
struct CursorInfo {
    capped: bool,
    thinned: bool,
    raw_count: Value,
    click_points_added: i64,
    end: Option<f64>,
}

/// A cursor row `(t, x, y, real)` in SOURCE pixels, UNZOOMED.
type CursorRow = (f64, f64, f64, bool);

/// `_cursor_points(timeline, steps, the_plan, views, duration)`: `(view, rows, why, info)`.
fn cursor_points(timeline: &Value, steps: &[&Value], the_plan: &Plan, duration: f64) -> (Option<(f64, f64)>, Vec<CursorRow>, Option<String>, Option<CursorInfo>) {
    let cursor = timeline.get("cursor").filter(|c| matches!(c, Value::Dict(_)));
    let samples = cursor.and_then(|c| c.get("samples"));
    let Some(Value::List(samples)) = samples.filter(|s| matches!(s, Value::List(l) if !l.is_empty())) else {
        return (None, Vec::new(), Some("the timeline has no cursor sample (the take ran with humanize off or no step moved the hand), so there is no track to draw".to_string()), None);
    };
    let Some(view) = viewport(steps) else {
        return (None, Vec::new(), Some("no rect in the timeline names the viewport size, so the cursor's CSS pixels cannot become frame positions".to_string()), None);
    };
    let (src_w, src_h) = (the_plan.source_size.0 as f64, the_plan.source_size.1 as f64);
    let mut rows: Vec<CursorRow> = Vec::new();
    for sample in samples.iter().take(MAX_CURSOR_SAMPLES) {
        let triple = match sample {
            Value::List(l) if l.len() >= 3 => (fv(&l[0]), fv(&l[1]), fv(&l[2])),
            _ => (None, None, None),
        };
        let (Some(t), Some(px), Some(py)) = triple else { continue };
        if !(0.0 <= t && t <= duration + 1e-6) {
            continue;
        }
        let (fx, fy) = (pmin(1.0, pmax(0.0, px / view.0)), pmin(1.0, pmax(0.0, py / view.1)));
        rows.push((pmin(t, duration), round_to(fx * src_w, 2), round_to(fy * src_h, 2), true));
    }
    rows.sort_by(|a, b| cmp_f(a.0, b.0));
    let capped = is_true(cursor.and_then(|c| c.get("capped_by_compositor")));
    let thinned = is_true(cursor.and_then(|c| c.get("thinned")));
    let raw = cursor.and_then(|c| c.get("raw_count"));
    let mut added = 0;
    let clicks = cursor.and_then(|c| c.get("clicks"));
    if let (false, Some(Value::List(clicks))) = (rows.is_empty(), clicks) {
        for click in clicks.iter().take(CLICKS_MAX) {
            if !matches!(click, Value::Dict(_)) || is_true(click.get("approx")) {
                continue;
            }
            let (t, pt) = (ff(click.get("t")), pair(click.get("point")));
            let (Some(t), Some(pt)) = (t, pt) else { continue };
            if !(0.0 <= t && t <= duration + 1e-6) {
                continue;
            }
            let (fx, fy) = (pmin(1.0, pmax(0.0, pt.0 / view.0)), pmin(1.0, pmax(0.0, pt.1 / view.1)));
            let (x, y) = (round_to(fx * src_w, 2), round_to(fy * src_h, 2));
            if rows.iter().any(|r| (r.0 - t).abs() < 1e-3 && (r.1 - x).abs() < 0.25 && (r.2 - y).abs() < 0.25) {
                continue;
            }
            rows.push((pmin(t, duration), x, y, false));
            added += 1;
        }
        rows.sort_by(|a, b| cmp_f(a.0, b.0));
    }
    let real: Vec<&CursorRow> = rows.iter().filter(|r| r.3).collect();
    let info = CursorInfo {
        capped,
        thinned,
        raw_count: int_or_null(raw),
        click_points_added: added,
        end: if capped { real.last().map(|r| r.0) } else { None },
    };
    (Some(view), rows, None, Some(info))
}

/// `_scale(out_h)`.
#[must_use]
pub fn scale(out_h: i64) -> f64 {
    round_to(pmin(2.0, pmax(0.75, out_h as f64 / 720.0)), 3)
}

/// `_ripple_radius(out_h)`: the largest radius a ripple reaches, in output pixels.
#[must_use]
pub fn ripple_radius(out_h: i64) -> f64 {
    round_to((12.0 + 34.0) * scale(out_h), 2)
}

/// A ripple row `(t, x, y, end)` in SOURCE pixels, UNZOOMED.
type RippleRow = (f64, f64, f64, f64);

/// `_ripples(timeline, steps, the_plan, views, view, duration, fits)`: `(rows, drawn, omitted, not_drawn)`.
fn ripples(timeline: &Value, steps: &[&Value], the_plan: &Plan, views: &Views, view: Option<(f64, f64)>, duration: f64, fits: Option<&Fits>) -> (Vec<RippleRow>, Vec<Value>, i64, Vec<Value>) {
    let (src_w, src_h) = (the_plan.source_size.0 as f64, the_plan.source_size.1 as f64);
    let (out_w, out_h) = the_plan.output_size;
    let by_n = |k: Option<&Value>| -> Option<&Value> {
        let key = match k? {
            Value::Int(i) => *i,
            _ => return None,
        };
        steps.iter().rev().find(|r| matches!(r.get("n"), Some(Value::Int(i)) if *i == key)).copied()
    };
    let cursor = timeline.get("cursor").filter(|c| matches!(c, Value::Dict(_)));
    let clicks = cursor.and_then(|c| c.get("clicks"));
    let (mut rows, mut drawn, mut not_drawn): (Vec<RippleRow>, Vec<Value>, Vec<Value>) = (Vec::new(), Vec::new(), Vec::new());
    let mut omitted = 0;
    let Some(Value::List(clicks)) = clicks else { return (rows, drawn, omitted, not_drawn) };
    let mut usable: Vec<(f64, &Value)> = Vec::new();
    for click in clicks.iter().take(CLICKS_MAX) {
        if !matches!(click, Value::Dict(_)) {
            continue;
        }
        let t = ff(click.get("t"));
        if is_true(click.get("approx")) {
            not_drawn.push(skip_row(
                "ripple",
                &printable_of(Some(click.get("id").unwrap_or(&Value::Null)), 80),
                "the click's moment is a window shared with other steps of one batch, not its own, so a ripple would be placed by a guess",
                t.map(|t| round_to(t, 3)),
                None,
            ));
            continue;
        }
        if let Some(t) = t.filter(|t| 0.0 <= *t && *t <= duration + 1e-6) {
            usable.push((t, click));
        }
    }
    usable.sort_by(|a, b| cmp_f(a.0, b.0));
    let removed_spans: Vec<(f64, f64)> = the_plan.removed.iter().map(|r| (r.t0, r.t1)).collect();
    for (t, click) in usable {
        let sid = printable_of(Some(click.get("id").unwrap_or(&Value::Null)), 80);
        let pt = click.get("point");
        let (mut fx, mut fy): (Option<f64>, Option<f64>) = (None, None);
        let mut source = "click-point";
        if let (Some(Value::List(p)), Some(view)) = (pt, view) {
            if p.len() == 2 {
                if let (Some(px), Some(py)) = (fv(&p[0]), fv(&p[1])) {
                    fx = Some(pmin(1.0, pmax(0.0, px / view.0)));
                    fy = Some(pmin(1.0, pmax(0.0, py / view.1)));
                }
            }
        }
        if fx.is_none() {
            let row = by_n(click.get("n"));
            let target = row.and_then(|r| r.get("target")).filter(|t| matches!(t, Value::Dict(_)));
            let c = target.and_then(|t| super::geom::centre(t.get("rect")));
            if let Some(c) = c {
                fx = Some(c.0);
                fy = Some(c.1);
                source = "target-centre";
            }
        }
        let (Some(fx), Some(fy)) = (fx, fy) else {
            not_drawn.push(skip_row("ripple", &sid, "the click has no point and its step has no target rect to place a ripple by", Some(round_to(t, 3)), None));
            continue;
        };
        if inside(&removed_spans, t) {
            not_drawn.push(skip_row("ripple", &sid, "the click is inside a span the cut removed (a hidden step), so no frame of it is in the output and its ripple is not drawn", Some(round_to(t, 3)), None));
            continue;
        }
        let v = views.at(t, false);
        let (u, w) = ((fx - v[0]) / v[2], (fy - v[1]) / v[3]);
        if !(0.0 <= u && u <= 1.0 && 0.0 <= w && w <= 1.0) {
            not_drawn.push(skip_row("ripple", &sid, "the click is outside the zoomed frame at that time", Some(round_to(t, 3)), None));
            continue;
        }
        if rows.len() >= MAX_RIPPLES {
            omitted += 1;
            continue;
        }
        let mut end = pmin(duration, t + RIPPLE_SECONDS);
        let later: Vec<f64> = the_plan.removed.iter().map(|r| r.t0).filter(|t0| *t0 > t).collect();
        if !later.is_empty() {
            let mut mn = later[0];
            for l in &later[1..] {
                mn = pmin(mn, *l);
            }
            if mn < end {
                end = mn;
            }
        }
        rows.push((round_to(t, 3), round_to(fx * src_w, 2), round_to(fy * src_h, 2), round_to(end, 3)));
        let (x, y) = (u * src_w, w * src_h);
        let (cx, cy) = the_plan.crop_at(t);
        let r = ripple_radius(out_h);
        let reg = fits.and_then(|fts| fts.region(t, (cx as f64, cy as f64), (out_w, out_h)));
        let rect_px = match reg {
            None => [x - cx as f64 - r, y - cy as f64 - r, 2.0 * r, 2.0 * r],
            Some(g) => [(x - g[0]) / g[2] * out_w as f64 - r, (y - g[1]) / g[3] * out_h as f64 - r, 2.0 * r, 2.0 * r],
        };
        drawn.push(d(vec![
            ("kind", s("ripple")),
            ("step", s(&sid)),
            ("t0", f(round_to(t, 3))),
            ("t1", f(round_to(end, 3))),
            ("rect", px(&rect_px, (out_w as f64, out_h as f64))),
            ("point_source", s(source)),
            ("in_frame", Value::Bool(rects_overlap(&rect_px, &[0.0, 0.0, out_w as f64, out_h as f64]))),
            ("why", s("a click at its own time on the timeline's cursor track")),
            ("evidence", Value::Bool(false)),
        ]));
    }
    (rows, drawn, omitted, not_drawn)
}

/// `_cursor_why(info)`.
fn cursor_why(info: &CursorInfo) -> String {
    let mut text = format!(
        "the timeline's cursor track (cursor.samples) through the crop, drawn from the first sample, moved between two samples less than {} s apart and held at the earlier one otherwise (the live cursor holds between glides), and mapped through the zoom in effect at each frame the way the live cursor is",
        pct_g(CURSOR_GLIDE_GAP_S)
    );
    if info.capped {
        text.push_str("; THE TRACK WAS CAPPED by the compositor (cursor.capped_by_compositor), so the cursor is NOT drawn after its last sample and not held across the rest of the film: the take's own cursor keeps moving there and the cut says nothing about where it is");
    } else {
        text.push_str(", and held at the last to the end of the film");
    }
    if info.thinned {
        text.push_str(&format!(
            "; the track was thinned evenly by the take (cursor.thinned), so a glide's resting sample may be missing, and each click's own recorded point is added at its own time ({} added) so the cursor rests where the press was",
            info.click_points_added
        ));
    }
    text
}

/// What `_plan_drawing` returns when something is asked: the page's config, the `drawn` list and the `drawing` block.
pub type Drawing = (Value, Vec<Value>, Value);

/// `_plan_drawing(timeline, steps, the_plan, duration, cursor_style, zoom_fit)`: everything the cut draws for `the_plan`, or `None` when no caption asked for a place, no cursor style was given and no zoom
/// fit was asked (the plan is then P7-42's, untouched).
#[must_use]
pub fn plan_drawing(timeline: &Value, steps: &[&Value], the_plan: &Plan, duration: f64, cursor_style: Option<&str>, zoom_fit: bool) -> Option<Drawing> {
    let asked = steps.iter().any(|r| matches!(r.get("caption"), Some(c @ Value::Dict(_)) if c.get("place").is_some_and(|p| !matches!(p, Value::Null))));
    if !asked && cursor_style.is_none() && !zoom_fit {
        return None;
    }
    let views = Views::new(steps);
    let (hide_rows, hide_why) = fit_spans(timeline, duration);
    let (mut asks, mut fits): (Vec<super::zoomfit::Ask>, Option<Fits>) = (Vec::new(), None);
    if zoom_fit {
        let (a, fit_moves) = stage_zoom_fit(steps, the_plan, &views, &hide_rows, duration);
        asks = a;
        fits = if fit_moves.is_empty() { None } else { Some(Fits::new(fit_moves)) };
    }
    let presses = press_points(timeline);
    let (caps, drawn, mut not_drawn) = caption_draws(steps, the_plan, &views, &hide_rows, duration, &presses, fits.as_ref());
    let mut cfg = Value::Dict(Vec::new());
    let (out_w, out_h) = the_plan.output_size;
    let mut cursor_entry: Option<Value> = None;
    let (mut rip_rows, mut rip_omitted): (Vec<RippleRow>, i64) = (Vec::new(), 0);
    let mut rip_drawn: Vec<Value> = Vec::new();
    if let Some(style) = cursor_style {
        let (view, rows, why, info) = cursor_points(timeline, steps, the_plan, duration);
        if !rows.is_empty() {
            let info = info.expect("rows come with their info");
            let (src_w, src_h) = (the_plan.source_size.0 as f64, the_plan.source_size.1 as f64);
            let (mut in_frame, mut hidden, mut real) = (0i64, 0i64, 0i64);
            for &(t, x, y, is_real) in &rows {
                if !is_real {
                    continue;
                }
                real += 1;
                let v = views.at(t, false);
                let (mx, my) = (((x / src_w) - v[0]) / v[2] * src_w, ((y / src_h) - v[1]) / v[3] * src_h);
                let (cx, cy) = the_plan.crop_at(t);
                let reg = fits.as_ref().and_then(|fts| fts.region(t, (cx as f64, cy as f64), (out_w, out_h)));
                let (ox, oy) = match reg {
                    Some(g) => ((mx - g[0]) / g[2] * out_w as f64, (my - g[1]) / g[3] * out_h as f64),
                    None => (mx - cx as f64, my - cy as f64),
                };
                if !(0.0 <= (x / src_w - v[0]) / v[2] && (x / src_w - v[0]) / v[2] <= 1.0 && 0.0 <= (y / src_h - v[1]) / v[3] && (y / src_h - v[1]) / v[3] <= 1.0) {
                    hidden += 1;
                } else if 0.0 <= ox && ox <= out_w as f64 && 0.0 <= oy && oy <= out_h as f64 {
                    in_frame += 1;
                }
            }
            let end = info.end;
            cfg.insert(
                "cur",
                d(vec![
                    ("style", s(style)),
                    ("k", f(scale(out_h))),
                    ("colour", s(CURSOR_COLOUR)),
                    ("edge", s(CURSOR_EDGE)),
                    ("gap", f(CURSOR_GLIDE_GAP_S)),
                    ("end", fo(end)),
                    ("t", fl(&rows.iter().map(|r| round_to(r.0, 3)).collect::<Vec<_>>())),
                    ("x", fl(&rows.iter().map(|r| r.1).collect::<Vec<_>>())),
                    ("y", fl(&rows.iter().map(|r| r.2).collect::<Vec<_>>())),
                ]),
            );
            let last = match end {
                None => rows[rows.len() - 1].0,
                Some(e) => e,
            };
            let (t0, t1) = (round_to(rows[0].0, 3), round_to(if end.is_none() { duration } else { last }, 3));
            let mut entry = d(vec![
                ("kind", s("cursor")),
                ("step", Value::Null),
                ("t0", f(t0)),
                ("t1", f(t1)),
                ("style", s(style)),
                ("samples", n(real)),
                ("samples_in_frame", n(in_frame)),
                ("samples_hidden_by_zoom", n(hidden)),
                ("click_points_added", n(info.click_points_added)),
                ("track_thinned", Value::Bool(info.thinned)),
                ("track_capped", Value::Bool(info.capped)),
                ("raw_count", info.raw_count.clone()),
                ("colour", s(CURSOR_COLOUR)),
                ("why", s(&cursor_why(&info))),
                ("evidence", Value::Bool(false)),
            ]);
            if !the_plan.removed.is_empty() {
                let rm: Vec<(f64, f64)> = the_plan.removed.iter().map(|r| (r.t0, r.t1)).collect();
                entry.insert("shown", pairs_value(&minus_spans(t0, t1, &rm)));
            }
            cursor_entry = Some(entry);
        } else {
            not_drawn.push(d(vec![("kind", s("cursor")), ("step", Value::Null), ("t0", Value::Null), ("t1", Value::Null), ("why", sv(why.as_deref()))]));
        }
        let (rr, rd, ro, rn) = ripples(timeline, steps, the_plan, &views, view, duration, fits.as_ref());
        rip_rows = rr;
        rip_drawn = rd;
        rip_omitted = ro;
        if !rip_rows.is_empty() {
            let mut rip = d(vec![
                ("style", s(style)),
                ("k", f(scale(out_h))),
                ("colour", s(CURSOR_COLOUR)),
                ("dur", f(RIPPLE_SECONDS)),
                ("t", fl(&rip_rows.iter().map(|r| r.0).collect::<Vec<_>>())),
                ("x", fl(&rip_rows.iter().map(|r| r.1).collect::<Vec<_>>())),
                ("y", fl(&rip_rows.iter().map(|r| r.2).collect::<Vec<_>>())),
            ]);
            if !the_plan.removed.is_empty() {
                rip.insert("e", fl(&rip_rows.iter().map(|r| r.3).collect::<Vec<_>>()));
            }
            cfg.insert("rip", rip);
        }
        not_drawn.extend(rn);
        if (cfg.get("cur").is_some() || cfg.get("rip").is_some()) && !views.moves.is_empty() {
            cfg.insert("zm", views.page_moves());
        }
    }
    if !caps.is_empty() {
        cfg.insert("caps", Value::List(caps.clone()));
        cfg.insert("caps_style", d(vec![("fill", s(CAPTION_FILL)), ("ink", s(CAPTION_INK))]));
    }
    let mut zoom_block: Option<Value> = None;
    let mut zoom_entries: Vec<Value> = Vec::new();
    if zoom_fit {
        let placed = place_insets(&mut asks, the_plan, steps, &caps, &presses, viewport(steps));
        if let Some(fts) = &fits {
            cfg.insert("fz", fts.page());
        }
        if !placed.is_empty() {
            let mut rows: Vec<Value> = Vec::new();
            for &i in &placed {
                let a = &asks[i];
                let (w, ins) = (a.window.as_ref().expect("a placed ask has a window"), a.inset.as_ref().expect("a placed ask has an inset"));
                let mut row = vec![f(round_to(w.t0, 4)), f(round_to(w.d_in, 4)), f(round_to(w.t2, 4)), f(round_to(w.d_out, 4))];
                row.extend(ins.source.iter().map(|v| f(*v)));
                row.extend(ins.box_.iter().map(|v| f(*v)));
                rows.push(Value::List(row));
            }
            cfg.insert("ins", Value::List(rows));
            cfg.insert("ins_style", d(vec![("border", s(INSET_BORDER)), ("edge", s(INSET_EDGE)), ("k", f(scale(out_h)))]));
        }
        let (block, entries) = zoom_report(&mut asks, the_plan, steps);
        zoom_block = Some(block);
        zoom_entries = entries;
    }
    if matches!(&cfg, Value::Dict(items) if !items.is_empty()) {
        cfg.insert("hide", pairs_value(&merged(&hide_rows)));
    }
    let mut entries: Vec<Value> = drawn.clone();
    if let Some(c) = cursor_entry {
        entries.push(c);
    }
    if cursor_style.is_some() {
        entries.extend(rip_drawn);
    }
    entries.extend(zoom_entries);
    let omitted_nd = not_drawn.len().saturating_sub(MAX_NOT_DRAWN);
    let mut drawing = d(vec![
        ("planner", s(DRAW_PLANNER)),
        (
            "derived_from_timeline_only",
            s("steps[].caption (text, start, end, place), steps[].target.rect (and its scroll, the earlier reads' scroll and the click's press point), steps[].zoom, cursor.samples and cursor.clicks of the timeline and the plan's own crop; never a pixel of the film"),
        ),
        ("captions_drawn", n(drawn.len() as i64)),
        ("cursor_style", cursor_style.map_or(Value::Null, s)),
        ("ripples_drawn", n(rip_rows.len() as i64)),
        ("ripples_omitted", n(rip_omitted)),
        ("not_drawn", Value::List(not_drawn.iter().take(MAX_NOT_DRAWN).cloned().collect())),
        ("not_drawn_omitted", n(omitted_nd as i64)),
        ("suppress_spans", Value::List(hide_rows.iter().map(|(a, b, k)| d(vec![("t0", f(*a)), ("t1", f(*b)), ("why", s(k))])).collect())),
        ("suppress_spans_why", sv(hide_why.as_deref())),
        (
            "zoom_model",
            s("the live compositor's view, followed: an ease (cubic in-out over the step's zoom.seconds) to the zoom's crop at zoom.start and back to the whole frame at the step's end; a caption's target and the cursor are mapped through the view in effect at each time, and a caption is placed to keep off the target over its WHOLE span, not at one moment of it"),
        ),
        (
            "text_fit",
            s(&format!(
                "a line is counted in measure units (one per character, two for a wide East Asian one) of {} em each, at most {} lines, the last ending `...` where text was left; the page draws each line with a maximum width, so a line wider than the estimate is squeezed and never leaves the band",
                pct_g(CAPTION_ADVANCE_EM),
                CAPTION_MAX_LINES
            )),
        ),
        ("colours", d(vec![("caption_fill", s(CAPTION_FILL)), ("caption_ink", s(CAPTION_INK)), ("cursor", s(CURSOR_COLOUR))])),
    ]);
    if let Some(z) = zoom_block {
        drawing.insert("zoom_fit", z);
    }
    Some((cfg, entries, drawing))
}
