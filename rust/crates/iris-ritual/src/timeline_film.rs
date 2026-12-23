//! `iris/timeline_film.py` (P8-44 stage 4): `film_gaps` and `clock.span_check`, what the timeline says about the FILM as a whole.
//!
//! Both are pure builders over data the take already has, so neither adds a page call. `film_gaps` is the stretches of the film that are not the page (a shield, a card, a held
//! dialog, a tab switch, a viewport the frames did not match, or nothing arriving); `span_check` is the recorder's span against the container's own duration, with `ok: null` and a
//! reason where either is missing, never a guess. A RECORDING IS NEVER EVIDENCE: nothing reads either to decide anything. The live take's `idle` and `server-busy` gaps
//! (`idle_gaps`, `busy_gaps`) are P8-46's and are not here.

use iris_verdict::{text, Value};

use crate::measure::py_round;
use crate::mp4::Film;

/// `timeline_schema.FILM_GAP_MIN_SECONDS`.
pub const FILM_GAP_MIN_SECONDS: f64 = 1.0;
/// `timeline_schema.FILM_GAPS_MAX`.
pub const FILM_GAPS_MAX: usize = 96;
/// `timeline_schema.GAP_TAG_MAX`.
pub const GAP_TAG_MAX: i64 = 4096;
/// `timeline_film.GAP_MS`.
pub const GAP_MS: f64 = FILM_GAP_MIN_SECONDS * 1000.0;
/// `timeline_film.SPAN_TOLERANCE_S`.
pub const SPAN_TOLERANCE_S: f64 = 0.25;

fn ms(v: &Value) -> Option<f64> {
    match v {
        Value::Int(i) => Some(*i as f64),
        Value::Float(f) if f.is_finite() => Some(*f),
        _ => None,
    }
}

fn tag_of(v: &Value) -> Option<i64> {
    match v {
        Value::Int(i) if (0..GAP_TAG_MAX).contains(i) => Some(*i),
        _ => None,
    }
}

type Piece = (f64, f64);
type Tagged = (f64, f64, Option<i64>);

fn tagged(events: &[Value], kind: &str, end_ms: f64) -> Vec<Tagged> {
    let mut rows: Vec<(f64, bool, Option<i64>)> = Vec::new();
    for row in events {
        let Value::List(items) = row else { continue };
        if !(items.len() == 3 || items.len() == 4) || items[0].as_str() != Some(kind) {
            continue;
        }
        let on = match &items[1] {
            Value::Int(0) => Some(false),
            Value::Int(1) => Some(true),
            Value::Float(f) if *f == 0.0 => Some(false),
            Value::Float(f) if *f == 1.0 => Some(true),
            _ => None,
        };
        let (Some(at), Some(on)) = (ms(&items[2]), on) else { continue };
        if at >= 0.0 {
            rows.push((at, on, if items.len() == 4 { tag_of(&items[3]) } else { None }));
        }
    }
    rows.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
    let mut out: Vec<Tagged> = Vec::new();
    let mut since: Option<(f64, Option<i64>)> = None;
    for (at, on, mark) in rows {
        if on && since.is_none() {
            since = Some((at, mark));
        } else if !on {
            if let Some((s, tag)) = since.take() {
                out.push((s, at, tag));
            }
        }
    }
    if let Some((s, tag)) = since {
        out.push((s, s.max(end_ms), tag));
    }
    out.into_iter().map(|(a, z, t)| (a.max(0.0), z.min(end_ms), t)).filter(|(a, z, _)| z > a).collect()
}

fn intervals(events: &[Value], kind: &str, end_ms: f64) -> Vec<Piece> {
    tagged(events, kind, end_ms).into_iter().map(|(a, z, _)| (a, z)).collect()
}

fn minus(piece: Piece, others: &[Piece]) -> Vec<Piece> {
    let mut sorted: Vec<Piece> = others.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mut out = Vec::new();
    let mut a = piece.0;
    for (o0, o1) in sorted {
        if o1 <= a || o0 >= piece.1 {
            continue;
        }
        if o0 > a {
            out.push((a, o0));
        }
        a = a.max(o1);
    }
    if a < piece.1 {
        out.push((a, piece.1));
    }
    out
}

fn minus_tagged(piece: Tagged, others: &[Piece]) -> Vec<Tagged> {
    minus((piece.0, piece.1), others).into_iter().map(|(a, z)| (a, z, piece.2)).collect()
}

fn pieces_of(t: &[Tagged]) -> Vec<Piece> {
    t.iter().map(|(a, z, _)| (*a, *z)).collect()
}

/// `film_gaps(raw, end_s)`: `(gaps, capped)` from the compositor's bank, ordered and apart.
#[must_use]
pub fn film_gaps(raw: &Value, end_s: Option<f64>) -> (Vec<Value>, bool) {
    let end_ms = match end_s.filter(|f| f.is_finite()) {
        Some(e) => e * 1000.0,
        None => raw.get("now").and_then(ms).unwrap_or(0.0),
    };
    let events: &[Value] = match raw.get("events") {
        Some(Value::List(l)) => l,
        _ => &[],
    };
    let shield = intervals(events, "shield", end_ms);
    let dialog: Vec<Piece> = intervals(events, "dialog", end_ms).into_iter().flat_map(|d| minus(d, &shield)).collect();
    let mut sd = shield.clone();
    sd.extend(dialog.iter().copied());
    let tab: Vec<Tagged> = tagged(events, "tab-switch", end_ms).into_iter().flat_map(|d| minus_tagged(d, &sd)).collect();
    let mut sdt = sd.clone();
    sdt.extend(pieces_of(&tab));
    let view: Vec<Tagged> = tagged(events, "viewport", end_ms).into_iter().flat_map(|d| minus_tagged(d, &sdt)).collect();
    let mut edges = sd.clone();
    edges.extend(pieces_of(&tab));
    edges.extend(pieces_of(&view));
    let card: Vec<Piece> = intervals(events, "card", end_ms).into_iter().flat_map(|c| minus(c, &edges)).collect();
    let mut dark_raw: Vec<Piece> = Vec::new();
    let last = raw.get("last_decode").and_then(ms);
    if let Some(Value::List(rows)) = raw.get("dark") {
        for row in rows {
            if let Value::List(r) = row {
                if r.len() == 2 {
                    if let (Some(a), Some(z)) = (ms(&r[0]), ms(&r[1])) {
                        if 0.0 <= a && a < z {
                            dark_raw.push((a, z.min(end_ms)));
                        }
                    }
                }
            }
        }
    }
    match last {
        None => dark_raw = vec![(0.0, end_ms)],
        Some(l) if end_ms - l >= GAP_MS => dark_raw.push((l, end_ms)),
        Some(_) => {}
    }
    let mut covered = edges.clone();
    covered.extend(card.iter().copied());
    let mut dark: Vec<Piece> = Vec::new();
    for d in dark_raw {
        if d.1 <= d.0 {
            continue;
        }
        dark.extend(minus(d, &covered).into_iter().filter(|p| p.1 - p.0 >= GAP_MS));
    }
    let mut rows: Vec<(f64, f64, &str, Option<i64>)> = Vec::new();
    rows.extend(shield.iter().map(|&(a, z)| (a, z, "shield", None)));
    rows.extend(dialog.iter().map(|&(a, z)| (a, z, "dialog", None)));
    rows.extend(tab.iter().map(|&(a, z, t)| (a, z, "tab-switch", t)));
    rows.extend(view.iter().map(|&(a, z, t)| (a, z, "viewport", t)));
    rows.extend(card.iter().map(|&(a, z)| (a, z, "card", None)));
    rows.extend(dark.iter().map(|&(a, z)| (a, z, "no-frames", None)));
    rows.sort_by(|x, y| x.0.partial_cmp(&y.0).unwrap_or(std::cmp::Ordering::Equal).then(x.1.partial_cmp(&y.1).unwrap_or(std::cmp::Ordering::Equal)));
    let truthy = |k: &str| match raw.get(k) {
        Some(Value::Bool(b)) => *b,
        Some(Value::Int(i)) => *i != 0,
        Some(Value::Float(f)) => *f != 0.0,
        Some(Value::Str(s)) => !s.is_empty(),
        Some(Value::List(l)) => !l.is_empty(),
        Some(Value::Dict(d)) => !d.is_empty(),
        _ => false,
    };
    let capped = truthy("events_capped") || truthy("dark_capped") || rows.len() > FILM_GAPS_MAX;
    let mut gaps = Vec::new();
    for (a, z, why, tag) in rows.into_iter().take(FILM_GAPS_MAX) {
        let (t0, t1) = (py_round(a / 1000.0, 3), py_round(z / 1000.0, 3));
        if py_round(z / 1000.0, 3) > py_round(a / 1000.0, 3) {
            let mut gap = Value::dict(vec![("t0".into(), Value::Float(t0)), ("t1".into(), Value::Float(t1)), ("why".into(), Value::Str(why.to_string()))]);
            if let Some(n) = tag {
                gap.insert("n", Value::Int(n));
            }
            gaps.push(gap);
        }
    }
    (gaps, capped)
}

/// `film_gap_block(raw, end_s)`: the four timeline keys of `film_gaps`: the list (or null), why it is null, whether it is incomplete, and the threshold a `no-frames` gap needs.
#[must_use]
pub fn film_gap_block(raw: Option<&Value>, end_s: Option<f64>) -> Value {
    let (gaps, why, capped): (Option<Vec<Value>>, Option<String>, bool) = match raw {
        Some(r @ Value::Dict(_)) => {
            if !matches!(r.get("events"), Some(Value::List(_))) || !matches!(r.get("dark"), Some(Value::List(_))) {
                (None, Some("the compositor's gap bank did not answer in the shape iris reads".to_string()), false)
            } else {
                let (g, c) = film_gaps(r, end_s);
                (Some(g), None, c)
            }
        }
        _ => (None, Some("the compositor's gap bank could not be read, so iris cannot say where the film is not the page".to_string()), false),
    };
    Value::dict(vec![
        ("film_gaps".into(), gaps.map_or(Value::Null, Value::List)),
        ("film_gaps_reason".into(), why.map_or(Value::Null, Value::Str)),
        ("film_gaps_capped".into(), Value::Bool(capped)),
        ("film_gaps_threshold_s".into(), Value::Float(FILM_GAP_MIN_SECONDS)),
    ])
}

fn flat(s: &str, limit: usize) -> String {
    text::flat(s, Some(limit), false).into_string()
}

/// `_duration(container)`: `(seconds, basis)` of a parsed container, or `Err(why)`. Samples win: a chunked film's `mvhd` is zero.
fn duration(container: Option<&Film>) -> Result<(f64, &'static str), String> {
    let Some(c) = container else {
        return Err("the container was not parsed (no film was kept to read)".to_string());
    };
    if !c.ok || c.error.as_deref().is_some_and(|e| !e.is_empty()) {
        let e = c.error.as_deref().filter(|e| !e.is_empty()).unwrap_or("iris did not read it");
        return Err(format!("the container was not parsed: {}", flat(e, 200)));
    }
    if c.complete == Some(false) {
        let r = c.incomplete_reason.as_deref().filter(|e| !e.is_empty()).unwrap_or("the box tree is incomplete");
        return Err(format!("the container is incomplete ({}), so its duration is not the film's", flat(r, 160)));
    }
    for (v, basis) in [(c.duration_from_samples_s, "samples"), (c.movie_duration_s, "movie")] {
        if let Some(v) = v.filter(|v| v.is_finite() && *v > 0.0) {
            return Ok((py_round(v, 3), basis));
        }
    }
    Err("the container carries no duration iris can read (the samples gave none and the movie header is zero)".to_string())
}

/// `clock.span_check`: the recorder's span against the container's duration, `ok: null` with a reason where either is missing.
#[must_use]
pub fn span_check(recorder_span_s: Option<f64>, container: Option<&Film>) -> Value {
    let span = recorder_span_s.filter(|s| s.is_finite() && *s >= 0.0).map(|s| py_round(s, 3));
    let mut ok = Value::Null;
    let mut container_s = Value::Null;
    let mut diff_s = Value::Null;
    let mut basis_v = Value::Null;
    let mut reason = Value::Null;
    match duration(container) {
        Err(why) => reason = Value::Str(why),
        Ok((seconds, basis)) => {
            container_s = Value::Float(seconds);
            basis_v = Value::Str(basis.to_string());
            match span {
                None => reason = Value::Str("the recorder gave no span to compare the container with".to_string()),
                Some(sp) => {
                    let diff = py_round(seconds - sp, 3);
                    diff_s = Value::Float(diff);
                    let good = diff.abs() <= SPAN_TOLERANCE_S;
                    ok = Value::Bool(good);
                    if !good {
                        reason = Value::Str(format!(
                            "the container's duration disagrees with the recorder's span by {diff:.3} s (the tolerance is {SPAN_TOLERANCE_S:.2} s): film times in this timeline may not line up with the file"
                        ));
                    }
                }
            }
        }
    }
    Value::dict(vec![
        ("ok".into(), ok),
        ("recorder_span_s".into(), span.map_or(Value::Null, Value::Float)),
        ("container_s".into(), container_s),
        ("diff_s".into(), diff_s),
        ("tolerance_s".into(), Value::Float(SPAN_TOLERANCE_S)),
        ("container_basis".into(), basis_v),
        ("reason".into(), reason),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bank(events: Vec<Value>, dark: Vec<Value>, last: Option<f64>, now: f64) -> Value {
        Value::dict(vec![
            ("events".into(), Value::List(events)),
            ("dark".into(), Value::List(dark)),
            ("last_decode".into(), last.map_or(Value::Null, Value::Float)),
            ("now".into(), Value::Float(now)),
        ])
    }

    fn ev(kind: &str, on: i64, at: f64) -> Value {
        Value::List(vec![Value::Str(kind.into()), Value::Int(on), Value::Float(at)])
    }

    fn why_t0_t1(g: &Value) -> (String, f64, f64) {
        let f = |k: &str| match g.get(k) {
            Some(Value::Float(x)) => *x,
            _ => f64::NAN,
        };
        (g.get("why").and_then(Value::as_str).unwrap().to_string(), f("t0"), f("t1"))
    }

    #[test]
    fn a_page_that_stood_still_has_one_no_frames_gap_from_its_last_decode() {
        let (gaps, capped) = film_gaps(&bank(vec![], vec![], Some(100.0), 2000.0), Some(2.0));
        assert!(!capped);
        assert_eq!(gaps.len(), 1);
        assert_eq!(why_t0_t1(&gaps[0]), ("no-frames".to_string(), 0.1, 2.0));
    }

    #[test]
    fn no_decode_at_all_is_one_gap_over_the_whole_film() {
        let (gaps, _) = film_gaps(&bank(vec![], vec![], None, 0.0), Some(3.0));
        assert_eq!(why_t0_t1(&gaps[0]), ("no-frames".to_string(), 0.0, 3.0));
    }

    #[test]
    fn a_shield_outranks_a_card_over_the_same_stretch() {
        let events = vec![ev("shield", 1, 1000.0), ev("shield", 0, 2000.0), ev("card", 1, 500.0), ev("card", 0, 2500.0)];
        let (gaps, _) = film_gaps(&bank(events, vec![], Some(2400.0), 2500.0), Some(2.5));
        let rows: Vec<_> = gaps.iter().map(why_t0_t1).collect();
        assert_eq!(rows, vec![("card".to_string(), 0.5, 1.0), ("shield".to_string(), 1.0, 2.0), ("card".to_string(), 2.0, 2.5)]);
    }

    #[test]
    fn a_bank_that_is_not_one_is_a_reason_and_never_an_empty_list() {
        let b = film_gap_block(None, Some(1.0));
        assert_eq!(b.get("film_gaps"), Some(&Value::Null));
        assert!(b.get("film_gaps_reason").and_then(Value::as_str).unwrap().starts_with("the compositor's gap bank could not be read"));
        let b = film_gap_block(Some(&Value::dict(vec![("events".into(), Value::Null)])), Some(1.0));
        assert_eq!(b.get("film_gaps_reason").and_then(Value::as_str), Some("the compositor's gap bank did not answer in the shape iris reads"));
    }

    #[test]
    fn span_check_without_a_container_names_why() {
        let v = span_check(Some(1.5), None);
        assert_eq!(v.get("ok"), Some(&Value::Null));
        assert_eq!(v.get("recorder_span_s"), Some(&Value::Float(1.5)));
        assert_eq!(v.get("reason").and_then(Value::as_str), Some("the container was not parsed (no film was kept to read)"));
    }
}
