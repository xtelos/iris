//! Pacing and geometry for the verbs that move (`iris/actions_pacing.py`): the typing cadence, the wheel plan, the plain drag path and what moved the cursor.
//! The humanized glide (`_humanize_to`) is `humanize.rs` and the path it dispatches `glide.rs` (P8-44): `humanize` is ON only under `record` and the pixel verbs (I-8).

use iris_verdict::numeric::{self, Cast, Number};
use iris_verdict::{pystr, Value};

use super::pyrandom::Random;
use super::vocab::MOUSE_VERBS;
use crate::measure::py_round;

/// `actions.WHEEL_TICK`: one wheel notch, in CSS pixels.
pub const WHEEL_TICK: f64 = 120.0;
/// `actions.MAX_WHEEL_DELTA`.
pub const MAX_WHEEL_DELTA: f64 = 100_000.0;
/// `actions.MAX_WHEEL_TICKS`.
pub const MAX_WHEEL_TICKS: i64 = 200;
/// `actions.WHEEL_CADENCE`: seconds between wheel notches.
pub const WHEEL_CADENCE: f64 = 0.02;
/// `actions.MAX_CADENCE`.
pub const MAX_CADENCE: f64 = 2.0;
/// `actions.MAX_TYPING_SECONDS`: a bound on the TOTAL, which the per-character clamp does not give.
pub const MAX_TYPING_SECONDS: f64 = 30.0;
/// `pointer.DEFAULT_TARGET_SIZE`.
pub const DEFAULT_TARGET_SIZE: f64 = 24.0;
/// `pointer.MAX_DURATION`.
pub const MAX_DURATION: f64 = 3.0;
/// `pointer.DEFAULT_SPEED`.
pub const DEFAULT_SPEED: f64 = 1.0;

/// What `_typing_pace` returns: the per-character delays (`None` when the cadence is 0), the applied cadence, and the notes.
#[derive(Clone, Debug, PartialEq)]
pub struct Pace {
    pub delays: Option<Vec<f64>>,
    pub applied: f64,
    pub notes: Vec<String>,
}

fn num_f64(n: Number) -> f64 {
    match n {
        Number::Int(i) => i as f64,
        Number::Float(f) => f,
    }
}

/// `actions._typing_pace(text, cadence, seed=0)`: per-character delays in seconds, SHAPED rather than uniform (a repeated letter is faster, a shifted or punctuation key
/// slower) and SEEDED, so a take reproduces. Index 0 is unused: the first character is not waited for.
#[must_use]
pub fn typing_pace(text: &str, cadence: &Value) -> Pace {
    let chars: Vec<char> = text.chars().collect();
    let falsy = match cadence {
        Value::Null => true,
        Value::Bool(b) => !b,
        Value::Int(n) => *n == 0,
        Value::Float(f) => *f == 0.0,
        Value::Str(s) => s.is_empty(),
        Value::List(l) => l.is_empty(),
        Value::Dict(d) => d.is_empty(),
        Value::BigInt(_) => false,
    };
    if falsy || chars.is_empty() {
        return Pace { delays: None, applied: 0.0, notes: vec![] };
    }
    let clamp = numeric::clamped("cadence", cadence, Number::Float(0.0), Number::Float(0.0), Number::Float(MAX_CADENCE), Cast::Float, true).expect("float bounds");
    let mut notes: Vec<String> = clamp.note.into_iter().collect();
    let value = num_f64(clamp.value);
    if value == 0.0 {
        return Pace { delays: None, applied: 0.0, notes };
    }
    let mut rng = Random::new(0);
    let mut out = vec![0.0_f64];
    for i in 1..chars.len() {
        let (here, prev) = (chars[i], chars[i - 1]);
        let mut factor = 1.0;
        if here == prev {
            factor = 0.55;
        } else if !pystr::is_alnum(here) && here != ' ' {
            factor = 1.6;
        } else if here.is_uppercase() {
            factor = 1.25;
        }
        out.push((value * factor * rng.uniform(0.7, 1.35)).max(0.0));
    }
    let total = out.iter().fold(0.0, |a, b| a + b);
    if total > MAX_TYPING_SECONDS {
        notes.push(format!(
            "typing at cadence {} would have taken {:.0}s, scaled to {}",
            pystr::float_repr(value),
            total,
            pystr::float_repr(MAX_TYPING_SECONDS)
        ));
        // SCALED, NOT TRUNCATED: truncation would type the end at pipe speed and the start at the cadence
        let scale = MAX_TYPING_SECONDS / total;
        out = out.iter().map(|d| d * scale).collect();
    }
    Pace { delays: Some(out), applied: value, notes }
}

/// `round(sum(pace), 4)`.
#[must_use]
pub fn typing_seconds(delays: &[f64]) -> f64 {
    py_round(delays.iter().fold(0.0, |a, b| a + b), 4)
}

/// `actions._straight(a, b_, steps=12)`: a plain interpolation, for a drag with no pointer to glide with. A drag needs INTERMEDIATE moves whatever else is true.
#[must_use]
pub fn straight(a: (f64, f64), b: (f64, f64), steps: i64) -> Vec<(f64, f64, f64)> {
    (1..=steps).map(|i| (0.0, a.0 + (b.0 - a.0) * i as f64 / steps as f64, a.1 + (b.1 - a.1) * i as f64 / steps as f64)).collect()
}

/// `actions._wheel_plan(value)`: `(total delta, ticks, notes)`. A bare number is a total deltaY in CSS pixels; negative scrolls up. Clamped, and the clamp reported.
pub fn wheel_plan(value: &Value) -> Result<(f64, i64, Vec<String>), String> {
    let shown = |v: &Value| iris_script::pyrepr::repr_or_big(v);
    let not_a_number = || format!("wheel needs a deltaY in pixels (a number, negative scrolls up); got {}", shown(value));
    let total = match value {
        Value::Int(n) => *n as f64,
        Value::BigInt(d) => d.parse::<f64>().unwrap_or(f64::NAN),
        Value::Float(f) => *f,
        Value::Bool(b) => f64::from(u8::from(*b)),
        Value::Str(s) => pystr::float_from_str(s).ok_or_else(not_a_number)?,
        Value::Null | Value::List(_) | Value::Dict(_) => return Err(not_a_number()),
    };
    if matches!(value, Value::Bool(_)) || !total.is_finite() {
        return Err(format!("wheel deltaY must be a finite number; got {}", shown(value)));
    }
    let mut notes = vec![];
    let mut total = total;
    if total.abs() > MAX_WHEEL_DELTA {
        total = MAX_WHEEL_DELTA.copysign(total);
        notes.push(format!("deltaY {} was beyond +-{}, clamped", shown(value), pystr::float_repr(MAX_WHEEL_DELTA)));
    }
    let ticks = ((total.abs() / WHEEL_TICK).round_ties_even().max(1.0)).min(MAX_WHEEL_TICKS as f64) as i64;
    Ok((total, ticks, notes))
}

/// `actions._moved_the_cursor(verb, detail, glide_seconds)`: did this step actually move the browser's pointer? THE VERB NAME IS NOT THE ANSWER: a glide moves it, and a
/// mouse verb moves it unless its own detail says it dispatched nothing (`clicked: False`).
#[must_use]
pub fn moved_the_cursor(verb: &str, detail: Option<&Value>, glide_seconds: Option<f64>) -> bool {
    if glide_seconds.is_some() {
        return true;
    }
    if !MOUSE_VERBS.contains(&verb) {
        return false;
    }
    !matches!(detail.and_then(|d| d.get("clicked")), Some(Value::Bool(false)))
}

/// `actions._target_size(gate)`: the smaller side of the gate's measured box, for Fitts's law.
#[must_use]
pub fn target_size(gate: Option<&Value>) -> f64 {
    let box_ = gate.and_then(|g| g.get("checked")).and_then(|c| c.get("box"));
    let Some(Value::List(b)) = box_ else { return DEFAULT_TARGET_SIZE };
    if b.len() < 4 {
        return DEFAULT_TARGET_SIZE;
    }
    let as_f = |v: &Value| match v {
        Value::Int(n) => Some(*n as f64),
        Value::Float(f) => Some(*f),
        _ => None,
    };
    let (Some(w), Some(h)) = (as_f(&b[2]), as_f(&b[3])) else { return DEFAULT_TARGET_SIZE };
    let smaller = w.min(h);
    if !smaller.is_finite() || smaller <= 0.0 {
        return DEFAULT_TARGET_SIZE;
    }
    smaller
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pace_is_the_pythons_for_seed_zero() {
        // `_typing_pace("hi", 0.02)` in CPython: [0.0, 0.02 * 1.0 * Random(0).uniform(0.7, 1.35)]
        let p = typing_pace("hi", &Value::Float(0.02));
        let d = p.delays.expect("a pace");
        assert_eq!(d.len(), 2);
        assert_eq!(d[0], 0.0);
        assert_eq!(d[1], 0.02 * 1.0 * 1.248_874_203_491_281_4);
        assert!(typing_pace("", &Value::Float(0.02)).delays.is_none());
        assert!(typing_pace("hi", &Value::Float(0.0)).delays.is_none());
    }

    #[test]
    fn a_wheel_is_clamped_and_says_so() {
        let (total, ticks, notes) = wheel_plan(&Value::Int(5000)).expect("a plan");
        assert_eq!((total, ticks, notes.len()), (5000.0, 42, 0));
        let (total, ticks, notes) = wheel_plan(&Value::Float(-1e9)).expect("a plan");
        assert_eq!((total, ticks), (-100_000.0, 200));
        assert!(notes[0].starts_with("deltaY -1000000000.0 was beyond +-100000.0, clamped"), "{notes:?}");
        assert!(wheel_plan(&Value::Str("abc".into())).is_err() && wheel_plan(&Value::Bool(true)).is_err() && wheel_plan(&Value::Null).is_err());
        assert_eq!(wheel_plan(&Value::Int(0)).expect("plan").1, 1);
    }
}
