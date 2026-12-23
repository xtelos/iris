//! The hand's path (`iris/pointer.py`: `glide`, `duration_for`, `path_bounds`; P8-44): a seeded minimum-jerk move along a Bezier that bends, with an overshoot on a long move.
//!
//! It is ON only under `record` and the pixel verbs (I-8), never on a verification path. Determinism is the requirement: every random number comes from a Mersenne Twister seeded by the
//! caller ([`Random`], CPython's own), so one seed is one path, float for float, and `tests/glide_differential.rs` holds that against the frozen `pointer.py` over many seeds.
//! The endpoints are exact (the first sample is the origin and the last the target, as the floats the caller passed).

use iris_verdict::numeric::{self, Cast, Number};
use iris_verdict::{pystr, Value};

use super::pyrandom::Random;
use super::Raise;
use crate::measure::py_round;

/// `pointer.FITTS_A` and `FITTS_B`: Fitts's law, Shannon formulation, `MT = A + B * log2(D / W + 1)`, in seconds.
pub const FITTS_A: f64 = 0.08;
pub const FITTS_B: f64 = 0.12;
/// `pointer.DEFAULT_TARGET_SIZE`.
pub const DEFAULT_TARGET_SIZE: f64 = 24.0;
/// `pointer.SAMPLE_HZ`.
pub const SAMPLE_HZ: f64 = 60.0;
/// `pointer.DEFAULT_SPEED`, `MIN_SPEED`, `MAX_SPEED`.
pub const DEFAULT_SPEED: f64 = 1.0;
pub const MIN_SPEED: f64 = 0.1;
pub const MAX_SPEED: f64 = 10.0;
/// `pointer.MIN_DURATION`, `MAX_DURATION`.
pub const MIN_DURATION: f64 = 0.05;
pub const MAX_DURATION: f64 = 3.0;
/// `pointer.MAX_POINTS`.
pub const MAX_POINTS: f64 = 600.0;
/// `pointer.CURVE_FRACTION`: how far the control points may be pushed off the straight line, as a fraction of the distance.
pub const CURVE_FRACTION: f64 = 0.12;
/// `pointer.OVERSHOOT_MIN_DISTANCE`, `OVERSHOOT_FRACTION`, `OVERSHOOT_MAX`.
pub const OVERSHOOT_MIN_DISTANCE: f64 = 240.0;
pub const OVERSHOOT_FRACTION: f64 = 0.06;
pub const OVERSHOOT_MAX: f64 = 24.0;
/// `pointer.OVERSHOOT_CORRECT_FROM`.
pub const OVERSHOOT_CORRECT_FROM: f64 = 0.75;

/// The seed a glide is given. A [`Pointer`](super::pointer::Pointer) always hands an int; the others are what `glide(.., seed=)` accepts and says it coerced (`_seeded`).
#[derive(Clone, Debug, PartialEq)]
pub enum Seed {
    Int(i128),
    Float(f64),
    /// Not a number at all (a string, `None`, a bool): the Python's `repr` of it, for the note.
    Other(String),
}

/// What `glide` returns: `{"points": [(t, x, y), ...], "seconds", "overshot", "adjusted"}`.
#[derive(Clone, Debug, PartialEq)]
pub struct Path {
    /// `(t, x, y)`: `t` is seconds from the start of the move. The first is exactly the origin at 0, the last exactly the target.
    pub points: Vec<(f64, f64, f64)>,
    pub seconds: f64,
    pub overshot: bool,
    pub adjusted: Vec<String>,
}

fn num_f64(n: Number) -> f64 {
    match n {
        Number::Int(i) => i as f64,
        Number::Float(f) => f,
    }
}

/// `math.hypot(x, y)`.
///
/// CPython 3.10 computes it with a double-length correction, so the result is correctly rounded in virtually every case, where a libm `hypot` may be one ulp off. The distance seeds the
/// bend, the duration and the sample count, so a last-bit difference would move every point of the path. The exact value is found here from the correctly rounded `sqrt` of the sum of
/// the squares in extended precision (two-product splitting) and one Newton step.
#[must_use]
pub fn hypot(x: f64, y: f64) -> f64 {
    if x.is_infinite() || y.is_infinite() {
        return f64::INFINITY;
    }
    if x.is_nan() || y.is_nan() {
        return f64::NAN;
    }
    let (ax, ay) = (x.abs(), y.abs());
    let max = ax.max(ay);
    if max == 0.0 {
        return 0.0;
    }
    if ax == 0.0 || ay == 0.0 {
        return max;
    }
    // scale by a power of two so the squares neither overflow nor underflow
    // (in two halves: 2^1070 alone overflows, and a subnormal needs it)
    let e = max.log2().floor() as i32;
    let (k1, k2) = (-e / 2, -e - (-e / 2));
    let up = |v: f64| v * 2f64.powi(k1) * 2f64.powi(k2);
    let (sx, sy) = (up(ax), up(ay));
    let (hx, lx) = two_square(sx);
    let (hy, ly) = two_square(sy);
    // s = hx + hy + lx + ly, as a double-double
    let (s_hi, s_lo0) = two_sum(hx, hy);
    let s_lo = s_lo0 + (lx + ly);
    let (s_hi, s_lo) = fast_two_sum(s_hi, s_lo);
    let mut h = s_hi.sqrt();
    // one correction: h' = h + (s - h*h) / (2h), with h*h taken exactly
    let (ph, pl) = two_square(h);
    let residual = ((s_hi - ph) - pl) + s_lo;
    h += residual / (2.0 * h);
    h / 2f64.powi(k1) / 2f64.powi(k2)
}

fn two_sum(a: f64, b: f64) -> (f64, f64) {
    let s = a + b;
    let bb = s - a;
    (s, (a - (s - bb)) + (b - bb))
}

fn fast_two_sum(a: f64, b: f64) -> (f64, f64) {
    let s = a + b;
    (s, b - (s - a))
}

/// `x * x` as `(hi, lo)` with `hi + lo` exact (Dekker's split; `f64::mul_add` is not used, so the result does not depend on the target's FMA).
fn two_square(x: f64) -> (f64, f64) {
    let c = 134_217_729.0 * x; // 2^27 + 1
    let hi_part = c - (c - x);
    let lo_part = x - hi_part;
    let p = x * x;
    let err = ((hi_part * hi_part - p) + 2.0 * hi_part * lo_part) + lo_part * lo_part;
    (p, err)
}

/// `pointer.duration_for(distance, target_size, speed)`: Fitts's law, clamped. Seconds. `speed` DIVIDES the time, so a bigger number is a faster hand.
#[must_use]
pub fn duration_for(distance: f64, target_size: f64, speed: f64) -> f64 {
    let size = target_size.max(1.0);
    let d = distance.max(0.0);
    let index = (d / size + 1.0).log2();
    let seconds = (FITTS_A + FITTS_B * index) / MIN_SPEED.max(speed);
    MAX_DURATION.min(MIN_DURATION.max(seconds))
}

/// `pointer._minimum_jerk(t)`: the fraction of the path travelled at time fraction `t`. 0 at 0, 1 at 1.
#[must_use]
pub fn minimum_jerk(t: f64) -> f64 {
    t * t * t * (10.0 - 15.0 * t + 6.0 * t * t)
}

fn bezier(p0: (f64, f64), p1: (f64, f64), p2: (f64, f64), p3: (f64, f64), s: f64) -> (f64, f64) {
    let u = 1.0 - s;
    let a = u * u * u;
    let b = 3.0 * u * u * s;
    let c = 3.0 * u * s * s;
    let d = s * s * s;
    (a * p0.0 + b * p1.0 + c * p2.0 + d * p3.0, a * p0.1 + b * p1.1 + c * p2.1 + d * p3.1)
}

/// `pointer.path_bounds(a, b)`: the box `(x0, y0, x1, y1)` every point of `glide(a, b, ..)` lies within (a Bezier lies inside the convex hull of its control points, so bounding the push bounds the path).
#[must_use]
pub fn path_bounds(a: (f64, f64), b: (f64, f64)) -> (f64, f64, f64, f64) {
    let distance = hypot(b.0 - a.0, b.1 - a.1);
    let mut margin = CURVE_FRACTION * distance;
    if distance >= OVERSHOOT_MIN_DISTANCE {
        margin += OVERSHOOT_MAX.min(OVERSHOOT_FRACTION * distance);
    }
    (a.0.min(b.0) - margin, a.1.min(b.1) - margin, a.0.max(b.0) + margin, a.1.max(b.1) + margin)
}

/// The little-endian 32-bit words of `abs(trunc(f))` for a finite float, exactly (a float past 2^127 is an int CPython seeds from whole).
fn float_int_key(f: f64) -> Vec<u32> {
    let t = f.trunc().abs();
    if t < 1.0 {
        return vec![0];
    }
    let bits = t.to_bits();
    let exp = ((bits >> 52) & 0x7ff) as i32 - 1075;
    let mant = (bits & ((1u64 << 52) - 1)) | (1u64 << 52);
    let mut words: Vec<u32> = vec![(mant & 0xffff_ffff) as u32, (mant >> 32) as u32];
    if exp < 0 {
        let m = mant >> (-exp).min(63);
        words = vec![(m & 0xffff_ffff) as u32, (m >> 32) as u32];
    } else {
        let (whole, bit) = ((exp / 32) as usize, (exp % 32) as u32);
        let mut shifted = vec![0u32; whole];
        let mut carry = 0u32;
        for w in &words {
            let v = (u64::from(*w) << bit) | u64::from(carry);
            shifted.push((v & 0xffff_ffff) as u32);
            carry = (v >> 32) as u32;
        }
        shifted.push(carry);
        words = shifted;
    }
    while words.len() > 1 && words.last() == Some(&0) {
        words.pop();
    }
    words
}

/// `pointer._seeded(seed)`: the generator and the notes. A seed that is not a finite whole number is coerced and REPORTED, never refused.
fn seeded(seed: &Seed) -> (Random, Vec<String>) {
    let mut notes = vec![];
    match seed {
        Seed::Other(repr) => {
            notes.push(format!("seed {repr} is not a number, using 0"));
            (Random::new(0), notes)
        }
        Seed::Float(f) if !f.is_finite() => {
            notes.push("seed was not finite, using 0".to_string());
            (Random::new(0), notes)
        }
        Seed::Float(f) => {
            if f.trunc() != *f {
                // `%d` of `int(seed)`: an int of any size, so the text is the float's integer part
                let whole = f.trunc();
                let shown = if whole.abs() < 1e15 { format!("{}", whole as i64) } else { format!("{whole:.0}") };
                notes.push(format!("seed {} is not a whole number, using {shown}", pystr::float_repr(*f)));
            }
            (Random::from_key(&float_int_key(*f)), notes)
        }
        Seed::Int(n) => (Random::from_int(*n), notes),
    }
}

/// `pointer.glide(a, b, seed, speed, target_size)`: the timed path a hand would take from `a` to `b`. `speed` and `target_size` are any JSON values (clamped, and the clamp reported in `adjusted`).
///
/// # Errors
/// `Raise::ValueError` for a non-finite component, or two finite points whose distance overflows.
pub fn glide(a: (f64, f64), b: (f64, f64), seed: &Seed, speed: &Value, target_size: &Value) -> Result<Path, Raise> {
    let mut adjusted: Vec<String> = vec![];
    let sp = numeric::clamped("speed", speed, Number::Float(DEFAULT_SPEED), Number::Float(MIN_SPEED), Number::Float(MAX_SPEED), Cast::Float, true).expect("float bounds");
    adjusted.extend(sp.note);
    let ts = numeric::clamped("target_size", target_size, Number::Float(DEFAULT_TARGET_SIZE), Number::Float(1.0), Number::Float(4096.0), Cast::Float, true).expect("float bounds");
    adjusted.extend(ts.note);
    let (speed, target_size) = (num_f64(sp.value), num_f64(ts.value));
    for (name, pt) in [("from", a), ("to", b)] {
        for (i, v) in [pt.0, pt.1].into_iter().enumerate() {
            if !v.is_finite() {
                return Err(Raise::ValueError(format!("glide {name} point component {i} is not a finite number: {}", pystr::float_repr(v))));
            }
        }
    }
    let (mut rng, seed_notes) = seeded(seed);
    adjusted.extend(seed_notes);

    let (ax, ay) = a;
    let (bx, by) = b;
    let (dx, dy) = (bx - ax, by - ay);
    let distance = hypot(dx, dy);
    if !distance.is_finite() {
        // FINITE COMPONENTS CAN STILL OVERFLOW: `hypot(1.5e308, 1.5e308)` is inf without raising
        return Err(Raise::ValueError(format!(
            "glide distance is not finite: the two points are ({}, {}) and ({}, {})",
            pystr::float_repr(ax),
            pystr::float_repr(ay),
            pystr::float_repr(bx),
            pystr::float_repr(by)
        )));
    }
    let seconds = duration_for(distance, target_size, speed);
    if distance == 0.0 {
        // NOT AN ERROR AND NOT AN EMPTY PATH: the one event the caller would have got anyway
        return Ok(Path { points: vec![(0.0, ax, ay)], seconds: 0.0, overshot: false, adjusted });
    }
    let (nx, ny) = (-dy / distance, dx / distance);
    let limit = CURVE_FRACTION * distance;
    let push1 = rng.uniform(-limit, limit);
    let push2 = rng.uniform(-limit, limit);
    let p1 = (ax + dx * 0.3 + nx * push1, ay + dy * 0.3 + ny * push1);
    let p2 = (ax + dx * 0.7 + nx * push2, ay + dy * 0.7 + ny * push2);

    let mut overshoot = 0.0;
    if distance >= OVERSHOOT_MIN_DISTANCE {
        overshoot = OVERSHOOT_MAX.min(OVERSHOOT_FRACTION * distance);
    }
    // THE HAND AIMS PAST THE TARGET AND IS PULLED BACK, which is what an overshoot is
    let aim = (bx + (dx / distance) * overshoot, by + (dy / distance) * overshoot);
    let steps = MAX_POINTS.min(2f64.max((seconds * SAMPLE_HZ).round_ties_even())) as i64;
    let mut points: Vec<(f64, f64, f64)> = Vec::with_capacity(steps as usize + 1);
    for i in 0..=steps {
        let frac = i as f64 / steps as f64;
        let travelled = minimum_jerk(frac);
        let (mut x, mut y) = bezier((ax, ay), p1, p2, aim, travelled);
        if overshoot != 0.0 && frac > OVERSHOOT_CORRECT_FROM {
            // blended back to the true target on its own minimum-jerk curve, landing EXACTLY on it at frac 1.0
            let u = (frac - OVERSHOOT_CORRECT_FROM) / (1.0 - OVERSHOOT_CORRECT_FROM);
            let w = minimum_jerk(u);
            x = x * (1.0 - w) + bx * w;
            y = y * (1.0 - w) + by * w;
        }
        points.push((py_round(frac * seconds, 6), x, y));
    }
    // EXACT ENDPOINTS, asserted by construction rather than hoped for
    points[0] = (0.0, ax, ay);
    let last = points.len() - 1;
    points[last] = (py_round(seconds, 6), bx, by);
    Ok(Path { points, seconds, overshot: overshoot != 0.0, adjusted })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fl(f: f64) -> Value {
        Value::Float(f)
    }

    #[test]
    fn the_endpoints_are_exact_and_the_path_stays_in_its_box() {
        for seed in 0..40 {
            let (a, b) = ((10.0, 20.0), (700.0, 450.0));
            let p = glide(a, b, &Seed::Int(seed), &fl(1.0), &fl(24.0)).expect("a path");
            assert_eq!(p.points[0], (0.0, a.0, a.1));
            assert_eq!(p.points[p.points.len() - 1].1, b.0);
            assert_eq!(p.points[p.points.len() - 1].2, b.1);
            let (x0, y0, x1, y1) = path_bounds(a, b);
            assert!(p.points.iter().all(|(_, x, y)| *x >= x0 && *x <= x1 && *y >= y0 && *y <= y1), "seed {seed}");
            assert!(p.overshot);
        }
    }

    #[test]
    fn one_seed_is_one_path_and_another_is_another() {
        let g = |s: i128| glide((0.0, 0.0), (300.0, 100.0), &Seed::Int(s), &fl(1.0), &fl(24.0)).expect("a path");
        assert_eq!(g(7), g(7));
        assert_ne!(g(7).points, g(8).points);
    }

    #[test]
    fn a_zero_distance_is_one_point() {
        let p = glide((5.0, 6.0), (5.0, 6.0), &Seed::Int(1), &fl(1.0), &fl(24.0)).expect("a path");
        assert_eq!((p.points.len(), p.seconds, p.overshot), (1, 0.0, false));
    }

    #[test]
    fn a_non_finite_component_and_an_overflowing_distance_are_refused() {
        let nan = glide((f64::NAN, 0.0), (1.0, 1.0), &Seed::Int(0), &fl(1.0), &fl(24.0));
        assert!(matches!(nan, Err(Raise::ValueError(m)) if m == "glide from point component 0 is not a finite number: nan"));
        let big = glide((1.5e308, 1.5e308), (-1.5e308, -1.5e308), &Seed::Int(0), &fl(1.0), &fl(24.0));
        assert!(matches!(big, Err(Raise::ValueError(m)) if m.starts_with("glide distance is not finite: the two points are (1.5e+308, 1.5e+308)")));
    }

    #[test]
    fn a_seed_that_is_not_a_whole_finite_number_is_coerced_and_said() {
        let p = glide((0.0, 0.0), (100.0, 0.0), &Seed::Float(3.5), &fl(1.0), &fl(24.0)).expect("a path");
        assert_eq!(p.adjusted, vec!["seed 3.5 is not a whole number, using 3".to_string()]);
        let q = glide((0.0, 0.0), (100.0, 0.0), &Seed::Float(f64::NAN), &fl(1.0), &fl(24.0)).expect("a path");
        assert_eq!(q.adjusted, vec!["seed was not finite, using 0".to_string()]);
    }
}
