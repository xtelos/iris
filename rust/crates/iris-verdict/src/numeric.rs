//! `iris/numeric.py`: the one place a caller-chosen number is validated and clamped (invariant I-11).
//!
//! WHY ONE IMPLEMENTATION, and why the language does not help: `"nan".parse::<f64>()` succeeds in Rust as it does in
//! Python, JSON text can carry `NaN` and `Infinity` to a parser that accepts them, and a schema that says "number"
//! excludes neither.
//!
//! * A non-finite float is an infinite loop wearing a legal value (`now >= nan` is never true, so a poll against a
//!   NaN deadline never ends).
//! * A clamp with no finiteness check sends `inf` to the ceiling, and the ceiling MEANS the most permissive setting
//!   there is (`pixel_fraction: Infinity` once answered `visual-match` over a million differing pixels).
//!
//! So every door here tests finiteness FIRST and sends a non-finite or unreadable value to the DEFAULT, never to a
//! bound, and the results are types with no public constructor: [`Finite`], [`Range`], [`Clamped`], [`ClampedInt`],
//! [`Seconds`] and [`Hold`] can each be built only by passing through the check that makes them true. There is no
//! `From<f64>` and no `Default` for any of them.
//!
//! ```compile_fail
//! use iris_verdict::numeric::Clamped;
//! let _ = Clamped(f64::NAN); // the field is private: only a clamp builds one
//! ```
//!
//! ```compile_fail
//! use iris_verdict::numeric::Finite;
//! let _: Finite = f64::INFINITY.into(); // no conversion from a raw float
//! ```
//!
//! Python's input types are the [`Value`] variants. A bool is NOT a number (`True` is an `int` there and a caller
//! who sent `true` sent the wrong thing), a string is not a number except at the one lenient door
//! ([`coerce_finite`]), and an integer too large for a float (a 400-digit number in a document a person wrote) is
//! "not finite", never an error that unwinds out of a door whose contract says it never raises.

use crate::pystr;
use crate::value::Value;

/// The longest a key or a mouse button may be held down by one act, in seconds (`numeric.MAX_HOLD`).
pub const MAX_HOLD: f64 = 10.0;

/// An `f64` that is not NaN and not infinite. The only way to get one from a raw float is [`Finite::new`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Finite(f64);

impl Finite {
    /// `Some` for a finite float, `None` for NaN and either infinity.
    #[must_use]
    pub fn new(value: f64) -> Option<Finite> {
        value.is_finite().then_some(Finite(value))
    }

    /// The number.
    #[must_use]
    pub fn get(self) -> f64 {
        self.0
    }
}

/// Inclusive bounds, both finite. A `low` above `high` is allowed and answers `high`, as Python's `min(high, max(low, x))`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Range {
    low: Finite,
    high: Finite,
}

impl Range {
    /// `None` when either bound is not finite: a bound is a constant a programmer wrote, and `inf` as a ceiling is the
    /// bug this module exists to refuse.
    #[must_use]
    pub fn new(low: f64, high: f64) -> Option<Range> {
        Some(Range { low: Finite::new(low)?, high: Finite::new(high)? })
    }
}

/// A float that was clamped into a [`Range`] (or is the default): finite by construction.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Clamped(f64);

impl Clamped {
    /// The number.
    #[must_use]
    pub fn get(self) -> f64 {
        self.0
    }
}

/// An integer clamped into `[low, high]` (or the default).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClampedInt(i64);

impl ClampedInt {
    /// The number.
    #[must_use]
    pub fn get(self) -> i64 {
        self.0
    }
}

/// A budget iris can count down: a float in `[0, ceiling]`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Seconds(f64);

impl Seconds {
    /// The number of seconds.
    #[must_use]
    pub fn get(self) -> f64 {
        self.0
    }
}

/// Python's `min(a, b)`: `b` only when it is strictly smaller (so on a tie, and for the zeros, `a` stays).
fn py_min(a: f64, b: f64) -> f64 {
    if b < a { b } else { a }
}

/// Python's `max(a, b)`: `b` only when it is strictly larger.
fn py_max(a: f64, b: f64) -> f64 {
    if b > a { b } else { a }
}

/// `float(value)` for an int too large to hold: the digits parsed as a float, infinite where Python raises `OverflowError`.
fn big_to_f64(digits: &str) -> f64 {
    digits.parse::<f64>().unwrap_or(f64::INFINITY)
}

/// `math.isfinite` through the OverflowError-safe door: a real number, finite, not a bool. Never raises.
#[must_use]
pub fn is_finite_number(value: &Value) -> bool {
    match value {
        Value::Int(_) => true,
        Value::BigInt(digits) => big_to_f64(digits).is_finite(),
        Value::Float(f) => f.is_finite(),
        Value::Null | Value::Bool(_) | Value::Str(_) | Value::List(_) | Value::Dict(_) => false,
    }
}

/// The `float()` of a value that [`is_finite_number`] accepted.
fn number_as_f64(value: &Value) -> Option<f64> {
    match value {
        Value::Int(n) => Some(*n as f64),
        Value::BigInt(digits) => Some(big_to_f64(digits)),
        Value::Float(f) => Some(*f),
        Value::Null | Value::Bool(_) | Value::Str(_) | Value::List(_) | Value::Dict(_) => None,
    }
}

/// `numeric.finite_float`: `float(value)` for a finite real number, else `None`. Page-supplied numbers go here.
#[must_use]
pub fn finite_float(value: &Value) -> Option<Finite> {
    if is_finite_number(value) { number_as_f64(value).and_then(Finite::new) } else { None }
}

/// `float(value)` as Python does it: a bool is 1.0 or 0.0, a string is read by `float()`'s own grammar, a `None`, list
/// or dict is a `TypeError`, an integer too large for a float an `OverflowError`. `None` for each failure.
fn python_float(value: &Value) -> Option<f64> {
    match value {
        Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        Value::Int(n) => Some(*n as f64),
        Value::BigInt(digits) => Some(big_to_f64(digits)).filter(|f| f.is_finite()),
        Value::Float(f) => Some(*f),
        Value::Str(s) => pystr::float_from_str(s),
        Value::Null | Value::List(_) | Value::Dict(_) => None,
    }
}

/// `numeric.coerce_finite`: `float(value)` if that is finite, else `None` (the caller's default). Accepts whatever
/// `float()` accepts: the one door that is LENIENT about type (a numeric string is a number here).
#[must_use]
pub fn coerce_finite(value: &Value) -> Option<Finite> {
    python_float(value).and_then(Finite::new)
}

/// `numeric.clamp_finite`: `value` clamped into the range; non-finite or unreadable gives `default`. NEVER a bound for
/// a non-finite value: `inf` sent to the ceiling MEANS the maximum.
pub fn clamp_finite(value: &Value, range: Range, default: Finite) -> Clamped {
    match coerce_finite(value) {
        None => Clamped(default.0),
        Some(out) => Clamped(py_min(range.high.0, py_max(range.low.0, out.0))),
    }
}

/// `numeric.clamp_int`: an int in `[low, high]`; anything that is not a finite real number gives `default`.
pub fn clamp_int(value: &Value, low: i64, high: i64, default: i64) -> ClampedInt {
    if !is_finite_number(value) {
        return ClampedInt(default);
    }
    let truncated: i128 = match value {
        Value::Int(n) => i128::from(*n),
        Value::BigInt(digits) => {
            if digits.starts_with('-') { i128::MIN } else { i128::MAX }
        }
        Value::Float(f) => *f as i128,
        Value::Null | Value::Bool(_) | Value::Str(_) | Value::List(_) | Value::Dict(_) => return ClampedInt(default),
    };
    let (low, high) = (i128::from(low), i128::from(high));
    // max(low, min(high, int(value))), each keeping its first argument on a tie
    let m = if truncated < high { truncated } else { high };
    let out = if m > low { m } else { low };
    ClampedInt(i64::try_from(out).unwrap_or(default))
}

/// `numeric.capped_seconds`: a float in `[0, ceiling]`. Anything that is not a finite real number is 0.0, which is
/// "do not wait" and is a real behaviour with a truthful state attached, where a non-finite budget is an infinite poll.
pub fn capped_seconds(value: &Value, ceiling: Finite) -> Seconds {
    match finite_float(value) {
        None => Seconds(0.0),
        Some(v) => Seconds(py_max(0.0, py_min(v.0, ceiling.0))),
    }
}

// ------------------------------------------------------------------------------------------------ clamped

/// A number as a caller's constant spells it: Python keeps an int an int and a float a float, and prints them differently.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Number {
    /// An int.
    Int(i64),
    /// A float.
    Float(f64),
}

impl std::fmt::Display for Number {
    /// `str(n)`: an int's digits, a float's `repr`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Number::Int(n) => write!(f, "{n}"),
            Number::Float(x) => f.write_str(&pystr::float_repr(*x)),
        }
    }
}

/// The `cast` argument of `numeric.clamped`: `float` or `int`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cast {
    /// `float(x)`
    Float,
    /// `int(x)`, which truncates toward zero.
    Int,
}

/// What `clamped` answers: the value, and the note that says what happened (or `None` when nothing did).
#[derive(Clone, Debug, PartialEq)]
pub struct Clamp {
    /// The value to use.
    pub value: Number,
    /// What happened to the value the caller sent, when something did.
    pub note: Option<String>,
}

/// An exact int-or-float for comparison (Python compares an int with a float exactly, never through a lossy float).
#[derive(Clone, Copy)]
enum Num {
    I(i128),
    F(f64),
}

fn cmp_num(a: Num, b: Num) -> Option<std::cmp::Ordering> {
    use std::cmp::Ordering;
    match (a, b) {
        (Num::I(x), Num::I(y)) => Some(x.cmp(&y)),
        (Num::F(x), Num::F(y)) => x.partial_cmp(&y),
        (Num::I(x), Num::F(y)) => cmp_int_float(x, y),
        (Num::F(x), Num::I(y)) => cmp_int_float(y, x).map(Ordering::reverse),
    }
}

fn cmp_int_float(a: i128, b: f64) -> Option<std::cmp::Ordering> {
    use std::cmp::Ordering;
    if b.is_nan() {
        return None;
    }
    if b >= 1.7e38 {
        return Some(Ordering::Less);
    }
    if b <= -1.7e38 {
        return Some(Ordering::Greater);
    }
    let whole = b.trunc() as i128;
    match a.cmp(&whole) {
        Ordering::Equal => {
            let frac = b - b.trunc();
            Some(if frac > 0.0 {
                Ordering::Less
            } else if frac < 0.0 {
                Ordering::Greater
            } else {
                Ordering::Equal
            })
        }
        other => Some(other),
    }
}

fn number_num(n: Number) -> Num {
    match n {
        Number::Int(i) => Num::I(i128::from(i)),
        Number::Float(f) => Num::F(f),
    }
}

/// `cast(n)` for a constant.
fn cast_number(n: Number, cast: Cast) -> Number {
    match (cast, n) {
        (Cast::Float, Number::Int(i)) => Number::Float(i as f64),
        (Cast::Float, Number::Float(_)) | (Cast::Int, Number::Int(_)) => n,
        (Cast::Int, Number::Float(f)) => Number::Int(f as i64),
    }
}

/// `str(value)` of an accepted (finite) number.
fn value_text(value: &Value) -> String {
    match value {
        Value::Int(n) => n.to_string(),
        Value::BigInt(digits) => digits.clone(),
        Value::Float(f) => pystr::float_repr(*f),
        Value::Null | Value::Bool(_) | Value::Str(_) | Value::List(_) | Value::Dict(_) => String::new(),
    }
}

/// Why [`clamped`] refused a call before looking at the value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoundsError {
    /// `Cast::Int` was asked for and this bound does not truncate to an `i64` (a float past 2**63, or not finite). The
    /// Python answers with an arbitrary-precision int; [`Number::Int`] cannot hold one, and a wrong number is worse than
    /// a refusal, so the call is refused (a bound is a constant a programmer wrote, never caller input).
    IntBoundNotRepresentable(&'static str),
}

/// A bound that `int()` turns into an `i64`.
fn fits_i64(n: Number) -> bool {
    match n {
        Number::Int(_) => true,
        Number::Float(f) => f >= -9.223_372_036_854_775_808e18 && f < 9.223_372_036_854_775_808e18,
    }
}

/// `numeric.clamped`: validate AND clamp, and say which happened.
///
/// `Err` only for `Cast::Int` with a `low` or `high` that does not fit an `i64` (see [`BoundsError`]): refused whatever
/// the value is, so the answer can never be a silently wrong int. Every call with bounds an `i64` holds answers as the
/// Python does.
///
/// Non-finite (or not a number at all) falls back to the DEFAULT; finite out of range is clamped; both are REPORTED in
/// the note, because a number that quietly became something else is the same lie as one nobody can see. `cast` is
/// applied to the value first (so a float that truncates to the floor is not "below" it) and to the bound it is
/// clamped to. `report_clamp` false clamps without a note (the fallback to `default` is always reported).
pub fn clamped(
    name: &str,
    value: &Value,
    default: Number,
    low: Number,
    high: Number,
    cast: Cast,
    report_clamp: bool,
) -> Result<Clamp, BoundsError> {
    if cast == Cast::Int {
        if !fits_i64(low) {
            return Err(BoundsError::IntBoundNotRepresentable("low"));
        }
        if !fits_i64(high) {
            return Err(BoundsError::IntBoundNotRepresentable("high"));
        }
    }
    Ok(clamp_checked(name, value, default, low, high, cast, report_clamp))
}

fn clamp_checked(name: &str, value: &Value, default: Number, low: Number, high: Number, cast: Cast, report_clamp: bool) -> Clamp {
    match value {
        Value::Bool(_) | Value::Null | Value::Str(_) | Value::List(_) | Value::Dict(_) => {
            return Clamp { value: default, note: Some(format!("{name} was not a number, using {default}")) };
        }
        Value::Int(_) | Value::BigInt(_) | Value::Float(_) => {}
    }
    if !is_finite_number(value) {
        return Clamp { value: default, note: Some(format!("{name} was not finite, using {default}")) };
    }
    let out: Num = match (cast, value) {
        (Cast::Float, _) => Num::F(number_as_f64(value).unwrap_or(0.0)),
        (Cast::Int, Value::Int(n)) => Num::I(i128::from(*n)),
        (Cast::Int, Value::BigInt(digits)) => Num::I(if digits.starts_with('-') { i128::MIN } else { i128::MAX }),
        (Cast::Int, Value::Float(f)) => Num::I(*f as i128),
        (Cast::Int, Value::Null | Value::Bool(_) | Value::Str(_) | Value::List(_) | Value::Dict(_)) => return Clamp { value: default, note: None },
    };
    let shown = value_text(value);
    if cmp_num(out, number_num(low)) == Some(std::cmp::Ordering::Less) {
        let note = report_clamp.then(|| format!("{name} {shown} was below {low}, clamped"));
        return Clamp { value: cast_number(low, cast), note };
    }
    if cmp_num(out, number_num(high)) == Some(std::cmp::Ordering::Greater) {
        let note = report_clamp.then(|| format!("{name} {shown} was above {high}, clamped"));
        return Clamp { value: cast_number(high, cast), note };
    }
    // Both bounds fit an i64 (checked by `clamped`) and `out` lies between them, so it fits; if that ever stops being
    // true the answer is the default WITH A NOTE, never a quiet 0.
    let kept = match out {
        Num::F(f) => Some(Number::Float(f)),
        Num::I(i) => i64::try_from(i).ok().map(Number::Int),
    };
    match kept {
        Some(value) => Clamp { value, note: None },
        None => Clamp { value: default, note: Some(format!("{name} {shown} is out of range, using {default}")) },
    }
}

// ------------------------------------------------------------------------------------------------ hold

/// A hold: a finite number of seconds above 0 and at most [`MAX_HOLD`]. REFUSED, NEVER CLAMPED: a hold that is `inf`
/// clamped to the ceiling would mean "hold as long as allowed".
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Hold(f64);

impl Hold {
    /// `Err` carries the sentence `numeric.hold_problem` says. `None` is not passed here: it is the absence of the
    /// option, and each door decides what absent means before it asks.
    pub fn check(value: &Value) -> Result<Hold, String> {
        let Some(seconds) = finite_float(value) else {
            return Err(format!("hold must be a finite number of seconds from above 0 up to {}, got {}", "10", shown(value)));
        };
        let in_range = match value {
            Value::Int(n) => 0 < *n && (*n as f64) <= MAX_HOLD,
            Value::BigInt(_) => false,
            _ => 0.0 < seconds.get() && seconds.get() <= MAX_HOLD,
        };
        if !in_range {
            return Err(format!(
                "hold must be above 0 and at most {} seconds, got {} (it is refused, never clamped: a longer or empty hold is a different act than the one asked for)",
                "10",
                shown(value)
            ));
        }
        Ok(Hold(seconds.get()))
    }

    /// The hold, in seconds.
    #[must_use]
    pub fn seconds(self) -> f64 {
        self.0
    }
}

/// `numeric.hold_problem`: why `value` is not a hold, or `None` when it is one.
#[must_use]
pub fn hold_problem(value: &Value) -> Option<String> {
    Hold::check(value).err()
}

/// `repr(value)` of a JSON-shaped value; `None` where Python refuses to print (an integer past its digit limit).
#[must_use]
pub fn py_repr(value: &Value) -> Option<String> {
    match value {
        Value::Null => Some("None".to_string()),
        Value::Bool(true) => Some("True".to_string()),
        Value::Bool(false) => Some("False".to_string()),
        Value::Int(n) => Some(n.to_string()),
        Value::BigInt(digits) => {
            let n = digits.trim_start_matches('-').len();
            (n <= 4300).then(|| digits.clone())
        }
        Value::Float(f) => Some(pystr::float_repr(*f)),
        Value::Str(s) => Some(pystr::str_repr(s)),
        Value::List(rows) => {
            let parts: Option<Vec<String>> = rows.iter().map(py_repr).collect();
            parts.map(|p| format!("[{}]", p.join(", ")))
        }
        Value::Dict(items) => {
            let parts: Option<Vec<String>> =
                items.iter().map(|(k, v)| py_repr(v).map(|r| format!("{}: {}", pystr::str_repr(k), r))).collect();
            parts.map(|p| format!("{{{}}}", p.join(", ")))
        }
    }
}

/// `numeric._shown`: `value` for a sentence, its repr cut short, since a caller's string may be anything.
fn shown(value: &Value) -> String {
    match py_repr(value) {
        None => "a number too large to print".to_string(),
        Some(text) => {
            if pystr::len(&text) <= 24 {
                text
            } else {
                let head: String = text.chars().take(21).collect();
                format!("{head}...")
            }
        }
    }
}
