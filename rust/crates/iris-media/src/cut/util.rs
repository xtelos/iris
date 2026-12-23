//! The Python the planner is written in, as far as `cut.py` leans on it: `min` and `max` that keep the FIRST of two equal operands, `round`, `%g`, `str()` of a JSON value and the
//! `numeric.finite_float` door. Everything in this module names the Python it stands for.
//!
//! WHY `pmin` AND `pmax` AND NOT `f64::min`: Python's `max(0.0, -0.0)` is `0.0` (it keeps the first of two equal operands) and `min(a, b)` is `a` unless `b < a`. Rust's `f64::max`
//! may answer either zero, and a `-0.0` that reaches a printed float is a different document (`-0.0` against `0.0`), so every `min` and `max` of `cut.py` is one of these two.

use iris_verdict::Value;
use iris_verdict::numeric::finite_float;
use iris_verdict::pystr;
use iris_verdict::text;

/// Python's `max(a, b)`: `b` only when `b > a`, so the first of two equal values (a signed zero) and the first when `b` is NaN.
#[must_use]
pub fn pmax(a: f64, b: f64) -> f64 {
    if b > a { b } else { a }
}

/// Python's `min(a, b)`: `b` only when `b < a`.
#[must_use]
pub fn pmin(a: f64, b: f64) -> f64 {
    if b < a { b } else { a }
}

/// `round(x, ndigits)` of a float: the correctly rounded decimal of the exact binary value, ties to even, read back as a double (Python's `float.__round__`).
#[must_use]
pub fn round_to(x: f64, ndigits: usize) -> f64 {
    if !x.is_finite() {
        return x;
    }
    format!("{x:.ndigits$}").parse().unwrap_or(x)
}

/// `round(x)` with no digits: half to even, an int.
#[must_use]
pub fn round_int(x: f64) -> i64 {
    x.round_ties_even() as i64
}

/// `int(math.floor(x + 0.5))`.
#[must_use]
pub fn floor_half_up(x: f64) -> i64 {
    (x + 0.5).floor() as i64
}

/// `numeric.finite_float` of an optional value.
#[must_use]
pub fn ff(v: Option<&Value>) -> Option<f64> {
    v.and_then(finite_float).map(iris_verdict::numeric::Finite::get)
}

/// `numeric.finite_float(v)` of a value that is there.
#[must_use]
pub fn fv(v: &Value) -> Option<f64> {
    finite_float(v).map(iris_verdict::numeric::Finite::get)
}

/// `isinstance(v, int)`: Python's bool IS an int, and an integer past `i64` is still one.
#[must_use]
pub fn is_int_incl_bool(v: &Value) -> bool {
    matches!(v, Value::Int(_) | Value::BigInt(_) | Value::Bool(_))
}

/// `isinstance(v, int) and not isinstance(v, bool)`.
#[must_use]
pub fn is_int(v: &Value) -> bool {
    matches!(v, Value::Int(_) | Value::BigInt(_))
}

/// `row.get("n") if isinstance(row.get("n"), int) and not isinstance(.., bool) else None`, as a value.
#[must_use]
pub fn int_or_null(v: Option<&Value>) -> Value {
    match v {
        Some(x) if is_int(x) => x.clone(),
        _ => Value::Null,
    }
}

/// `text.printable(s, limit)`.
#[must_use]
pub fn printable(s: &str, limit: usize) -> String {
    text::printable(s, Some(limit)).into_string()
}

/// `text.printable(str(v), limit)`: the printable form of a value's `str()` (`None` for a missing key).
#[must_use]
pub fn printable_of(v: Option<&Value>, limit: usize) -> String {
    let s = match v {
        Some(x) => iris_script::pyrepr::str_of(x),
        None => "None".to_string(),
    };
    printable(&s, limit)
}

/// `x if isinstance(x, str) else None`.
#[must_use]
pub fn opt_str(v: Option<&Value>) -> Option<&str> {
    match v {
        Some(Value::Str(s)) => Some(s),
        _ => None,
    }
}

/// An optional string as a value (`None` is null).
#[must_use]
pub fn sv(s: Option<&str>) -> Value {
    s.map_or(Value::Null, |x| Value::Str(x.to_string()))
}

/// An optional float as a value.
#[must_use]
pub fn fo(x: Option<f64>) -> Value {
    x.map_or(Value::Null, Value::Float)
}

/// A float.
#[must_use]
pub fn f(x: f64) -> Value {
    Value::Float(x)
}

/// An int.
#[must_use]
pub fn n(x: i64) -> Value {
    Value::Int(x)
}

/// A string.
#[must_use]
pub fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

/// A list of floats.
#[must_use]
pub fn fl(xs: &[f64]) -> Value {
    Value::List(xs.iter().map(|x| Value::Float(*x)).collect())
}

/// A dict from literal pairs, in order (a Python dict display).
#[must_use]
pub fn d(pairs: Vec<(&str, Value)>) -> Value {
    Value::dict(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

/// `row.get(key)` on a value that may not be a dict.
#[must_use]
pub fn at<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.get(key)
}

/// `isinstance(v, dict)`.
#[must_use]
pub fn is_dict(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::Dict(_)))
}

/// The items of a value that is a list, else nothing (`x or []` over what the schema holds).
#[must_use]
pub fn items(v: Option<&Value>) -> &[Value] {
    match v {
        Some(Value::List(l)) => l,
        _ => &[],
    }
}

/// `v is True`.
#[must_use]
pub fn is_true(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::Bool(true)))
}

/// The number a value reads as where the planner built it itself (an int or a float).
#[must_use]
pub fn num(v: &Value) -> f64 {
    match v {
        Value::Int(i) => *i as f64,
        Value::Float(x) => *x,
        _ => f64::NAN,
    }
}

/// `"%g" % x`.
#[must_use]
pub fn pct_g(x: f64) -> String {
    iris_ritual::direction::fmt_g(x, 6)
}

/// `"%.{places}f" % x`.
#[must_use]
pub fn pct_f(x: f64, places: usize) -> String {
    format!("{x:.places$}")
}

/// `bisect.bisect_left(a, x)`.
#[must_use]
pub fn bisect_left(a: &[f64], x: f64) -> usize {
    let (mut lo, mut hi) = (0, a.len());
    while lo < hi {
        let mid = (lo + hi) / 2;
        if a[mid] < x { lo = mid + 1 } else { hi = mid }
    }
    lo
}

/// `bisect.bisect_right(a, x)`.
#[must_use]
pub fn bisect_right(a: &[f64], x: f64) -> usize {
    let (mut lo, mut hi) = (0, a.len());
    while lo < hi {
        let mid = (lo + hi) / 2;
        if x < a[mid] { hi = mid } else { lo = mid + 1 }
    }
    lo
}

/// `str.rstrip()`: Python's whitespace.
#[must_use]
pub fn rstrip(s: &str) -> &str {
    s.trim_end_matches(pystr::is_space)
}

/// `str.split()`: runs of Python whitespace.
#[must_use]
pub fn split_ws(s: &str) -> Vec<&str> {
    s.split(pystr::is_space).filter(|w| !w.is_empty()).collect()
}

/// `a < b` over finite floats, as an ordering a sort can use (`sorted` and `list.sort` only ever ask `<`, and every value here is finite).
#[must_use]
pub fn cmp_f(a: f64, b: f64) -> std::cmp::Ordering {
    a.partial_cmp(&b).unwrap_or(std::cmp::Ordering::Equal)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn min_and_max_keep_the_first_of_two_equal_operands_as_python_does() {
        assert!(pmax(0.0, -0.0).is_sign_positive());
        assert!(pmax(-0.0, 0.0).is_sign_negative());
        assert!(pmin(0.0, -0.0).is_sign_positive());
        assert!(pmin(-0.0, 0.0).is_sign_negative());
        // `max(0.0, nan)` is 0.0 (nan > 0.0 is False) and `max(nan, 0.0)` is nan
        assert_eq!(pmax(0.0, f64::NAN), 0.0);
        assert!(pmax(f64::NAN, 0.0).is_nan());
    }

    #[test]
    fn round_is_python_round_half_to_even_on_the_exact_binary_value() {
        assert_eq!(round_to(0.0625, 3), 0.062);
        assert_eq!(round_to(0.0635, 3), 0.064);
        assert_eq!(round_to(2.675, 2), 2.67);
        assert!(round_to(-0.0004, 3).is_sign_negative());
        assert_eq!(round_int(2.5), 2);
        assert_eq!(round_int(3.5), 4);
        assert_eq!(round_int(-2.5), -2);
        assert_eq!(floor_half_up(2.5), 3);
    }

    #[test]
    fn g_and_f_formats_are_the_percent_operator() {
        assert_eq!(pct_g(2.0), "2");
        assert_eq!(pct_g(1.25), "1.25");
        assert_eq!(pct_g(0.0001), "0.0001");
        assert_eq!(pct_g(1e-5), "1e-05");
        assert_eq!(pct_f(0.5, 0), "0");
        assert_eq!(pct_f(1.5, 0), "2");
        assert_eq!(pct_f(2.5, 0), "2");
        assert_eq!(pct_f(-0.04, 1), "-0.0");
    }

    #[test]
    fn bisect_is_pythons() {
        let a = [1.0, 2.0, 2.0, 3.0];
        assert_eq!(bisect_left(&a, 2.0), 1);
        assert_eq!(bisect_right(&a, 2.0), 3);
        assert_eq!(bisect_left(&a, 0.0), 0);
        assert_eq!(bisect_right(&a, 9.0), 4);
    }

    #[test]
    fn split_and_strip_use_pythons_whitespace() {
        assert_eq!(split_ws("a\u{a0}b \t c\u{2003}d\u{85}e"), vec!["a", "b", "c", "d", "e"]);
        assert_eq!(rstrip("x \u{3000}\n"), "x");
    }
}
