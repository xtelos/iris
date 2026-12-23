//! Python's number tower, as far as the timeline validator needs it (P8-45 review round 1, F3): an `int` is EXACT, a `float` is a double, and the two compare EXACTLY with each other.
//!
//! `timeline_schema.num` used to turn every integer into an `f64`, so two integers past 2^53 that differ by one read as equal and a mark-order check the frozen validator fails passed (looser than the
//! oracle). The Python never converts to compare: `int < int` and `int < float` are exact in the interpreter, and an int meets a float in ARITHMETIC only by being rounded to one (`a > z + TIME_EPS` is
//! `a` against `float(z) + 0.001`; `t1 - t0` of two ints is an exact int). [`Pn`] keeps that: an integer is a sign and its decimal digits (what the JSON reader holds past `i64` as `Value::BigInt`),
//! a float is an `f64`, and only the operations the validator uses are here: the exact comparisons, the exact difference of two ints, `abs`, and the `float()` of a value for the arithmetic that mixes.
//!
//! A value the Python's `is_finite_number` refuses (a bool, a non-finite float, an integer too large for a double) is not a [`Pn`]: [`Pn::of`] answers `None`, as `num` did.

use std::cmp::Ordering;

use iris_verdict::Value;

/// A finite real number that is not a bool, with Python's exactness for an integer.
#[derive(Clone, Debug)]
pub enum Pn {
    F(f64),
    /// `neg` is false for zero; `mag` is decimal digits with no leading zero (`"0"` for zero).
    I { neg: bool, mag: String },
}

fn trim(digits: &str) -> String {
    let t = digits.trim_start_matches('0');
    if t.is_empty() { "0".to_string() } else { t.to_string() }
}

fn cmp_mag(a: &str, b: &str) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

/// `a + b` over decimal digit strings.
fn add_mag(a: &str, b: &str) -> String {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut out = Vec::with_capacity(a.len().max(b.len()) + 1);
    let (mut i, mut j, mut carry) = (a.len(), b.len(), 0u8);
    while i > 0 || j > 0 || carry > 0 {
        let x = if i > 0 { i -= 1; a[i] - b'0' } else { 0 };
        let y = if j > 0 { j -= 1; b[j] - b'0' } else { 0 };
        let s = x + y + carry;
        out.push(b'0' + s % 10);
        carry = s / 10;
    }
    out.reverse();
    trim(std::str::from_utf8(&out).unwrap_or("0"))
}

/// `a - b` over decimal digit strings, for `a >= b`.
fn sub_mag(a: &str, b: &str) -> String {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut out = Vec::with_capacity(a.len());
    let (mut i, mut j, mut borrow) = (a.len(), b.len(), 0i8);
    while i > 0 {
        i -= 1;
        let x = (a[i] - b'0') as i8;
        let y = if j > 0 { j -= 1; (b[j] - b'0') as i8 } else { 0 };
        let mut d = x - y - borrow;
        borrow = 0;
        if d < 0 {
            d += 10;
            borrow = 1;
        }
        out.push(b'0' + d as u8);
    }
    out.reverse();
    trim(std::str::from_utf8(&out).unwrap_or("0"))
}

/// `a * b` over decimal digit strings (schoolbook: a finite double bounds each at about 309 digits).
fn mul_mag(a: &str, b: &str) -> String {
    if a == "0" || b == "0" {
        return "0".to_string();
    }
    let (a, b): (Vec<u32>, Vec<u32>) = (a.bytes().rev().map(|c| u32::from(c - b'0')).collect(), b.bytes().rev().map(|c| u32::from(c - b'0')).collect());
    let mut acc = vec![0u32; a.len() + b.len() + 1];
    for (i, x) in a.iter().enumerate() {
        for (j, y) in b.iter().enumerate() {
            acc[i + j] += x * y;
        }
    }
    let mut carry = 0u32;
    for d in acc.iter_mut() {
        let v = *d + carry;
        *d = v % 10;
        carry = v / 10;
    }
    let digits: String = acc.iter().rev().map(|d| char::from(b'0' + *d as u8)).collect();
    trim(&digits)
}

fn int_of(neg: bool, mag: &str) -> Pn {
    let mag = trim(mag);
    Pn::I { neg: neg && mag != "0", mag }
}

/// Exact order of two integers given as sign and digits.
fn cmp_int(an: bool, am: &str, bn: bool, bm: &str) -> Ordering {
    match (an, bn) {
        (false, true) => Ordering::Greater,
        (true, false) => Ordering::Less,
        (false, false) => cmp_mag(am, bm),
        (true, true) => cmp_mag(bm, am),
    }
}

impl Pn {
    /// `is_finite_number(v)` as a [`Pn`]: an int (any size a double can hold), or a finite float. A bool, a string, a null and a non-finite number are `None`.
    #[must_use]
    pub fn of(v: &Value) -> Option<Pn> {
        match v {
            Value::Int(i) => Some(Pn::I { neg: *i < 0, mag: i.unsigned_abs().to_string() }),
            Value::BigInt(d) => {
                // too large for a double is "not finite" to the Python (`math.isfinite` overflows), and so is not a number here
                d.parse::<f64>().ok().filter(|f| f.is_finite())?;
                let (neg, digits) = match d.strip_prefix('-') {
                    Some(rest) => (true, rest),
                    None => (false, d.strip_prefix('+').unwrap_or(d)),
                };
                Some(int_of(neg, digits))
            }
            Value::Float(f) if f.is_finite() => Some(Pn::F(*f)),
            _ => None,
        }
    }

    /// Python's `float(x)`: an integer rounded to the nearest double (ties to even), what an int becomes when it meets a float in arithmetic.
    #[must_use]
    pub fn f(&self) -> f64 {
        match self {
            Pn::F(f) => *f,
            Pn::I { neg, mag } => {
                let v = mag.parse::<f64>().unwrap_or(f64::INFINITY);
                if *neg { -v } else { v }
            }
        }
    }

    /// Exact order against a float, as Python orders an `int` and a `float` (never by rounding the int). `None` for a NaN, which orders against nothing.
    #[must_use]
    pub fn cmp_f(&self, other: f64) -> Option<Ordering> {
        if other.is_nan() {
            return None;
        }
        match self {
            Pn::F(f) => f.partial_cmp(&other),
            Pn::I { neg, mag } => {
                if other.is_infinite() {
                    return Some(if other > 0.0 { Ordering::Less } else { Ordering::Greater });
                }
                let t = other.trunc();
                let (tneg, tmag) = (t < 0.0, format!("{:.0}", t.abs()));
                let order = cmp_int(*neg, mag, tneg, &tmag);
                if order != Ordering::Equal {
                    return Some(order);
                }
                // the integer parts agree: the fraction of the float decides (and a float past 2^52 has none)
                let frac = other - t;
                Some(if frac > 0.0 {
                    Ordering::Less
                } else if frac < 0.0 {
                    Ordering::Greater
                } else {
                    Ordering::Equal
                })
            }
        }
    }

    /// Exact order against another number: two ints by digits, an int and a float as [`Pn::cmp_f`], two floats as doubles.
    #[must_use]
    pub fn cmp(&self, other: &Pn) -> Ordering {
        match (self, other) {
            (Pn::I { neg: an, mag: am }, Pn::I { neg: bn, mag: bm }) => cmp_int(*an, am, *bn, bm),
            (Pn::F(a), Pn::F(b)) => a.partial_cmp(b).unwrap_or(Ordering::Equal),
            (Pn::I { .. }, Pn::F(b)) => self.cmp_f(*b).unwrap_or(Ordering::Equal),
            (Pn::F(a), Pn::I { .. }) => other.cmp_f(*a).map_or(Ordering::Equal, Ordering::reverse),
        }
    }

    /// `self > other` (exact).
    #[must_use]
    pub fn gt(&self, other: &Pn) -> bool {
        self.cmp(other) == Ordering::Greater
    }

    /// `self > f` for a plain float, exactly: the form `a > z + EPS` takes once `z + EPS` is a float.
    #[must_use]
    pub fn gt_f(&self, f: f64) -> bool {
        self.cmp_f(f) == Some(Ordering::Greater)
    }

    /// `self < f`, exactly.
    #[must_use]
    pub fn lt_f(&self, f: f64) -> bool {
        self.cmp_f(f) == Some(Ordering::Less)
    }

    /// `self >= f`, exactly.
    #[must_use]
    pub fn ge_f(&self, f: f64) -> bool {
        matches!(self.cmp_f(f), Some(Ordering::Greater | Ordering::Equal))
    }

    /// `self <= f`, exactly.
    #[must_use]
    pub fn le_f(&self, f: f64) -> bool {
        matches!(self.cmp_f(f), Some(Ordering::Less | Ordering::Equal))
    }

    /// `self + eps` where `eps` is a float: the int becomes a float first, as Python adds an `int` and a `float`.
    #[must_use]
    pub fn plus(&self, eps: f64) -> f64 {
        self.f() + eps
    }

    /// `self - eps` where `eps` is a float.
    #[must_use]
    pub fn minus(&self, eps: f64) -> f64 {
        self.f() - eps
    }

    /// `self - other`: two ints give an exact int, anything else a float of the two floats.
    #[must_use]
    pub fn sub(&self, other: &Pn) -> Pn {
        match (self, other) {
            (Pn::I { neg: an, mag: am }, Pn::I { neg: bn, mag: bm }) => {
                // a - b = a + (-b): same signs subtract magnitudes, opposite signs add them
                if an != bn {
                    int_of(*an, &add_mag(am, bm))
                } else {
                    match cmp_mag(am, bm) {
                        Ordering::Equal => int_of(false, "0"),
                        Ordering::Greater => int_of(*an, &sub_mag(am, bm)),
                        Ordering::Less => int_of(!*an, &sub_mag(bm, am)),
                    }
                }
            }
            _ => Pn::F(self.f() - other.f()),
        }
    }

    /// `self + other`: two ints give an exact int, anything else a float of the two floats.
    #[must_use]
    pub fn add(&self, other: &Pn) -> Pn {
        match (self, other) {
            (Pn::I { neg: an, mag: am }, Pn::I { neg: bn, mag: bm }) => {
                if an == bn {
                    int_of(*an, &add_mag(am, bm))
                } else {
                    match cmp_mag(am, bm) {
                        Ordering::Equal => int_of(false, "0"),
                        Ordering::Greater => int_of(*an, &sub_mag(am, bm)),
                        Ordering::Less => int_of(*bn, &sub_mag(bm, am)),
                    }
                }
            }
            _ => Pn::F(self.f() + other.f()),
        }
    }

    /// `self * other`: two ints give an exact int, anything else a float of the two floats.
    #[must_use]
    pub fn mul(&self, other: &Pn) -> Pn {
        match (self, other) {
            (Pn::I { neg: an, mag: am }, Pn::I { neg: bn, mag: bm }) => int_of(an != bn, &mul_mag(am, bm)),
            _ => Pn::F(self.f() * other.f()),
        }
    }

    /// `abs(self)`.
    #[must_use]
    pub fn abs(&self) -> Pn {
        match self {
            Pn::F(f) => Pn::F(f.abs()),
            Pn::I { mag, .. } => Pn::I { neg: false, mag: mag.clone() },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn big(s: &str) -> Pn {
        Pn::of(&Value::int_from_decimal(s).expect("an integer")).expect("a number")
    }

    #[test]
    fn two_integers_past_2_53_that_differ_by_one_are_not_equal() {
        let (a, b) = (big("9007199254740993"), big("9007199254740992"));
        assert_eq!(a.cmp(&b), Ordering::Greater);
        assert_eq!(a.f(), b.f(), "the float of each is the same double, which is how the old comparison lost it");
    }

    #[test]
    fn an_int_and_a_float_compare_exactly_not_by_rounding_the_int() {
        // 2^53 + 1 is not a double; the double 2^53 is below it
        assert_eq!(big("9007199254740993").cmp_f(9007199254740992.0), Some(Ordering::Greater));
        assert_eq!(big("9007199254740992").cmp_f(9007199254740992.0), Some(Ordering::Equal));
        assert_eq!(big("-9007199254740993").cmp_f(-9007199254740992.0), Some(Ordering::Less));
        assert_eq!(Pn::F(9007199254740992.0).cmp(&big("9007199254740993")), Ordering::Less);
        assert_eq!(big("3").cmp_f(3.5), Some(Ordering::Less));
        assert_eq!(big("4").cmp_f(3.5), Some(Ordering::Greater));
        assert_eq!(big("-3").cmp_f(-3.5), Some(Ordering::Greater));
        assert_eq!(big("0").cmp_f(-0.0), Some(Ordering::Equal));
        assert_eq!(big("5").cmp_f(f64::INFINITY), Some(Ordering::Less));
        assert_eq!(big("5").cmp_f(f64::NAN), None);
    }

    #[test]
    fn a_huge_int_against_a_huge_float_is_exact_to_the_last_digit() {
        // 1e300 as a double is a specific integer; one more than it is greater, one less is smaller
        let exact = format!("{:.0}", 1e300_f64);
        let up = add_mag(&exact, "1");
        let down = sub_mag(&exact, "1");
        assert_eq!(big(&exact).cmp_f(1e300), Some(Ordering::Equal));
        assert_eq!(big(&up).cmp_f(1e300), Some(Ordering::Greater));
        assert_eq!(big(&down).cmp_f(1e300), Some(Ordering::Less));
    }

    #[test]
    fn the_difference_of_two_ints_is_an_exact_int_and_a_mixed_one_is_a_float() {
        let d = big("9007199254740993").sub(&big("9007199254740992"));
        assert!(matches!(&d, Pn::I { neg: false, mag } if mag == "1"), "{d:?}");
        let d = big("9007199254740992").sub(&big("9007199254740993"));
        assert!(matches!(&d, Pn::I { neg: true, mag } if mag == "1"), "{d:?}");
        assert!(matches!(big("5").sub(&big("5")), Pn::I { neg: false, ref mag } if mag == "0"));
        assert!(matches!(big("5").sub(&big("-7")), Pn::I { neg: false, ref mag } if mag == "12"));
        assert!(matches!(big("-5").sub(&big("7")), Pn::I { neg: true, ref mag } if mag == "12"));
        assert!(matches!(big("1000").sub(&big("1")), Pn::I { ref mag, .. } if mag == "999"));
        assert!(matches!(big("5").sub(&Pn::F(0.5)), Pn::F(f) if f == 4.5));
    }

    #[test]
    fn a_sum_and_a_product_of_two_ints_are_exact_and_a_mixed_one_is_a_float() {
        let text = |p: Pn| match p {
            Pn::I { neg, mag } => format!("{}{mag}", if neg { "-" } else { "" }),
            Pn::F(f) => format!("float {f}"),
        };
        // a cancellation a double cannot see: -(2^60 + 1) + (2^60 + 2) is 1, not 0
        assert_eq!(text(big("-1152921504606846977").add(&big("1152921504606846978"))), "1");
        assert_eq!(text(big("5").add(&big("7"))), "12");
        assert_eq!(text(big("-5").add(&big("-7"))), "-12");
        assert_eq!(text(big("5").add(&big("-5"))), "0");
        assert_eq!(text(big("-9").add(&big("4"))), "-5");
        assert_eq!(text(big("123456789").mul(&big("987654321"))), "121932631112635269");
        assert_eq!(text(big("-3").mul(&big("4"))), "-12");
        assert_eq!(text(big("-3").mul(&big("-4"))), "12");
        assert_eq!(text(big("0").mul(&big("-4"))), "0");
        assert_eq!(text(big("9007199254740993").mul(&big("9007199254740993"))), "81129638414606699710187514626049");
        assert_eq!(text(big("2").mul(&Pn::F(0.5))), "float 1");
        assert_eq!(text(big("2").add(&Pn::F(0.5))), "float 2.5");
    }

    #[test]
    fn what_python_refuses_as_a_number_is_not_one() {
        assert!(Pn::of(&Value::Bool(true)).is_none());
        assert!(Pn::of(&Value::Float(f64::NAN)).is_none());
        assert!(Pn::of(&Value::Float(f64::INFINITY)).is_none());
        assert!(Pn::of(&Value::Str("1".into())).is_none());
        assert!(Pn::of(&Value::Null).is_none());
        let past_a_double = format!("1{}", "0".repeat(400));
        assert!(Pn::of(&Value::int_from_decimal(&past_a_double).unwrap()).is_none(), "an int too large for a double is not finite to the interpreter");
        assert!(Pn::of(&Value::int_from_decimal(&format!("1{}", "0".repeat(300))).unwrap()).is_some());
    }

    #[test]
    fn an_int_meets_a_float_in_arithmetic_by_being_rounded() {
        assert_eq!(big("9007199254740993").plus(0.5), 9007199254740992.0 + 0.5);
        assert_eq!(big("2").minus(0.001), 2.0 - 0.001);
    }
}
