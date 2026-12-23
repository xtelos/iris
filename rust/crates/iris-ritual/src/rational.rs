//! Exact arithmetic for the frame dominance rule (`iris/frames.py` `union_area`, `union_share`, `dominates`), which the Python does with
//! `fractions.Fraction`s of doubles.
//!
//! A double is a dyadic rational, so a sum of products of differences of doubles is an integer over a power of two. Every coordinate is held as
//! an integer count of `2^-1074` (the smallest subnormal) in a little unsigned big number, the areas as counts of `2^-2148`, and the two
//! questions the rule asks are answered on those integers: is the share at least `1/4` (`dominates`: exact, `>=`, so the 0.253 galleries that
//! sit 0.003 over are decided by arithmetic and not by float noise), and what `float(share)` is (a correctly rounded quotient, which is what
//! Python's `Fraction.__float__` gives). A float union would put the boundary where the rounding fell.

use std::cmp::Ordering;

/// An unsigned big number, little-endian 64-bit limbs, no trailing zero limb.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Big(Vec<u64>);

impl Big {
    #[must_use]
    pub fn zero() -> Big {
        Big(Vec::new())
    }

    fn trim(mut v: Vec<u64>) -> Big {
        while v.last() == Some(&0) {
            v.pop();
        }
        Big(v)
    }

    #[must_use]
    pub fn from_u64(n: u64) -> Big {
        Big::trim(vec![n])
    }

    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.0.is_empty()
    }

    #[must_use]
    pub fn bit_len(&self) -> usize {
        match self.0.last() {
            None => 0,
            Some(top) => self.0.len() * 64 - top.leading_zeros() as usize,
        }
    }

    fn bit(&self, i: usize) -> bool {
        self.0.get(i / 64).is_some_and(|l| (l >> (i % 64)) & 1 == 1)
    }

    #[must_use]
    pub fn shl(&self, n: usize) -> Big {
        if self.is_zero() {
            return Big::zero();
        }
        let (limbs, bits) = (n / 64, n % 64);
        let mut out = vec![0u64; limbs];
        let mut carry = 0u64;
        for &l in &self.0 {
            if bits == 0 {
                out.push(l);
            } else {
                out.push((l << bits) | carry);
                carry = l >> (64 - bits);
            }
        }
        if carry != 0 {
            out.push(carry);
        }
        Big::trim(out)
    }

    #[must_use]
    pub fn add(&self, other: &Big) -> Big {
        let n = self.0.len().max(other.0.len());
        let mut out = Vec::with_capacity(n + 1);
        let mut carry = 0u128;
        for i in 0..n {
            let s = u128::from(*self.0.get(i).unwrap_or(&0)) + u128::from(*other.0.get(i).unwrap_or(&0)) + carry;
            out.push(s as u64);
            carry = s >> 64;
        }
        if carry != 0 {
            out.push(carry as u64);
        }
        Big::trim(out)
    }

    /// `self - other`, which must not be negative.
    #[must_use]
    pub fn sub(&self, other: &Big) -> Big {
        assert!(self.cmp(other) != Ordering::Less, "a negative area");
        let mut out = Vec::with_capacity(self.0.len());
        let mut borrow = 0i128;
        for i in 0..self.0.len() {
            let mut d = i128::from(self.0[i]) - i128::from(*other.0.get(i).unwrap_or(&0)) - borrow;
            if d < 0 {
                d += 1i128 << 64;
                borrow = 1;
            } else {
                borrow = 0;
            }
            out.push(d as u64);
        }
        Big::trim(out)
    }

    #[must_use]
    pub fn mul(&self, other: &Big) -> Big {
        if self.is_zero() || other.is_zero() {
            return Big::zero();
        }
        let mut out = vec![0u64; self.0.len() + other.0.len()];
        for (i, &a) in self.0.iter().enumerate() {
            let mut carry = 0u128;
            for (j, &b) in other.0.iter().enumerate() {
                let cur = u128::from(out[i + j]) + u128::from(a) * u128::from(b) + carry;
                out[i + j] = cur as u64;
                carry = cur >> 64;
            }
            let mut k = i + other.0.len();
            while carry != 0 {
                let cur = u128::from(out[k]) + carry;
                out[k] = cur as u64;
                carry = cur >> 64;
                k += 1;
            }
        }
        Big::trim(out)
    }

    /// `(self / other, self % other)`, by shift and subtract (the numbers are a few thousand bits and asked a handful of times).
    #[must_use]
    pub fn divrem(&self, other: &Big) -> (Big, Big) {
        assert!(!other.is_zero(), "division by zero");
        let mut quotient = vec![0u64; self.0.len().max(1)];
        let mut rem = Big::zero();
        for i in (0..self.bit_len()).rev() {
            rem = rem.shl(1);
            if self.bit(i) {
                rem = rem.add(&Big::from_u64(1));
            }
            if rem.cmp(other) != Ordering::Less {
                rem = rem.sub(other);
                quotient[i / 64] |= 1 << (i % 64);
            }
        }
        (Big::trim(quotient), rem)
    }

    /// The low 128 bits.
    fn low_u128(&self) -> u128 {
        u128::from(*self.0.first().unwrap_or(&0)) | (u128::from(*self.0.get(1).unwrap_or(&0)) << 64)
    }
}

impl PartialOrd for Big {
    fn partial_cmp(&self, other: &Big) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Big {
    fn cmp(&self, other: &Big) -> Ordering {
        self.0.len().cmp(&other.0.len()).then_with(|| self.0.iter().rev().cmp(other.0.iter().rev()))
    }
}

/// How many bits a coordinate is shifted by: the exponent of the smallest subnormal double.
const SCALE: usize = 1074;

/// A finite, non-negative double as an integer count of `2^-1074`. `None` for anything else (a negative, an infinity, a NaN).
#[must_use]
pub fn scaled(f: f64) -> Option<Big> {
    if !f.is_finite() || f < 0.0 || f.is_sign_negative() && f != 0.0 {
        return None;
    }
    let bits = f.to_bits();
    let exp = ((bits >> 52) & 0x7ff) as i64;
    let frac = bits & ((1u64 << 52) - 1);
    let (m, e) = if exp == 0 { (frac, -1074i64) } else { (frac | (1u64 << 52), exp - 1075) };
    // value = m * 2^e, so the count of 2^-1074 is m << (e + 1074), and e + 1074 >= 0 for every double
    Some(Big::from_u64(m).shl((e + SCALE as i64) as usize))
}

/// A share of a viewport: `num / den`, both integers (the numerator counts `2^-2148`, as does the denominator).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Share {
    num: Big,
    den: Big,
}

impl Share {
    /// `share >= 1/4`, exact (`frames.dominates` with `DOMINANCE = 0.25`).
    #[must_use]
    pub fn at_least_a_quarter(&self) -> bool {
        self.num.shl(2).cmp(&self.den) != Ordering::Less
    }

    /// `float(share)`: the quotient rounded to the nearest double, ties to even, as `Fraction.__float__` gives.
    #[must_use]
    pub fn to_f64(&self) -> f64 {
        if self.num.is_zero() {
            return 0.0;
        }
        // scale the numerator so the integer quotient has 66 or 67 bits, then round those to 53 with the remainder as a sticky bit
        let want = 66usize;
        let have = self.num.bit_len() as i64 - self.den.bit_len() as i64;
        let t = (want as i64 - have).max(0) as usize;
        let (q, r) = self.num.shl(t).divrem(&self.den);
        let sticky = !r.is_zero();
        let qv = q.low_u128();
        let width = q.bit_len();
        debug_assert!(width <= 128);
        let shift = width.saturating_sub(53);
        let (mant, below) = if shift == 0 { (qv, 0u128) } else { (qv >> shift, qv & ((1u128 << shift) - 1)) };
        let half = if shift == 0 { 0 } else { 1u128 << (shift - 1) };
        let up = shift > 0 && (below > half || (below == half && (sticky || mant & 1 == 1)));
        let mant = mant + u128::from(up);
        mant as f64 * 2f64.powi(shift as i32 - t as i32)
    }
}

/// The area of the union of `boxes` (each `[x0, y0, x1, y1]`, non-negative), as a count of `2^-2148`: the sweep `frames.union_area` makes.
fn union_area(boxes: &[[f64; 4]]) -> Big {
    let mut xs: Vec<f64> = boxes.iter().flat_map(|b| [b[0], b[2]]).collect();
    xs.sort_by(f64::total_cmp);
    xs.dedup_by(|a, b| a == b);
    let mut total = Big::zero();
    for pair in xs.windows(2) {
        let (left, right) = (pair[0], pair[1]);
        let mut spans: Vec<(f64, f64)> = boxes.iter().filter(|b| b[0] <= left && b[2] >= right).map(|b| (b[1], b[3])).collect();
        spans.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.total_cmp(&b.1)));
        let (mut covered, mut end) = (Big::zero(), None::<f64>);
        for (lo, hi) in spans {
            let (slo, shi) = (scaled(lo).expect("non-negative"), scaled(hi).expect("non-negative"));
            match end {
                None => {
                    covered = covered.add(&shi.sub(&slo));
                    end = Some(hi);
                }
                Some(e) if lo > e => {
                    covered = covered.add(&shi.sub(&slo));
                    end = Some(hi);
                }
                Some(e) if hi > e => {
                    covered = covered.add(&shi.sub(&scaled(e).expect("non-negative")));
                    end = Some(hi);
                }
                Some(_) => {}
            }
        }
        let width = scaled(right).expect("non-negative").sub(&scaled(left).expect("non-negative"));
        total = total.add(&covered.mul(&width));
    }
    total
}

/// `frames.union_share(rects, (vw, vh))`: the share of the viewport the union of `rects` covers, each rect met with `(0, 0, vw, vh)` first.
/// `None` when the viewport is not a size (not finite, or not positive).
#[must_use]
pub fn union_share(rects: &[[f64; 4]], vw: f64, vh: f64) -> Option<Share> {
    if !(vw.is_finite() && vh.is_finite()) || vw <= 0.0 || vh <= 0.0 {
        return None;
    }
    let mut boxes = Vec::new();
    for r in rects {
        if !r.iter().all(|v| v.is_finite()) {
            continue;
        }
        // `max(x0, 0)` and `min(x1, vw)`: a -0.0 is the same coordinate as 0.0, and is normalised so it is a valid count
        let (x0, y0, x1, y1) = (r[0].max(0.0) + 0.0, r[1].max(0.0) + 0.0, r[2].min(vw), r[3].min(vh));
        if x1 > x0 && y1 > y0 {
            boxes.push([x0, y0, x1, y1]);
        }
    }
    let den = scaled(vw)?.mul(&scaled(vh)?);
    Some(Share { num: union_area(&boxes), den })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn share(rects: &[[f64; 4]]) -> Share {
        union_share(rects, 1280.0, 800.0).unwrap()
    }

    #[test]
    fn a_union_counts_an_overlap_once() {
        let a = [0.0, 0.0, 640.0, 800.0];
        let b = [320.0, 0.0, 960.0, 800.0];
        assert_eq!(share(&[a, b]).to_f64(), 0.75);
        assert_eq!(share(&[a, a]).to_f64(), 0.5);
        assert_eq!(share(&[]).to_f64(), 0.0);
    }

    #[test]
    fn the_quarter_is_decided_by_arithmetic_not_by_rounding() {
        // exactly a quarter of 1280 x 800
        assert!(share(&[[0.0, 0.0, 640.0, 400.0]]).at_least_a_quarter());
        // one hundredth of a pixel short: a float share rounds to 0.25, the exact one does not reach it
        let short = share(&[[0.0, 0.0, 640.0, 399.99]]);
        assert!(!short.at_least_a_quarter());
        assert!(share(&[[0.0, 0.0, 640.0, 400.01]]).at_least_a_quarter());
    }

    #[test]
    fn the_quotient_is_rounded_like_a_fraction() {
        // 1/3 of the viewport: the nearest double to 1/3
        let third = union_share(&[[0.0, 0.0, 1.0, 1.0]], 3.0, 1.0).unwrap();
        assert_eq!(third.to_f64(), 1.0 / 3.0);
        let seventh = union_share(&[[0.0, 0.0, 1.0, 1.0]], 7.0, 1.0).unwrap();
        assert_eq!(seventh.to_f64(), 1.0 / 7.0);
        let tenth = union_share(&[[0.0, 0.0, 1.0, 1.0]], 10.0, 1.0).unwrap();
        assert_eq!(tenth.to_f64(), 0.1);
    }

    #[test]
    fn a_rect_is_met_with_the_viewport_first() {
        assert_eq!(share(&[[-100.0, -100.0, 5000.0, 5000.0]]).to_f64(), 1.0);
        assert_eq!(share(&[[2000.0, 0.0, 3000.0, 800.0]]).to_f64(), 0.0);
        assert!(union_share(&[], 0.0, 800.0).is_none());
        assert!(union_share(&[], f64::NAN, 800.0).is_none());
    }

    #[test]
    fn big_numbers_agree_with_machine_integers() {
        let (a, b) = (0xdead_beef_u64, 0x1234_5678_9abc_u64);
        let prod = Big::from_u64(a).mul(&Big::from_u64(b));
        assert_eq!(prod.low_u128(), u128::from(a) * u128::from(b));
        let (q, r) = prod.add(&Big::from_u64(17)).divrem(&Big::from_u64(b));
        assert_eq!((q.low_u128(), r.low_u128()), (u128::from(a), 17));
        assert_eq!(Big::from_u64(1).shl(200).sub(&Big::from_u64(1)).bit_len(), 200);
    }
}
