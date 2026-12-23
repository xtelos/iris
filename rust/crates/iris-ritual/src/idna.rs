//! `host.encode("idna")` of the frozen CPython 3.10: the IDNA 2003 codec (`encodings/idna.py`) that `ritual_attribution._idna` spells a host with before two
//! origins are compared (P8-30 review, review finding 2).
//!
//! **Why the whole codec and not punycode alone.** Chrome spells a host with UTS 46 non-transitional processing, which KEEPS U+00DF (`straße`) and a final
//! sigma and so reports `xn--strae-oqa`; nameprep (RFC 3491) MAPS them (`strasse`, `xn--4xa`), so the Python's key for what a person typed and its key for
//! what Chrome loaded differ and the origin compare says `unverified:elsewhere`. An origin compare that punycodes without the mapping calls them the same
//! origin and judges a page the Python refuses to. The mapping is therefore ported whole: table B.1 (mapped to nothing: U+00AD, the zero-width characters,
//! variation selectors), table B.2 (case folding, then NFKC, then folding again), NFKC, the prohibited tables C.1.2 to C.9, the bidi rules D.1 and D.2, the
//! four label separators, the label length rules, the `xn--` prefix check and punycode. The facts it reads are the interpreter's own, measured by
//! `tests/idna_port.py` into `nameprep_tables.rs`: `stringprep` and NFKC are Unicode 3.2 (`ucd_3_2_0`), and `str.lower()` is the current one, which
//! `iris_verdict::pystr::lower` already answers. `tests/data/idna_differential.json` is the live Python's answer for a curated set of hosts, and the ignored
//! test `idna_exhaustive` replays every code point and a seeded set of sequences.
//!
//! A name the codec cannot encode (a raise in Python: a prohibited character, a bidi violation, an empty or long label, the `xn--` prefix on a non-ASCII
//! label) is kept as the host lower-cased (`host.lower()`), so it compares equal only to itself: `None` here.

use iris_script::unicode::{nfkc_with, NormTables};
use iris_verdict::pystr;

use crate::nameprep_tables as t;

const TABLES: NormTables = NormTables { ccc: t::CCC, nfkd: t::NFKD, compose: t::COMPOSE };

fn in_ranges(table: &[(u32, u32)], cp: u32) -> bool {
    table.binary_search_by(|&(a, b)| if cp < a { std::cmp::Ordering::Greater } else if cp > b { std::cmp::Ordering::Less } else { std::cmp::Ordering::Equal }).is_ok()
}

/// `stringprep.map_table_b3`: the B.3 exception, else `code.lower()`.
fn b3(cp: u32) -> Vec<u32> {
    if let Ok(i) = t::B3_EXCEPTIONS.binary_search_by_key(&cp, |&(c, _)| c) {
        return t::B3_EXCEPTIONS[i].1.to_vec();
    }
    match char::from_u32(cp) {
        Some(c) => pystr::lower(c.encode_utf8(&mut [0u8; 4])).chars().map(u32::from).collect(),
        None => vec![cp],
    }
}

/// `stringprep.map_table_b2`: fold, NFKC, fold again, NFKC again; the second answer only when it differs from the first.
fn b2(cp: u32) -> Vec<u32> {
    let al = b3(cp);
    let b = nfkc_with(&TABLES, &al);
    let bl: Vec<u32> = b.iter().flat_map(|&c| b3(c)).collect();
    let c = nfkc_with(&TABLES, &bl);
    if b != c { c } else { al }
}

/// `encodings.idna.nameprep`: `Err` is the codec's `UnicodeError`.
fn nameprep(label: &[u32]) -> Result<Vec<u32>, ()> {
    let mut mapped: Vec<u32> = Vec::with_capacity(label.len());
    for &c in label {
        if in_ranges(t::B1, c) {
            continue;
        }
        mapped.extend(b2(c));
    }
    let label = nfkc_with(&TABLES, &mapped);
    if label.iter().any(|&c| in_ranges(t::PROHIBITED, c)) {
        return Err(());
    }
    let rand_al: Vec<bool> = label.iter().map(|&c| in_ranges(t::RAND_AL, c)).collect();
    if rand_al.iter().any(|&r| r) {
        if label.iter().any(|&c| in_ranges(t::L_CAT, c)) {
            return Err(());
        }
        if !rand_al[0] || !rand_al[rand_al.len() - 1] {
            return Err(());
        }
    }
    Ok(label)
}

/// RFC 3492 punycode of one label (`str.encode("punycode")`).
fn punycode(input: &[u32]) -> Option<String> {
    const BASE: u32 = 36;
    const TMIN: u32 = 1;
    const TMAX: u32 = 26;
    const SKEW: u32 = 38;
    const DAMP: u32 = 700;
    let mut out: String = input.iter().filter(|c| **c < 0x80).map(|c| char::from_u32(*c).expect("ascii")).collect();
    let basic = out.len() as u32;
    let mut h = basic;
    if basic > 0 {
        out.push('-');
    }
    let digit = |d: u32| char::from_u32(if d < 26 { u32::from(b'a') + d } else { u32::from(b'0') + d - 26 }).expect("digit");
    let adapt = |mut delta: u32, points: u32, first: bool| {
        delta = if first { delta / DAMP } else { delta / 2 };
        delta += delta / points;
        let mut k = 0;
        while delta > ((BASE - TMIN) * TMAX) / 2 {
            delta /= BASE - TMIN;
            k += BASE;
        }
        k + (BASE - TMIN + 1) * delta / (delta + SKEW)
    };
    let (mut n, mut delta, mut bias) = (128u32, 0u32, 72u32);
    while (h as usize) < input.len() {
        let m = input.iter().copied().filter(|c| *c >= n).min()?;
        delta = delta.checked_add((m - n).checked_mul(h + 1)?)?;
        n = m;
        for &c in input {
            if c < n {
                delta = delta.checked_add(1)?;
            }
            if c == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = if k <= bias { TMIN } else if k >= bias + TMAX { TMAX } else { k - bias };
                    if q < t {
                        break;
                    }
                    out.push(digit(t + (q - t) % (BASE - t)));
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                out.push(digit(q));
                bias = adapt(delta, h + 1, h == basic);
                delta = 0;
                h += 1;
            }
        }
        delta += 1;
        n += 1;
    }
    Some(out)
}

fn ascii_of(label: &[u32]) -> String {
    label.iter().map(|&c| char::from_u32(c).expect("ascii")).collect()
}

/// `encodings.idna.ToASCII`: one label, as the ASCII a name server is asked for.
fn to_ascii(label: &[u32]) -> Result<String, ()> {
    let sized = |s: String| if !s.is_empty() && s.len() < 64 { Ok(s) } else { Err(()) };
    // step 1: an ASCII label skips nameprep (UseSTD3ASCIIRules is false)
    if label.iter().all(|&c| c < 0x80) {
        return sized(ascii_of(label));
    }
    // steps 2 to 4: nameprep, then ASCII again if the mapping made it so
    let label = nameprep(label)?;
    if label.iter().all(|&c| c < 0x80) {
        return sized(ascii_of(&label));
    }
    // step 5: a label that already starts with the ACE prefix is refused
    if label.len() >= 4 && label[..4] == [u32::from(b'x'), u32::from(b'n'), u32::from(b'-'), u32::from(b'-')] {
        return Err(());
    }
    // steps 6 to 8: punycode, the prefix, the size
    sized(format!("xn--{}", punycode(&label).ok_or(())?))
}

/// The four characters `encodings.idna.dots` splits a name on: U+002E, U+3002, U+FF0E, U+FF61.
fn is_dot(c: u32) -> bool {
    matches!(c, 0x2E | 0x3002 | 0xFF0E | 0xFF61)
}

/// `Codec.encode`: `host.encode("idna").decode("ascii")`, `Err` where the codec raises.
fn encode(host: &str) -> Result<String, ()> {
    if host.is_empty() {
        return Ok(String::new());
    }
    if host.is_ascii() {
        // the ASCII fast path: nothing is mapped, only the label lengths are checked
        let labels: Vec<&str> = host.split('.').collect();
        let (last, rest) = labels.split_last().expect("split yields one piece at least");
        if rest.iter().any(|l| l.is_empty() || l.len() >= 64) || last.len() >= 64 {
            return Err(());
        }
        return Ok(host.to_string());
    }
    let cps: Vec<u32> = host.chars().map(u32::from).collect();
    let mut labels: Vec<&[u32]> = cps.split(|&c| is_dot(c)).collect();
    let trailing_dot = labels.last().is_some_and(|l| l.is_empty());
    if trailing_dot {
        labels.pop();
    }
    let mut out = String::new();
    for label in labels {
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(&to_ascii(label)?);
    }
    if trailing_dot {
        out.push('.');
    }
    Ok(out)
}

/// `_idna`: `host` as Chrome's `location.href` spells it: punycode for an international name, lower-cased. A name the IDNA codec cannot encode is kept as it
/// is (lower-cased), so it compares unequal to everything but itself.
#[must_use]
pub fn idna(host: &str) -> String {
    match encode(host) {
        Ok(ascii) => ascii.to_ascii_lowercase(),
        Err(()) => pystr::lower(host),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_deviation_characters_are_mapped_where_chrome_keeps_them() {
        assert_eq!(idna("stra\u{df}e.example"), "strasse.example");
        assert_eq!(idna("xn--strae-oqa.example"), "xn--strae-oqa.example", "an ASCII label is never decoded or mapped");
        assert_eq!(idna("\u{3c2}.example"), "xn--4xa.example", "final sigma maps to sigma");
        assert_eq!(idna("\u{3a3}.example"), "xn--4xa.example");
        assert_eq!(idna("a\u{200c}b.example"), "ab.example", "table B.1 deletes a zero-width non-joiner");
    }

    #[test]
    fn compatibility_characters_are_rewritten_by_nfkc() {
        assert_eq!(idna("\u{ff21}\u{ff22}\u{ff23}.example"), "abc.example");
        assert_eq!(idna("\u{fb01}sh.example"), "fish.example");
        assert_eq!(idna("a\u{30a}.example"), idna("\u{e5}.example"));
    }

    #[test]
    fn a_name_the_codec_refuses_is_kept_lower_cased() {
        assert_eq!(idna("a\u{a0}b.example"), "a b.example", "a no-break space is NFKC's space, which is not prohibited");
        assert_eq!(idna("a\u{200e}b.example"), "a\u{200e}b.example", "a left-to-right mark is prohibited (table C.8)");
        assert_eq!(idna("\u{3002}.example"), "\u{3002}.example", "an empty label");
        assert_eq!(idna("\u{627}a.example"), "\u{627}a.example", "bidi: a right-to-left character beside a left-to-right one");
        assert_eq!(idna(&format!("{}\u{fc}.example", "a".repeat(62))), format!("{}\u{fc}.example", "a".repeat(62)), "a label that punycodes past 63");
        assert_eq!(idna("A\u{e9}..B"), "a\u{e9}..b");
    }

    #[test]
    fn ordinary_international_names_are_punycode() {
        assert_eq!(idna("b\u{fc}cher.example"), "xn--bcher-kva.example");
        assert_eq!(idna("EXAMPLE.com"), "example.com");
        assert_eq!(idna("\u{65e5}\u{672c}\u{8a9e}.jp"), "xn--wgv71a119e.jp");
        assert_eq!(idna("a\u{ff0e}b.example"), "a.b.example", "the ideographic and fullwidth dots separate labels");
    }
}
