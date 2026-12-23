//! `locators.fold`: NFKC, the removal of format characters, case folding and whitespace collapse, as the frozen Python 3.10 does
//! them (Unicode 13), from tables the generator measured off that interpreter (`unicode_tables`, `tests/script_port.py`).
//!
//! It exists for one reason: a locator that asks for a loose name comparison is refused when its name folds to nothing, and a name
//! that is only zero-width or compatibility-equivalent-to-space characters is such a name. The verdict has to be the Python's.

use iris_verdict::pystr;

use crate::pyrepr::{pieces, Piece};
use crate::unicode_tables as t;

const MARK: char = '\u{10FFFF}';
const BASE: u32 = 0xF_0000;

/// A stand-in string as the code points the Python's `str` holds (a lone surrogate is its own code point).
#[must_use]
pub fn cps_of(s: &str) -> Vec<u32> {
    let mut out = Vec::new();
    for p in pieces(s) {
        match p {
            Piece::Text(text) => out.extend(text.chars().map(|c| c as u32)),
            Piece::Surrogate(cp) => out.push(cp),
        }
    }
    out
}

/// Code points back to a stand-in string.
#[must_use]
pub fn string_of(cps: &[u32]) -> String {
    let mut out = String::new();
    for &cp in cps {
        if (0xD800..0xE000).contains(&cp) {
            out.push(MARK);
            out.push(char::from_u32(BASE + (cp - 0xD800)).unwrap_or('\u{1}'));
        } else if let Some(c) = char::from_u32(cp) {
            out.push(c);
            if c == MARK {
                out.push(MARK);
            }
        }
    }
    out
}

fn in_ranges(table: &[(u32, u32)], cp: u32) -> bool {
    table.binary_search_by(|&(a, b)| if cp < a { std::cmp::Ordering::Greater } else if cp > b { std::cmp::Ordering::Less } else { std::cmp::Ordering::Equal }).is_ok()
}

/// The facts NFKC reads, as one Unicode version's tables: the canonical combining classes `(first, last, class)`, the full NFKD of every
/// code point that has one, and the primary composites `(first, second, composite)` sorted by the pair. The frozen interpreter has two
/// versions of them: `unicodedata` (13.0, [`UNICODE_13`], what `locators.fold` reads) and `unicodedata.ucd_3_2_0` (what the IDNA codec's
/// nameprep reads, in `iris-ritual`).
#[derive(Clone, Copy)]
pub struct NormTables {
    pub ccc: &'static [(u32, u32, u8)],
    pub nfkd: &'static [(u32, &'static [u32])],
    pub compose: &'static [(u32, u32, u32)],
}

/// The tables of the interpreter's current `unicodedata` (13.0).
pub const UNICODE_13: NormTables = NormTables { ccc: t::CCC, nfkd: t::NFKD, compose: t::COMPOSE };

fn ccc(tables: &NormTables, cp: u32) -> u8 {
    match tables.ccc.binary_search_by(|&(a, b, _)| if cp < a { std::cmp::Ordering::Greater } else if cp > b { std::cmp::Ordering::Less } else { std::cmp::Ordering::Equal }) {
        Ok(i) => tables.ccc[i].2,
        Err(_) => 0,
    }
}

const S_BASE: u32 = 0xAC00;
const L_BASE: u32 = 0x1100;
const V_BASE: u32 = 0x1161;
const T_BASE: u32 = 0x11A7;
const L_COUNT: u32 = 19;
const V_COUNT: u32 = 21;
const T_COUNT: u32 = 28;
const N_COUNT: u32 = V_COUNT * T_COUNT;
const S_COUNT: u32 = L_COUNT * N_COUNT;

fn nfkd(tables: &NormTables, cps: &[u32]) -> Vec<u32> {
    let mut out: Vec<u32> = Vec::with_capacity(cps.len());
    for &cp in cps {
        if (S_BASE..S_BASE + S_COUNT).contains(&cp) {
            let s = cp - S_BASE;
            out.push(L_BASE + s / N_COUNT);
            out.push(V_BASE + (s % N_COUNT) / T_COUNT);
            let tt = s % T_COUNT;
            if tt != 0 {
                out.push(T_BASE + tt);
            }
        } else if let Ok(i) = tables.nfkd.binary_search_by_key(&cp, |&(c, _)| c) {
            out.extend_from_slice(tables.nfkd[i].1);
        } else {
            out.push(cp);
        }
    }
    // canonical ordering: a stable sort of each run of non-starters by class
    let mut i = 0;
    while i < out.len() {
        if ccc(tables, out[i]) == 0 {
            i += 1;
            continue;
        }
        let start = i;
        while i < out.len() && ccc(tables, out[i]) != 0 {
            i += 1;
        }
        out[start..i].sort_by_key(|&c| ccc(tables, c));
    }
    out
}

fn compose_pair(tables: &NormTables, a: u32, b: u32) -> Option<u32> {
    if (L_BASE..L_BASE + L_COUNT).contains(&a) && (V_BASE..V_BASE + V_COUNT).contains(&b) {
        return Some(S_BASE + ((a - L_BASE) * V_COUNT + (b - V_BASE)) * T_COUNT);
    }
    if (S_BASE..S_BASE + S_COUNT).contains(&a) && (a - S_BASE) % T_COUNT == 0 && (T_BASE + 1..T_BASE + T_COUNT).contains(&b) {
        return Some(a + (b - T_BASE));
    }
    tables.compose.binary_search_by(|&(x, y, _)| (x, y).cmp(&(a, b))).ok().map(|i| tables.compose[i].2)
}

/// `unicodedata.normalize("NFKC", s)` over code points.
#[must_use]
pub fn nfkc(cps: &[u32]) -> Vec<u32> {
    nfkc_with(&UNICODE_13, cps)
}

/// NFKC of `cps` under one Unicode version's tables.
#[must_use]
pub fn nfkc_with(tables: &NormTables, cps: &[u32]) -> Vec<u32> {
    let d = nfkd(tables, cps);
    if d.is_empty() {
        return d;
    }
    let mut target: Vec<u32> = Vec::with_capacity(d.len());
    let mut starter_pos = 0usize;
    let mut starter = d[0];
    let mut last_class: u16 = if ccc(tables, starter) == 0 { 0 } else { 256 };
    target.push(starter);
    for &ch in &d[1..] {
        let class = u16::from(ccc(tables, ch));
        let composite = compose_pair(tables, starter, ch);
        match composite {
            Some(c) if last_class < class || last_class == 0 => {
                target[starter_pos] = c;
                starter = c;
            }
            _ => {
                if class == 0 {
                    starter_pos = target.len();
                    starter = ch;
                }
                last_class = class;
                target.push(ch);
            }
        }
    }
    target
}

/// `s.casefold()` over code points (a surrogate has no folding).
fn casefold(cps: &[u32]) -> Vec<u32> {
    let mut out = Vec::with_capacity(cps.len());
    for &cp in cps {
        match char::from_u32(cp) {
            Some(c) => out.extend(pystr::casefold(&c.to_string()).chars().map(|f| f as u32)),
            None => out.push(cp),
        }
    }
    out
}

fn is_space_cp(cp: u32) -> bool {
    char::from_u32(cp).is_some_and(pystr::is_space)
}

/// `locators.fold(value, strip)`.
#[must_use]
pub fn fold(value: &str, strip: bool) -> String {
    let s = nfkc(&cps_of(value));
    let s: Vec<u32> = s.into_iter().filter(|&c| !in_ranges(t::FORMAT, c)).collect();
    let s = nfkc(&casefold(&s));
    // `_WHITESPACE.sub(" ", s)`: each run of `\s` becomes one space
    let mut out: Vec<u32> = Vec::with_capacity(s.len());
    let mut in_space = false;
    for c in s {
        if is_space_cp(c) {
            if !in_space {
                out.push(0x20);
                in_space = true;
            }
        } else {
            in_space = false;
            out.push(c);
        }
    }
    if strip {
        while out.last().is_some_and(|&c| is_space_cp(c)) {
            out.pop();
        }
        let lead = out.iter().take_while(|&&c| is_space_cp(c)).count();
        out.drain(..lead);
    }
    string_of(&out)
}

/// `s.lstrip()` over code points.
#[must_use]
pub fn lstrip(cps: &[u32]) -> &[u32] {
    let lead = cps.iter().take_while(|&&c| is_space_cp(c)).count();
    &cps[lead..]
}

/// `s.rstrip()` over code points.
#[must_use]
pub fn rstrip(cps: &[u32]) -> &[u32] {
    let mut end = cps.len();
    while end > 0 && is_space_cp(cps[end - 1]) {
        end -= 1;
    }
    &cps[..end]
}
