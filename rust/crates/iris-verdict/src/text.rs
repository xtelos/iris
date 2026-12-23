//! `iris/text.py`: the one place page-derived text is made safe to print.
//!
//! A page controls strings (an accessible name, a title, a console message) and iris prints them as one line per
//! fact, so a newline, a Unicode line break, an ANSI sequence or a bidi override in one could forge a row. Every
//! function here answers text that is `str.isprintable()` in the frozen Python's sense: no control character, no
//! escape sequence, no bidi control, no line separator, no zero-width character, no C1 control survives.
//!
//! THE TYPE IS THE CENSUS (invariant I-5's sibling). The Python keeps a registry of every function that prints a
//! page string (`iris/producers.py`) and walks the source to find a new one that prints it raw. Here the escapes
//! return [`Escaped`], a string wrapper only this module can build, and a sink that takes `&Escaped` cannot be
//! handed a raw page string: the raw form does not type-check. The registry is retired by that, not ported
//! (see `producers`).
//!
//! The shapes differ on purpose, as in the Python:
//!
//! * [`listing`]: C0, DEL, U+0085, U+2028, U+2029 become `\xNN` / `\uNNNN` / `\t\n\r`, any other non-printable
//!   becomes `\xNN...`. A listing row; reversible by eye.
//! * [`printable`]: every character the frozen Python's `isprintable` rejects becomes an escape; line separators
//!   render `\x2028`. Reasons, urls, the dialog log.
//! * [`flat`]: controls become a space, whitespace collapses, THEN what is still unprintable is escaped.
//! * [`bounded_listing`]: `listing` plus a length bound that says it cut: `...(+N chars)`.
//!
//! A string here is a sequence of Unicode scalar values, which is the one place it differs from a Python `str`: a
//! lone surrogate cannot be built, so a decoder that reads page text stands each one in ([`crate::standin`]: P8-35,
//! `iris_state::json::loads_standin`) and the escapes here spell the stand-in as the Python spells the surrogate, `\xd800`.

use crate::pystr;
use crate::standin::{self, Unit};

/// A document title.
pub const TITLE_LIMIT: usize = 200;
/// A url a page named or a request carried.
pub const URL_LIMIT: usize = 300;
/// A download's suggested file name, a `tag#id.class` description.
pub const FILE_LIMIT: usize = 120;
/// One console message or one exception.
pub const CONSOLE_LIMIT: usize = 600;
/// One step's whole reason sentence.
pub const REASON_LIMIT: usize = 2000;

/// Text that went through one of this module's escapes. Only this module builds one.
///
/// ```compile_fail
/// use iris_verdict::Escaped;
/// let _ = Escaped(String::from("a raw page string")); // the field is private: only an escape builds one
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[must_use]
pub struct Escaped(String);

impl Escaped {
    /// The escaped text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The escaped text, owned.
    pub fn into_string(self) -> String {
        self.0
    }
}

impl std::fmt::Display for Escaped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for Escaped {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// `_rest`: every character `str.isprintable()` still rejects, spelled `\xNN`. A LONE SURROGATE (stood in as a pair, [`standin`]) is spelled as the Python
/// spells it, `\xd800`.
fn rest(out: String) -> String {
    if pystr::str_is_printable(&out) {
        return out;
    }
    let mut spelled = String::with_capacity(out.len());
    for unit in units_of(&out) {
        match unit {
            Unit::Char(c) if pystr::is_printable(c) => spelled.push(c),
            Unit::Char(c) => spelled.push_str(&format!("\\x{:02x}", c as u32)),
            Unit::Surrogate(cp) => spelled.push_str(&format!("\\x{cp:02x}")),
        }
    }
    spelled
}

/// The units of a string, reading the lone-surrogate stand-in only when the string holds the marker.
fn units_of(s: &str) -> Vec<Unit> {
    if standin::has_marker(s) { standin::units(s) } else { s.chars().map(Unit::Char).collect() }
}

/// `text.listing`: page text rendered so it cannot forge a listing row.
pub fn listing(text: &str) -> Escaped {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c as u32 {
            0x09 => out.push_str("\\t"),
            0x0a => out.push_str("\\n"),
            0x0d => out.push_str("\\r"),
            0x7f => out.push_str("\\x7f"),
            0x85 => out.push_str("\\x85"),
            0x2028 => out.push_str("\\u2028"),
            0x2029 => out.push_str("\\u2029"),
            n if n < 0x20 => out.push_str(&format!("\\x{n:02x}")),
            _ => out.push(c),
        }
    }
    Escaped(rest(out))
}

/// `_marker_start`: where the `...(+N chars)` marker `cut` leaves at the END of `safe` begins, else `None`.
fn marker_start(safe: &[char]) -> Option<usize> {
    const TAIL: [char; 7] = [' ', 'c', 'h', 'a', 'r', 's', ')'];
    const HEAD: [char; 5] = ['.', '.', '.', '(', '+'];
    if safe.len() < TAIL.len() || safe[safe.len() - TAIL.len()..] != TAIL {
        return None;
    }
    let at = (0..=safe.len().saturating_sub(HEAD.len())).rev().find(|&i| i + HEAD.len() <= safe.len() && safe[i..i + HEAD.len()] == HEAD)?;
    let (from, to) = (at + 5, safe.len() - 7);
    if from >= to {
        return None;
    }
    safe[from..to].iter().all(char::is_ascii_digit).then_some(at)
}

/// `_escape_end`: where the escape that begins with the backslash at `start` ends. A `\u` run is read to at most
/// four hex digits and a `\x` run to the end of the hex digits, as the Python does.
fn escape_end(safe: &[char], start: usize) -> usize {
    let is_hex = |c: char| matches!(c, '0'..='9' | 'a'..='f');
    match safe.get(start + 1).copied() {
        Some('t' | 'n' | 'r') => start + 2,
        Some(kind @ ('x' | 'u')) => {
            let most = if kind == 'u' { start + 6 } else { safe.len() };
            let mut end = start + 2;
            // The Python indexes past the end here when a `\u` run is cut short by the end of the string and
            // raises `IndexError`; the Rust stops at the end of the string (see docs/gotchas, P8-16).
            while end < most && safe.get(end).copied().is_some_and(is_hex) {
                end += 1;
            }
            end
        }
        _ => start + 1,
    }
}

/// `_boundary`: the index to cut the ALREADY-ESCAPED `safe` at, no later than `limit`, never inside an escape.
fn boundary(safe: &[char], limit: usize) -> usize {
    let mut at = limit;
    // `range(min(limit, len) - 1, max(-1, limit - 13), -1)`: from just under the limit down to 12 before it.
    let stop = (limit as isize - 13).max(-1);
    let mut start = limit.min(safe.len()) as isize - 1;
    while start > stop {
        let s = start as usize;
        if safe[s] == '\\' && s < limit && limit < escape_end(safe, s) {
            at = s;
            break;
        }
        start -= 1;
    }
    if at > 0 && safe.get(at - 1).copied() == Some('\\') {
        at -= 1;
    }
    at
}

/// `text.cut` over any string: `safe` bounded at `limit` with the cut said, `...(+N chars)`. The text must already
/// be escaped; use [`cut`] on an [`Escaped`] so the result is typed as escaped too. IDEMPOTENT: a string that
/// already ends in its marker and whose text before it fits the limit comes back as it was.
#[must_use]
pub fn cut_text(safe: &str, limit: usize) -> String {
    let chars: Vec<char> = safe.chars().collect();
    if chars.len() <= limit {
        return safe.to_string();
    }
    if let Some(done) = marker_start(&chars) {
        if done <= limit {
            return safe.to_string();
        }
    }
    let at = boundary(&chars, limit);
    let head: String = chars[..at].iter().collect();
    format!("{head}...(+{} chars)", chars.len() - at)
}

/// `text.cut` on text this module escaped.
pub fn cut(safe: &Escaped, limit: usize) -> Escaped {
    Escaped(cut_text(&safe.0, limit))
}

/// `text.bounded_listing`: `listing`, cut at `limit` characters and honest about it.
pub fn bounded_listing(text: &str, limit: usize) -> Escaped {
    cut(&listing(text), limit)
}

/// `text.printable`: page text with every non-printable character escaped. With `limit`, bounded as `bounded_listing`.
pub fn printable(text: &str, limit: Option<usize>) -> Escaped {
    let mut out = String::with_capacity(text.len());
    for unit in units_of(text) {
        match unit {
            Unit::Char(c) if pystr::is_printable(c) => out.push(c),
            Unit::Char('\n') => out.push_str("\\n"),
            Unit::Char('\r') => out.push_str("\\r"),
            Unit::Char('\t') => out.push_str("\\t"),
            Unit::Char(c) => out.push_str(&format!("\\x{:02x}", c as u32)),
            Unit::Surrogate(cp) => out.push_str(&format!("\\x{cp:02x}")),
        }
    }
    let escaped = Escaped(out);
    match limit {
        None => escaped,
        Some(n) => cut(&escaped, n),
    }
}

/// What `flat` turns into a space: observe's set, including the three Unicode line breaks.
fn is_flat_control(c: char) -> bool {
    matches!(c as u32, 0..=0x1f | 0x7f | 0x85 | 0x2028 | 0x2029)
}

/// `text.flat`: page text flattened to one bounded line, lossy on purpose. `marks` skips the final escape (for text
/// the CALLER wrote, never for page text).
pub fn flat(text: &str, limit: Option<usize>, marks: bool) -> Escaped {
    let spaced: String = text.chars().map(|c| if is_flat_control(c) { ' ' } else { c }).collect();
    let mut out = pystr::collapse_whitespace(&spaced);
    if !marks {
        out = rest(out);
    }
    let chars: Vec<char> = out.chars().collect();
    match limit {
        Some(n) if chars.len() > n => Escaped(chars[..boundary(&chars, n)].iter().collect()),
        _ => Escaped(out),
    }
}
